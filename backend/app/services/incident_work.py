"""端侧案件和业务案件共用人工调查状态。仅追加操作记录，无权修改事件、审核或下发。"""

from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, case, func, select, true

from app.core.probe_access import probe_access_policy
from app.db import models as orm
from app.services.cross_context import readable
from app.services.incident_publication import current_evidence

Log = orm.IncidentWorkLog
Cross = orm.CrossDomainIncident
Probe = orm.ProbeIncident
SLA = {"critical": 15, "high": 60, "medium": 240, "low": 1440}


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    publication_version: int = Field(ge=1, le=2**63 - 1, strict=True)
    revision: int = Field(ge=0, le=2**31 - 2, strict=True)
    operation: Literal["claim", "release", "escalate", "review", "resolve", "reopen"]
    reason: str = Field(default="", max_length=500)


def permission(table, tenant, devices):
    if table is Cross:
        return readable(table.observation_ids, tenant, devices)
    return table.device_id.in_(devices)


def grade(table):
    if table is Cross:
        return table.risk_level
    return case(
        (table.evidence_strength == "connect_confirmed", "high"),
        (table.evidence_strength == "object_linked", "medium"),
        else_="low",
    )


def score(table):
    if table is Cross:
        return table.risk_score
    return case(
        (table.evidence_strength == "connect_confirmed", 75),
        (table.evidence_strength == "object_linked", 55),
        else_=30,
    )


def latest(table):
    return (
        select(Log)
        .where(
            Log.source_tenant_id == table.source_tenant_id,
            Log.incident_id == table.incident_id,
            Log.publication_version == table.publication_version,
        )
        .order_by(Log.revision.desc())
        .limit(1)
        .correlate(table)
        .lateral()
    )


def expressions(table, log):
    # 端侧版本来自设备范围仲裁时钟，首次发布也可能大于 1。只按本案历史判断重开。
    retired = orm.IncidentRevision
    prior = (
        select(1)
        .where(
            retired.source_tenant_id == table.source_tenant_id,
            retired.incident_id == table.incident_id,
            retired.revision < table.publication_version,
        )
        .correlate(table)
        .exists()
    )
    state = func.coalesce(log.state, case((prior, "reopened"), else_="open"))
    due = table.updated_at + case(
        *[(grade(table) == level, timedelta(minutes=minutes)) for level, minutes in SLA.items()],
        else_=timedelta(days=1),
    )
    overdue = and_(state != "resolved", due <= func.now())
    return state, due, overdue


def projection(table, stmt, tenant, investigate):
    last = latest(table)
    state, due, overdue = expressions(table, last.c)
    allowed = permission(table, tenant, investigate) if investigate else False
    return (
        stmt.outerjoin(last, true()).add_columns(
            state.label("work_state"),
            due.label("due_at"),
            overdue.label("overdue"),
            last.c.owner,
            last.c.revision.label("work_revision"),
            grade(table).label("level"),
            score(table).label("priority"),
            case((allowed, True), else_=False).label("can_work"),
        ),
        last.c,
        state,
        overdue,
    )


def view(record, subject):
    return {
        "revision": record.work_revision or 0,
        "state": record.work_state,
        "owner": record.owner,
        "mine": record.owner == subject,
        "due_at": record.due_at.isoformat(),
        "overdue": record.overdue,
        "can_work": record.can_work,
        "risk_level": record.level,
        "risk_score": record.priority,
    }


def entries(tenant, incident, version):
    return (
        select(Log)
        .where(
            Log.source_tenant_id == tenant,
            Log.incident_id == incident,
            Log.publication_version == version,
        )
        .order_by(Log.revision.desc())
    )


async def history(db, row, before=None):
    stmt = entries(row.source_tenant_id, row.incident_id, row.publication_version)
    if before is not None:
        stmt = stmt.where(Log.revision < before)
    return [
        {
            "actor": item.actor,
            "operation": item.operation,
            "reason": item.reason,
            "revision": item.revision,
            "at": item.created_at.isoformat(),
        }
        for item in await db.scalars(stmt.limit(20))
    ]


def grants(principal):
    try:
        policy = probe_access_policy()
    except (ValueError, OSError) as exc:
        raise HTTPException(503, "调查授权不可用") from exc
    return policy.grants_for(principal).investigate if policy else frozenset()


async def transition(db, principal, incident_id, decision):
    tenant, subject = principal.tenant_id, principal.subject
    scope = grants(principal)
    if not scope:
        raise HTTPException(403, "没有设备调查权限")
    table = Cross if incident_id.startswith("cdinc-") else Probe
    conditions = (
        table.incident_id == incident_id,
        table.source_tenant_id == tenant,
        current_evidence(table.observation_ids),
        permission(table, tenant, scope),
    )
    # 与发布、撤回共用案件行锁。锁后重新读取操作序号，防止并发领取和旧页面越版提交。
    row = await db.scalar(select(table).where(*conditions).with_for_update())
    if row is None:
        raise HTTPException(404, "案件不可访问")
    version = row.publication_version
    old = await db.scalar(entries(tenant, incident_id, version).limit(1))
    revision = old.revision if old else 0
    if version != decision.publication_version or revision != decision.revision:
        raise HTTPException(409, "案件或调查状态已变更")
    op, reason = decision.operation, decision.reason
    if (op != "claim" and not reason) or "\x00" in reason:
        raise HTTPException(422, "请填写有效的调查依据")
    state = old.state if old else "open"
    owner = old.owner if old else None
    if op == "claim" and owner is None and state != "resolved":
        owner = subject
        state = "investigating"
    elif op == "reopen" and state == "resolved":
        owner, state = None, "reopened"
    elif op == "escalate" and state not in ("resolved", "escalated"):
        if owner and owner != subject:
            # 负责人已撤权时允许接管。仍具调查权限的在办任务不可被其他人抢走。
            policy = probe_access_policy()
            other = policy.subjects.get(owner) if policy else None
            if (
                other
                and other.investigate
                and await db.scalar(
                    select(table.incident_id).where(
                        *conditions, permission(table, tenant, other.investigate)
                    )
                )
            ):
                raise HTTPException(409, "请由当前负责人升级")
        owner, state = None, "escalated"
    elif owner != subject or state == "resolved":
        raise HTTPException(409, "请先领取当前案件")
    elif op == "release":
        owner, state = None, "open"
    elif op == "review" and state == "investigating":
        state = "reviewed"
    elif op == "resolve" and state == "reviewed":
        state = "resolved"
    else:
        raise HTTPException(409, "当前状态不允许此操作")
    db.add(
        Log(
            source_tenant_id=tenant,
            incident_id=incident_id,
            publication_version=version,
            revision=revision + 1,
            operation=op,
            actor=subject,
            owner=owner,
            state=state,
            reason=reason,
            created_at=datetime.now(UTC),
        )
    )
    await db.flush()
    if (
        not await db.scalar(select(table.incident_id).where(*conditions))
        or grants(principal) != scope
    ):
        raise HTTPException(409, "设备授权或证据已变更")
    return {"state": state, "revision": revision + 1, "publication_version": version}
