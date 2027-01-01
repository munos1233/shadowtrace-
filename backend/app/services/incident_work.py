"""业务案件共用人工调查状态。仅追加操作记录，无权修改事件、审核或下发。"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ColumnElement, Row, Select, and_, case, false, func, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.sql.base import ReadOnlyColumnCollection
from sqlalchemy.sql.selectable import LateralFromClause

from app.core.auth import Principal
from app.core.config import configured_grants, get_settings
from app.db import models as orm
from app.services.business_scope import grants as grants
from app.services.cross_context import identity_readable, readable
from app.services.incident_publication import current_evidence

Log = orm.IncidentWorkLog
Cross = orm.CrossDomainIncident
SLA = {"critical": 15, "high": 60, "medium": 240, "low": 1440}


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    publication_version: int = Field(ge=1, le=2**63 - 1, strict=True)
    revision: int = Field(ge=0, le=2**31 - 2, strict=True)
    operation: Literal["claim", "release", "escalate", "review", "resolve", "reopen"]
    reason: str = Field(default="", max_length=500)
    assignee: str | None = Field(default=None, min_length=1, max_length=256)
    outcome: Literal["no_action", "risk_accepted", "response_required"] | None = None


class CaseRef(Protocol):
    @property
    def source_tenant_id(self) -> str: ...
    @property
    def incident_id(self) -> str: ...
    @property
    def publication_version(self) -> int: ...


def permission(
    table: type[Cross], tenant: str | None, devices: frozenset[str] | None
) -> ColumnElement[bool]:
    if devices is None:
        return true()
    if not devices or tenant is None:
        return false()
    return and_(
        identity_readable(table.identity_scope, devices),
        readable(table.observation_ids, tenant, devices),
    )


def grade(table: type[Cross]) -> ColumnElement[str]:
    return case(
        (table.work_floor >= 95, "critical"),
        ((table.work_floor >= 75) & (table.risk_level.in_(("low", "medium"))), "high"),
        else_=table.risk_level,
    )


def score(table: type[Cross]) -> ColumnElement[int]:
    return func.greatest(table.work_floor, table.risk_score)


def latest(table: type[Cross]) -> LateralFromClause:
    return (
        select(Log)
        .where(
            Log.source_tenant_id == table.source_tenant_id,
            Log.incident_id == table.incident_id,
            Log.publication_version <= table.publication_version,
        )
        .order_by(Log.publication_version.desc(), Log.revision.desc())
        .limit(1)
        .correlate(table)
        .lateral()
    )


def expressions(
    table: type[Cross], log: ReadOnlyColumnCollection[str, ColumnElement[Any]]
) -> tuple[ColumnElement[str], ColumnElement[datetime], ColumnElement[bool]]:
    current = log.publication_version == table.publication_version
    prior = log.revision.is_not(None) | table.work_owner.is_not(None)
    state = case(
        (current | (log.state == "escalated"), log.state),
        (prior, "reopened"),
        else_="open",
    )
    due = func.least(
        table.created_at
        + case(
            *[
                (grade(table) == level, timedelta(minutes=minutes))
                for level, minutes in SLA.items()
            ],
            else_=timedelta(days=1),
        ),
        table.work_due_at,
    )
    overdue = and_(state != "resolved", due <= func.now())
    return state, due, overdue


def projection(
    table: type[Cross], stmt: Select[Any], tenant: str | None, investigate: frozenset[str] | None
) -> tuple[
    Select[Any],
    ReadOnlyColumnCollection[str, ColumnElement[Any]],
    ColumnElement[str],
    ColumnElement[bool],
]:
    last = latest(table)
    state, due, overdue = expressions(table, last.c)
    allowed = permission(table, tenant, investigate)
    current = last.c.publication_version == table.publication_version
    owner = case((current, last.c.owner), else_=table.work_owner)
    assignee = case((last.c.state == "escalated", last.c.details["assignee"].astext))
    return (
        stmt.outerjoin(last, true()).add_columns(
            state.label("work_state"),
            due.label("due_at"),
            overdue.label("overdue"),
            owner.label("owner"),
            case((current, last.c.revision)).label("work_revision"),
            assignee.label("assignee"),
            grade(table).label("level"),
            score(table).label("priority"),
            case((allowed, True), else_=False).label("can_work"),
        ),
        last.c,
        state,
        overdue,
    )


def view(record: Row[Any], subject: str) -> dict[str, Any]:
    due = record.due_at.isoformat() if record.due_at is not None else None
    return {
        "assignee": getattr(record, "assignee", None),
        "revision": record.work_revision or 0,
        "state": record.work_state,
        "owner": record.owner,
        "mine": record.owner == subject,
        "due_at": due,
        "overdue": record.overdue,
        "can_work": record.can_work,
        "risk_level": record.level,
        "risk_score": record.priority,
        "priority_level": record.level,
        "priority_score": record.priority,
    }


def entries(tenant: str, incident: str, version: int) -> Select[tuple[Log]]:
    return (
        select(Log)
        .where(
            Log.source_tenant_id == tenant,
            Log.incident_id == incident,
            Log.publication_version == version,
        )
        .order_by(Log.revision.desc())
    )


async def history(
    db: AsyncSession, row: CaseRef, before: int | None = None, limit: int = 20
) -> list[dict[str, Any]]:
    stmt = entries(row.source_tenant_id, row.incident_id, row.publication_version)
    if before is not None:
        stmt = stmt.where(Log.revision < before)
    return [
        {
            "actor": item.actor,
            "owner": item.owner,
            "state": item.state,
            "details": item.details,
            "operation": item.operation,
            "reason": item.reason,
            "revision": item.revision,
            "at": item.created_at.isoformat(),
        }
        for item in await db.scalars(stmt.limit(limit))
    ]


async def _recover_assignment(db: AsyncSession, row: Cross) -> None:
    rev = orm.IncidentRevision
    previous = await db.scalar(
        select(rev)
        .where(
            rev.source_tenant_id == row.source_tenant_id,
            rev.incident_id == row.incident_id,
            rev.family == "cross",
        )
        .order_by(rev.revision.desc())
        .limit(1)
    )
    if previous is None or previous.reason not in ("withdrawn", "object_unknown", "unsupported"):
        return
    old = previous.snapshot
    if (
        old.get("identity_key") != row.identity_key
        or old.get("identity_scope") != row.identity_scope
    ):
        return
    log = await db.scalar(
        entries(row.source_tenant_id, row.incident_id, previous.revision).limit(1)
    )
    row.work_owner = log.owner if log else old.get("work_owner")
    level = old.get("risk_level") or "low"
    if old.get("created_at"):
        row.work_due_at = datetime.fromisoformat(old["created_at"]) + timedelta(
            minutes=SLA.get(level, 1440)
        )
    if old.get("work_due_at"):
        due = datetime.fromisoformat(old["work_due_at"])
        row.work_due_at = min(due, row.work_due_at or due)


async def handoff(
    db: AsyncSession, row: Cross, *, previous: bool = False, observation_ids: Iterable[str] = ()
) -> None:
    _ = observation_ids
    if previous:
        stmt, *_ = projection(
            type(row),
            select(type(row)).where(type(row).incident_id == row.incident_id),
            row.source_tenant_id,
            frozenset(),
        )
        old = (await db.execute(stmt)).one()
        row.work_owner, row.work_due_at = old.owner, old.due_at
    elif row.publication_version > 1:
        await _recover_assignment(db, row)
    row.work_floor = 0


async def transition(
    db: AsyncSession, principal: Principal, incident_id: str, decision: Decision
) -> dict[str, Any]:
    tenant, subject = principal.tenant_id, principal.subject
    scope = grants(principal)
    table = Cross
    conditions = (
        table.incident_id == incident_id,
        table.source_tenant_id == tenant,
        current_evidence(table.observation_ids),
        permission(table, tenant, scope),
    )
    row = await db.scalar(select(table).where(*conditions).with_for_update())
    if row is None:
        raise HTTPException(404, "案件不可访问")
    version = row.publication_version
    recent = await db.scalar(
        select(Log)
        .where(
            Log.source_tenant_id == tenant,
            Log.incident_id == incident_id,
            Log.publication_version <= version,
        )
        .order_by(Log.publication_version.desc(), Log.revision.desc())
        .limit(1)
    )
    old = recent if recent and recent.publication_version == version else None
    revision = old.revision if old else 0
    if version != decision.publication_version or revision != decision.revision:
        raise HTTPException(409, "案件或调查状态已变更")
    op, reason = decision.operation, decision.reason
    if (op != "claim" and sum(c.isalnum() for c in reason) < 4) or "\x00" in reason:
        raise HTTPException(422, "请填写至少四个有效文字或数字的调查依据")
    if (decision.assignee and op != "escalate") or (decision.outcome and op != "review"):
        raise HTTPException(422, "交接对象和复核结论仅限对应操作")
    inherited = row.work_owner
    owner = old.owner if old else inherited
    state = old.state if old else ("reopened" if owner else "open")
    if recent and recent.state == "escalated":
        state = "escalated"
    last = recent.details if recent and (old or state == "escalated") else {}
    details: dict[str, Any] = {}
    if op == "claim" and owner is None and state != "resolved":
        target = last.get("assignee")
        if (
            state == "escalated"
            and recent is not None
            and (subject == last.get("from_owner", recent.actor) or (target and subject != target))
        ):
            raise HTTPException(409, "请由其他获授权的接手人领取")
        owner, state = subject, "investigating"
    elif op == "reopen" and state == "resolved":
        owner, state = None, "reopened"
    elif op == "escalate" and state not in ("resolved", "escalated"):
        if owner and owner != subject:
            raise HTTPException(409, "请由当前负责人升级")
        target = decision.assignee
        if target and target == subject:
            raise HTTPException(422, "接手人需为其他具备完整调查权限的人员")
        if target and scope is not None:
            raw = get_settings().soc_device_grants
            # 站点不提供接手人的明确授权时，仍可升级到公共队列，由有权者领取。
            devices = (
                configured_grants(raw).get((tenant or "", target)) if raw is not None else None
            )
            if not devices or not await db.scalar(
                select(table.incident_id).where(*conditions, permission(table, tenant, devices))
            ):
                raise HTTPException(422, "接手人需具备当前案件全部设备权限")
        details.update(from_owner=owner, assignee=target)
        owner, state = None, "escalated"
    elif owner != subject or state == "resolved":
        raise HTTPException(409, "请先领取当前案件")
    elif op == "release":
        owner, state = None, "open"
    elif op == "review" and state in ("investigating", "reopened", "reviewed"):
        details["outcome"] = decision.outcome or "legacy"
        state = "reviewed"
    elif op == "resolve" and state == "reviewed" and old is not None:
        if last.get("outcome") not in ("response_required", "no_action", "risk_accepted", "legacy"):
            raise HTTPException(409, "旧复核依据不足，请重新复核")
        details.update(outcome=last.get("outcome", "legacy"), reviewer=old.actor)
        state = "resolved"
    else:
        raise HTTPException(409, "当前状态不允许此操作")
    row.work_owner = owner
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
            details=details,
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
