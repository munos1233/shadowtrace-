"""业务案件共用人工调查状态。仅追加操作记录，无权修改事件、审核或下发。"""

from __future__ import annotations

import re
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ColumnElement, Row, Select, and_, case, false, func, select, true
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer
from sqlalchemy.sql.base import ReadOnlyColumnCollection
from sqlalchemy.sql.selectable import LateralFromClause

from app.core.auth import ROLE_ANALYST, Principal
from app.core.config import Settings, configured_grants, configured_investigators, get_settings
from app.db import models as orm
from app.services.business_scope import grants as grants
from app.services.cross_context import identity_readable, readable
from app.services.incident_publication import current_evidence

Log = orm.IncidentWorkLog
Cross = orm.CrossDomainIncident
SLA = {"critical": 15, "high": 60, "medium": 240, "low": 1440}


class _Version(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    publication_version: int = Field(ge=1, le=2**63 - 1, strict=True)
    revision: int = Field(ge=0, le=2**31 - 2, strict=True)


class Nomination(_Version):
    assignee: str = Field(min_length=1, max_length=256)


class Decision(_Version):
    operation: Literal[
        "claim",
        "release",
        "escalate",
        "review",
        "resolve",
        "reopen",
        "withdraw",
        "reassign",
        "takeover",
    ]
    reason: str = Field(default="", max_length=500)
    assignee: str | None = Field(default=None, min_length=1, max_length=256)
    outcome: Literal["no_action", "risk_accepted", "response_required"] | None = None
    follow_up_self: bool = Field(default=False, strict=True)
    follow_up_ticket: str | None = Field(default=None, min_length=1, max_length=96)


def investigator(principal: Principal, settings: Settings) -> bool:
    """名册只缩小已有的调查员角色，不授予登录、读案或接单权限。"""
    subject, tenant = principal.subject, principal.tenant_id
    if (
        not principal.has_any_role([ROLE_ANALYST])
        or not tenant
        or not subject.isprintable()
        or not subject.strip()
        or subject != subject.strip()
        or len(subject) > 256
    ):
        return False
    raw = settings.soc_investigators
    return raw is None or subject in configured_investigators(raw).get(tenant, frozenset())


def investigate_scope(principal: Principal) -> frozenset[str] | None:
    return grants(principal) if investigator(principal, get_settings()) else frozenset()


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
            case(
                (
                    last.c.state == "escalated",
                    func.coalesce(last.c.details["from_owner"].astext, last.c.actor),
                )
            ).label("sender"),
            case(
                (
                    current & (last.c.state == "reviewed") & (last.c.operation == "review"),
                    last.c.details["outcome"].astext,
                )
            ).label("review_outcome"),
            last.c.publication_version.label("prior_version"),
            last.c.revision.label("prior_revision"),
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
            select(type(row)).where(
                type(row).incident_id == row.incident_id,
                type(row).source_tenant_id == row.source_tenant_id,
            ),
            row.source_tenant_id,
            frozenset(),
        )
        old = (await db.execute(stmt)).one()
        row.work_owner, row.work_due_at = old.owner, old.due_at
    elif row.publication_version > 1:
        await _recover_assignment(db, row)
    row.work_floor = 0


async def _listed_target(
    db: AsyncSession, row: Cross, subject: str, settings: Settings, *, named: bool
) -> bool:
    """定向交接须能核实名册。本人领取的存量工作在未配置名册时仍按已有授权处理。"""
    tenant = row.source_tenant_id
    roster = settings.soc_investigators
    if roster is None:
        if named:
            return False
    elif subject not in configured_investigators(roster).get(tenant, frozenset()):
        return False
    acl = settings.soc_device_grants
    if acl is None:
        return True
    devices = configured_grants(acl).get((tenant, subject), frozenset())
    return bool(
        devices
        and await db.scalar(
            select(Cross.incident_id).where(
                Cross.incident_id == row.incident_id,
                Cross.source_tenant_id == tenant,
                Cross.publication_version == row.publication_version,
                permission(Cross, tenant, devices),
            )
        )
    )


def _can_nominate(settings: Settings, scope: frozenset[str] | None) -> bool:
    # 只有发起人的受信会话给出设备限制时，不能假设其他人也有相同的设备集合。
    return settings.soc_investigators is not None and (
        scope is None or settings.soc_device_grants is not None
    )


async def _operations(
    db: AsyncSession, record: Row[Any], subject: str, settings: Settings
) -> tuple[list[str], str | None]:
    """详情与实际提交共用操作判定，交接认领不恢复旧版复核结论。"""
    if not record.can_work:
        return [], None
    state = record.work_state
    if state == "resolved":
        return ["reopen"], None
    actions: list[str] = []
    assigned = record.assignee if state == "escalated" else record.owner
    if state == "escalated":
        if record.sender == subject:
            actions.extend(("withdraw", "reassign"))
        elif not assigned or subject == assigned:
            actions.append("claim")
    elif not assigned:
        actions.extend(("claim", "escalate"))
    elif assigned == subject:
        if state == "reviewed" and record.review_outcome in (
            "no_action",
            "response_required",
            "risk_accepted",
        ):
            actions.append("resolve")
        actions.extend(("review", "release", "escalate"))

    cause = None
    if assigned and assigned != subject and subject != record.sender:
        if record.overdue:
            cause = "overdue"
        elif not await _listed_target(
            db, record[0], assigned, settings, named=state == "escalated"
        ):
            cause = "assignment_unavailable"
        if cause:
            actions.append("takeover")
    return actions, cause


async def detail(db: AsyncSession, record: Row[Any], principal: Principal) -> dict[str, Any]:
    task = view(record, principal.subject)
    settings = get_settings()
    actions, basis = await _operations(db, record, principal.subject, settings)
    can_nominate = _can_nominate(settings, grants(principal))
    task.update(
        operations=[op for op in actions if op != "reassign" or can_nominate],
        can_nominate=can_nominate and bool(set(actions) & {"escalate", "reassign"}),
        sender=record.sender,
        takeover_basis=basis,
        review_outcome=record.review_outcome,
    )
    return task


def _visible(
    principal: Principal, incident: str, scope: frozenset[str] | None
) -> tuple[ColumnElement[bool], ...]:
    tenant = principal.tenant_id
    return (
        Cross.incident_id == incident,
        Cross.source_tenant_id == tenant,
        current_evidence(Cross.observation_ids),
        permission(Cross, tenant, scope),
    )


async def _snapshot(
    db: AsyncSession,
    principal: Principal,
    incident: str,
    request: _Version,
    scope: frozenset[str] | None,
    *,
    lock: bool,
) -> Row[Any]:
    if not investigator(principal, get_settings()):
        raise HTTPException(403, "无调查办理权限")
    where = _visible(principal, incident, scope)
    # 先锁案件再读最新日志。并发领取或改派必须看到等待期间追加的记录。
    if lock and not await db.scalar(select(Cross.incident_id).where(*where).with_for_update()):
        raise HTTPException(404, "案件不可访问")
    stmt, *_ = projection(
        Cross,
        select(Cross)
        .options(defer(Cross.weak_context), defer(Cross.timeline))
        .where(*where)
        .execution_options(populate_existing=True),
        principal.tenant_id,
        scope,
    )
    record = (await db.execute(stmt)).first()
    if record is None or not record.can_work:
        raise HTTPException(404, "案件不可访问")
    if (
        record[0].publication_version != request.publication_version
        or (record.work_revision or 0) != request.revision
    ):
        raise HTTPException(409, "案件或调查状态已变更")
    return record


async def _verify_target(
    db: AsyncSession, record: Row[Any], principal: Principal, settings: Settings, target: str
) -> None:
    if (
        target == principal.subject
        or target == record.assignee
        or not _can_nominate(settings, grants(principal))
        or not await _listed_target(db, record[0], target, settings, named=True)
    ):
        raise HTTPException(422, "接手人须为另一名在册且具备本案全部设备权限的调查员")


async def verify_nomination(
    db: AsyncSession, principal: Principal, incident: str, request: Nomination
) -> dict[str, str]:
    """只校验指定的接手人，不提供站点名册枚举。提交时重新加锁核验。"""
    scope = grants(principal)
    settings = get_settings()
    record = await _snapshot(db, principal, incident, request, scope, lock=False)
    actions, _ = await _operations(db, record, principal.subject, settings)
    if not set(actions) & {"escalate", "reassign"}:
        raise HTTPException(409, "当前状态不允许交接")
    await _verify_target(db, record, principal, settings, request.assignee)
    return {"assignee": request.assignee}


def _check_fields(decision: Decision) -> None:
    op, reason = decision.operation, decision.reason
    if (op != "claim" and sum(c.isalnum() for c in reason) < 4) or "\x00" in reason:
        raise HTTPException(422, "请填写至少四个有效文字或数字的调查依据")
    if decision.assignee and op not in ("escalate", "reassign"):
        raise HTTPException(422, "交接对象仅适用于升级或改派")
    if op == "reassign" and not decision.assignee:
        raise HTTPException(422, "改派须指定新的接手人")
    if (op == "review") != (decision.outcome is not None):
        raise HTTPException(422, "复核须明确给出结论，其他操作不得指定结论")
    if op != "resolve" and (decision.follow_up_self or decision.follow_up_ticket):
        raise HTTPException(422, "后续责任仅用于办结")


def _resolution(decision: Decision, subject: str, outcome: str) -> dict[str, Any]:
    ticket = decision.follow_up_ticket
    details = dict(outcome=outcome, reviewer=subject)
    if outcome == "response_required":
        if not decision.follow_up_self and ticket is None:
            raise HTTPException(422, "要求处置的调查须明确责任人或后续工单")
        if decision.follow_up_self:
            details["follow_up_owner"] = subject
        if ticket is not None:
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]{2,95}", ticket) or not re.search(
                r"[0-9]", ticket
            ):
                raise HTTPException(422, "请提供有效的后续工单编号")
            details["follow_up_ticket"] = ticket
    elif ticket is not None or decision.follow_up_self:
        raise HTTPException(422, "当前结论无需后续处置")
    return details


async def transition(
    db: AsyncSession, principal: Principal, incident_id: str, decision: Decision
) -> dict[str, Any]:
    tenant, subject = principal.tenant_id, principal.subject
    scope = grants(principal)
    settings = get_settings()
    policy = (settings.soc_investigators, settings.soc_device_grants)
    record = await _snapshot(db, principal, incident_id, decision, scope, lock=True)
    row = record[0]
    _check_fields(decision)
    op = decision.operation
    allowed, basis = await _operations(db, record, subject, settings)
    if op not in allowed:
        raise HTTPException(409, "当前状态或交接对象不允许此操作，请刷新案件")
    if decision.assignee:
        await _verify_target(db, record, principal, settings, decision.assignee)
    details: dict[str, Any] = {}
    if record.work_state == "escalated" or op == "takeover":
        details.update(
            previous_owner=record.owner,
            previous_assignee=record.assignee,
            previous_sender=record.sender,
            prior_version=record.prior_version,
            prior_revision=record.prior_revision,
        )
    owner: str | None = subject
    if op in ("claim", "withdraw", "takeover"):
        state = "investigating"
        if op == "takeover":
            details["takeover_basis"] = basis
    elif op == "reopen":
        owner, state = None, "reopened"
    elif op in ("escalate", "reassign"):
        details.update(from_owner=subject, assignee=decision.assignee)
        owner, state = None, "escalated"
    elif op == "release":
        owner, state = None, "open"
    elif op == "review":
        details["outcome"] = decision.outcome
        state = "reviewed"
    elif op == "resolve":
        details.update(_resolution(decision, subject, record.review_outcome))
        state = "resolved"
    else:
        raise HTTPException(409, "当前状态不允许此操作")
    row.work_owner = owner
    db.add(
        Log(
            source_tenant_id=tenant,
            incident_id=incident_id,
            publication_version=decision.publication_version,
            revision=decision.revision + 1,
            operation=op,
            actor=subject,
            owner=owner,
            state=state,
            reason=decision.reason,
            details=details,
            created_at=datetime.now(UTC),
        )
    )
    await db.flush()
    now = get_settings()
    if (
        not await db.scalar(
            select(Cross.incident_id).where(*_visible(principal, incident_id, scope))
        )
        or grants(principal) != scope
        or not investigator(principal, now)
        or policy != (now.soc_investigators, now.soc_device_grants)
    ):
        raise HTTPException(409, "设备授权、名册或证据已变更")
    return {
        "state": state,
        "revision": decision.revision + 1,
        "publication_version": decision.publication_version,
    }
