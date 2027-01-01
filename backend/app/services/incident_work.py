"""端侧案件和业务案件共用人工调查状态。仅追加操作记录，无权修改事件、审核或下发。"""

import re
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any, Literal

from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, case, false, func, literal, select, true, tuple_

from app.core.auth import ROLE_ANALYST, Principal
from app.core.config import Settings, configured_grants, configured_investigators, get_settings
from app.core.probe_access import PROBE_PRODUCTS, probe_access_policy
from app.db import models as orm
from app.services import business_scope
from app.services.cross_context import identity_readable, readable
from app.services.incident_publication import current_evidence

Log = orm.IncidentWorkLog
Duty = orm.IncidentObligation
Cross = orm.CrossDomainIncident
Probe = orm.ProbeIncident
SLA = {"critical": 15, "high": 60, "medium": 240, "low": 1440}


def linked_events(tenant, devices):
    # 只把主观察绑定到原始事件。弱线索、同名来源及其他设备不能借用事件入口。
    event, obs = orm.SecurityEvent, orm.BehaviorObservation
    ref = event.creation_source_ref
    query = (
        select(event.event_id, obs.observation_id)
        .select_from(obs)
        .join(
            event,
            and_(
                ref["source_tenant_id"].astext == obs.source_tenant_id,
                ref["connector_id"].astext == obs.connector_id,
                ref["source_product"].astext == obs.source_product,
                ref["source_kind"].astext == obs.source_kind,
                ref["source_object_id"].astext == obs.source_object_id,
            ),
        )
        .where(obs.source_tenant_id == tenant, obs.source_product.in_(PROBE_PRODUCTS))
    )
    if devices is not None:
        query = query.where(obs.connector_id.in_(devices))
    return query


Event = orm.SecurityEvent
ref = Event.creation_source_ref
seen = func.coalesce(Event.occurred_at, Event.created_at)


class Urgent(orm.Base):
    """映射到已有告警，无新事件、自动处置或异步复制窗口。"""

    __table__ = (
        select(
            Event.event_id,
            (literal("alert-") + Event.event_id).label("incident_id"),
            Event.investigation_version.label("publication_version"),
            Event.title,
            Event.severity,
            Event.risk_score,
            Event.raw_alert_snapshot[("normalized", "probe_severity")].astext.label("probe_grade"),
            Event.raw_alert_snapshot["severity"].astext.label("initial_grade"),
            Event.event_context_snapshot["risk_assessment"].label("assessment"),
            ref["source_tenant_id"].astext.label("source_tenant_id"),
            ref["connector_id"].astext.label("device_id"),
            Event.created_at,
            seen.label("first_seen"),
            seen.label("last_seen"),
        )
        .where(
            ref["source_product"].astext.in_(PROBE_PRODUCTS),
            tuple_(ref["source_tenant_id"].astext, Event.event_id).in_(
                select(ref["source_tenant_id"].astext, Event.event_id)
                .where(
                    ref["source_product"].astext.in_(PROBE_PRODUCTS),
                    Event.severity.in_(("critical", "high")),
                    Event.status != "closed",
                    Event.closed_at.is_(None),
                )
                .union(
                    select(Duty.source_tenant_id, Duty.event_id).where(Duty.pending.is_(True))
                )
            ),
            ~select(1)
            .where(
                orm.ProbeInvestigationGroup.source_tenant_id == ref["source_tenant_id"].astext,
                orm.ProbeInvestigationGroup.split.is_(False),
                orm.ProbeInvestigationGroup.primary_event_id != Event.event_id,
                orm.ProbeInvestigationGroup.member_event_ids.op("?")(Event.event_id),
            )
            .correlate(Event)
            .exists(),
        )
        .subquery("urgent")
    )


def standalone(tenant, devices, *, has_probe: bool = True, has_cross: bool = True):
    # 只折叠到本人可见、仍然有效且强引用同一来源的案件，避免隐藏告警或泄露其他设备。
    def linked(table):
        q = (
            linked_events(tenant, devices)
            .join(table, table.observation_ids.op("?")(orm.BehaviorObservation.observation_id))
            .where(
                Event.event_id == Urgent.event_id,
                table.source_tenant_id == tenant,
                current_evidence(table.observation_ids),
            )
        )
        if table is Probe:
            q = q.where(Probe.device_id == Urgent.device_id)
        elif devices is not None:
            q = q.where(readable(table.observation_ids, tenant, devices))
        return q.correlate(Urgent).exists()

    clauses = []
    if has_probe:
        clauses.append(~linked(Probe))
    if has_cross:
        clauses.append(~linked(Cross))
    return and_(*clauses) if clauses else true()


async def _recover_assignment(db, row):
    # 关键事实撤回后又恢复时，只沿用同一主体验证过的分派和时限。
    rev = orm.IncidentRevision
    probe = isinstance(row, Probe)
    previous = await db.scalar(
        select(rev)
        .where(
            rev.source_tenant_id == row.source_tenant_id,
            rev.incident_id == row.incident_id,
            rev.family == ("probe" if probe else "cross"),
        )
        .order_by(rev.revision.desc())
        .limit(1)
    )
    if previous is None or previous.reason not in ("withdrawn", "object_unknown", "unsupported"):
        return
    old = previous.snapshot
    field = "device_id" if probe else "identity_scope"
    if old.get("identity_key") != row.identity_key or old.get(field) != getattr(row, field):
        return
    log = await db.scalar(
        entries(row.source_tenant_id, row.incident_id, previous.revision).limit(1)
    )
    row.work_owner = log.owner if log else old.get("work_owner")
    level = old.get("risk_level") or {"connect_confirmed": "high", "object_linked": "medium"}.get(
        old.get("evidence_strength"), "low"
    )
    if old.get("created_at"):
        row.work_due_at = datetime.fromisoformat(old["created_at"]) + timedelta(
            minutes=SLA.get(level, 1440)
        )
    if old.get("work_due_at"):
        due = datetime.fromisoformat(old["work_due_at"])
        row.work_due_at = min(due, row.work_due_at or due)


async def handoff(db, row, *, previous=False, observation_ids=()):
    """锁住原告警后移交负责人、时限和未决义务。原复核结论不随之移交。"""
    tenant = row.source_tenant_id
    if previous:
        stmt, *_ = projection(
            type(row), select(type(row)).where(type(row).incident_id == row.incident_id), tenant, ()
        )
        old = (await db.execute(stmt)).one()
        row.work_owner, row.work_due_at = old.owner, old.due_at
    elif row.publication_version > 1:
        await _recover_assignment(db, row)
    row.work_floor = 0
    if not observation_ids and isinstance(row, Probe):
        if not row.security_event_ids:
            return
        observation_ids = row.observation_ids
    if not observation_ids:
        return
    devices = {row.device_id} if isinstance(row, Probe) else None
    ids = (
        linked_events(tenant, devices)
        .with_only_columns(Event.event_id)
        .where(orm.BehaviorObservation.observation_id.in_(observation_ids))
    )
    q = (
        select(Event.event_id)
        .where(
            Event.event_id.in_(ids),
            and_(Event.severity.in_(("high", "critical")), Event.status != "closed")
            | select(1)
            .where(Duty.source_tenant_id == tenant, Duty.event_id == Event.event_id, Duty.pending)
            .correlate(Event)
            .exists(),
        )
        .order_by(Event.event_id)
    )
    locked = list(await db.scalars(q.with_for_update()))
    if not locked:
        return
    await attach_obligations(db, tenant, row.incident_id, locked)
    stmt, *_ = projection(Urgent, select(Urgent).where(Urgent.event_id.in_(locked)), tenant, ())
    for task in await db.execute(stmt.order_by("due_at", Urgent.event_id)):
        row.work_floor = max(row.work_floor or 0, task.priority)
        if not row.work_due_at or task.due_at < row.work_due_at:
            row.work_due_at = task.due_at
        if not previous and not row.work_owner and task.owner:
            row.work_owner = task.owner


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
        "waive",
        "withdraw",
        "reassign",
        "takeover",
    ]
    reason: str = Field(default="", max_length=500)
    assignee: str | None = Field(default=None, min_length=1, max_length=256)
    outcome: Literal["no_action", "risk_accepted", "response_required"] | None = None
    follow_up_self: bool = Field(default=False, strict=True)
    follow_up_ticket: str | None = Field(default=None, min_length=1, max_length=96)
    evidence_ref: str | None = Field(default=None, min_length=1, max_length=256)
    command_id: str | None = Field(default=None, min_length=1, max_length=256)


def investigator(principal: Principal, settings: Settings) -> bool:
    """名册只缩小已有的调查员角色或探针授权，不授予登录、读案或接单权限。"""
    subject, tenant = principal.subject, principal.tenant_id
    if (
        not tenant
        or not subject.isprintable()
        or not subject.strip()
        or subject != subject.strip()
        or len(subject) > 256
    ):
        return False
    policy = probe_access_policy()
    if policy is not None:
        if not policy.grants_for(principal).investigate:
            return False
    elif not principal.has_any_role([ROLE_ANALYST]):
        return False
    raw = settings.soc_investigators
    return raw is None or subject in configured_investigators(raw).get(tenant, frozenset())


def investigate_scope(principal: Principal) -> frozenset[str] | None:
    return grants(principal) if investigator(principal, get_settings()) else frozenset()


def permission(table, tenant, devices):
    if devices is None:
        return true()
    if not devices or tenant is None:
        return false()
    if table is Cross:
        return and_(
            identity_readable(table.identity_scope, devices),
            readable(table.observation_ids, tenant, devices),
        )
    return table.device_id.in_(devices)


def grade(table):
    if table is Urgent:
        return table.severity
    return case(
        (table.work_floor >= 95, "critical"),
        ((table.work_floor >= 75) & (_grade(table).in_(("low", "medium"))), "high"),
        else_=_grade(table),
    )


def _grade(table):
    if table is Cross:
        return table.risk_level
    return case(
        (table.evidence_strength == "connect_confirmed", "high"),
        (table.evidence_strength == "object_linked", "medium"),
        else_="low",
    )


def score(table):
    if table is Urgent:
        return case((table.severity == "critical", 95), else_=75)
    return func.greatest(table.work_floor, _score(table))


def _network_points(table):
    # 仅对已证实的同一连接区分方向和范围，连接不能证明内容上传。
    return case(
        (table.timeline.contains([{"relation_code": "connection", "direction": "outbound"}]), 6),
        else_=0,
    ) + case(
        (table.timeline.contains([{"relation_code": "connection", "network_scope": "global"}]), 5),
        else_=0,
    )


def _score(table):
    if table is Cross:
        return table.risk_score
    return case(
        (table.evidence_strength == "connect_confirmed", 70 + _network_points(table)),
        (
            table.evidence_strength == "object_linked",
            45
            + _network_points(table)
            + case((table.timeline.contains([{"relation_code": "connection"}]), 10), else_=0),
        ),
        else_=30,
    )


def latest(table):
    # 同一次索引定位同时取本版进度或最近一次人工交接。机器换版不会制造一次人工调查。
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


def expressions(table, log, required):
    current = log.publication_version == table.publication_version
    prior = log.revision.is_not(None)
    if table is not Urgent:
        prior = prior | table.work_owner.is_not(None)
    state = case(
        (and_(required, log.state == "resolved"), "reopened"),
        (current | (log.state == "escalated"), log.state),
        (prior | required, "reopened"),
        else_="open",
    )
    due = table.created_at + case(
        *[(grade(table) == level, timedelta(minutes=minutes)) for level, minutes in SLA.items()],
        else_=timedelta(days=1),
    )
    if table is not Urgent:
        due = func.least(due, table.work_due_at)
    overdue = and_(state != "resolved", due <= func.now())
    return state, due, overdue


async def attach_obligations(db, tenant, incident_id, event_ids):
    for duty in await db.scalars(
        select(Duty)
        .where(Duty.source_tenant_id == tenant, Duty.event_id.in_(event_ids))
        .order_by(Duty.command_id)
        .with_for_update()
    ):
        if incident_id not in duty.incident_ids:
            duty.incident_ids = [*duty.incident_ids, incident_id]


def projection(table, stmt, tenant, investigate):
    last = latest(table)
    # 单次 LATERAL 索引探测替代 5 处重复关联子查询，保持相同待核义务语义并大幅缩减规划开销。
    duty_lat = (
        select(literal(True).label("pending"))
        .where(
            Duty.source_tenant_id == table.source_tenant_id,
            Duty.incident_ids.contains(
                func.array_append(literal([], type_=Duty.incident_ids.type), table.incident_id)
            ),
            Duty.pending,
        )
        .limit(1)
        .correlate(table)
        .lateral("duty_pending")
    )
    required = func.coalesce(duty_lat.c.pending, False)
    state, due, overdue = expressions(table, last.c, required)
    current = last.c.publication_version == table.publication_version
    owner = (
        last.c.owner if table is Urgent else case((current, last.c.owner), else_=table.work_owner)
    )
    assignee = case((last.c.state == "escalated", last.c.details["assignee"].astext))
    sender = case(
        (
            last.c.state == "escalated",
            func.coalesce(last.c.details["from_owner"].astext, last.c.actor),
        )
    )
    review_outcome = case(
        (
            current & (last.c.state == "reviewed") & (last.c.operation == "review"),
            last.c.details["outcome"].astext,
        )
    )
    reviewer = case(
        (
            current & (last.c.state == "reviewed") & (last.c.operation == "review"),
            last.c.actor,
        )
    )
    allowed = permission(table, tenant, investigate)
    joined = table.__table__.outerjoin(last, true()).outerjoin(duty_lat, true())
    return (
        stmt.select_from(joined).add_columns(
            state.label("work_state"),
            due.label("due_at"),
            overdue.label("overdue"),
            owner.label("owner"),
            case((current, last.c.revision)).label("work_revision"),
            assignee.label("assignee"),
            sender.label("sender"),
            review_outcome.label("review_outcome"),
            reviewer.label("reviewer"),
            last.c.publication_version.label("prior_version"),
            last.c.revision.label("prior_revision"),
            required.label("response_required"),
            grade(table).label("level"),
            score(table).label("priority"),
            case((allowed, True), else_=False).label("can_work"),
        ),
        SimpleNamespace(owner=owner, assignee=assignee),
        state,
        overdue,
    )


def view(record, subject, policy):
    return {
        "independent_review": bool(
            policy and policy.independent_review and record.level in ("critical", "high")
        ),
        "assignee": record.assignee,
        "response_required": bool(record.response_required),
        "revision": record.work_revision or 0,
        "state": record.work_state,
        "owner": record.owner,
        "mine": record.owner == subject,
        "due_at": record.due_at.isoformat(),
        "overdue": record.overdue,
        "can_work": record.can_work,
        "risk_level": record.level,
        "risk_score": record.priority,
        "priority_level": record.level,
        "priority_score": record.priority,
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


async def history(db, row, before=None, limit=20):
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


async def add_pending(db, row, task, principal):
    if not task["response_required"] or not task["can_work"]:
        return
    access = _access(principal)
    duties = list(
        await db.scalars(
            select(Duty)
            .where(
                Duty.source_tenant_id == principal.tenant_id,
                Duty.pending,
                Duty.incident_ids.contains([row.incident_id]),
            )
            .order_by(Duty.command_id)
        )
    )
    if not access or any(d.binding.get("device_id") not in access.investigate for d in duties):
        task["can_work"] = False
        return
    task["pending_commands"] = [
        dict(
            command_id=d.command_id,
            operations=d.binding.get("operations"),
            can_waive=d.actor != principal.subject
            and not task["mine"]
            and d.binding["device_id"] in access.respond,
        )
        for d in duties
    ]
    task["evidence_refs"] = [row.event_id] if isinstance(row, Urgent) else row.observation_ids
    if _access(principal) != access:
        raise HTTPException(403, "调查权限已变更")


def _access(principal):
    try:
        policy = probe_access_policy()
    except (ValueError, OSError) as exc:
        raise HTTPException(503, "调查授权不可用") from exc
    return policy.grants_for(principal) if policy else None


def grants(principal):
    policy = probe_access_policy()
    if policy is not None:
        return policy.grants_for(principal).investigate
    return business_scope.grants(principal)


async def _listed_target(db, table, row, subject, settings, *, named: bool) -> bool:
    """定向交接须能核实名册或探针策略。"""
    tenant = row.source_tenant_id
    policy = probe_access_policy()
    if policy is not None:
        other = policy.subjects.get(subject)
        if not other or not other.investigate:
            return False
        roster = settings.soc_investigators
        if roster is not None and subject not in configured_investigators(roster).get(
            tenant, frozenset()
        ):
            return False
        cond = (
            table.event_id == row.event_id
            if table is Urgent
            else and_(
                table.incident_id == row.incident_id,
                table.source_tenant_id == tenant,
                table.publication_version == row.publication_version,
            )
        )
        return bool(
            await db.scalar(
                select(table.incident_id).where(cond, permission(table, tenant, other.investigate))
            )
        )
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
    cond = (
        table.event_id == row.event_id
        if table is Urgent
        else and_(
            table.incident_id == row.incident_id,
            table.source_tenant_id == tenant,
            table.publication_version == row.publication_version,
        )
    )
    return bool(
        devices
        and await db.scalar(
            select(table.incident_id).where(cond, permission(table, tenant, devices))
        )
    )


def _can_nominate(settings: Settings, scope: frozenset[str] | None, policy: Any) -> bool:
    if policy is not None:
        return True
    return settings.soc_investigators is not None and (
        scope is None or settings.soc_device_grants is not None
    )


async def _operations(db, table, record, subject: str, settings: Settings, policy: Any):
    """详情与实际提交共用操作判定，交接认领不恢复旧版复核结论。"""
    if not record.can_work:
        return [], None
    state = record.work_state
    if state == "resolved":
        return ["reopen"], None
    actions: list[str] = []
    assigned = record.assignee if state == "escalated" else record.owner
    independent = bool(
        policy and policy.independent_review and record.level in ("high", "critical")
    )
    valid_review = state == "reviewed" and record.review_outcome in (
        "no_action",
        "response_required",
        "risk_accepted",
    )
    if state == "escalated":
        if record.sender == subject:
            actions.extend(("withdraw", "reassign"))
        elif not assigned or subject == assigned:
            actions.append("claim")
    elif not assigned:
        actions.extend(("claim", "escalate"))
    elif assigned == subject:
        if valid_review and not independent:
            actions.append("resolve")
        actions.extend(("review", "release", "escalate"))
    if valid_review and independent and record.reviewer != subject and "resolve" not in actions:
        actions.append("resolve")
    if record.response_required and policy is not None and "waive" not in actions:
        actions.append("waive")

    cause = None
    if assigned and assigned != subject and subject != record.sender:
        if record.overdue:
            cause = "overdue"
        elif not await _listed_target(
            db, table, record[0], assigned, settings, named=state == "escalated"
        ):
            cause = "assignment_unavailable"
        if cause:
            actions.append("takeover")
    return actions, cause


async def detail(db, table, record, principal: Principal) -> dict[str, Any]:
    settings = get_settings()
    policy = probe_access_policy()
    task = view(record, principal.subject, policy)
    actions, basis = await _operations(db, table, record, principal.subject, settings, policy)
    can_nominate = _can_nominate(settings, grants(principal), policy)
    task.update(
        operations=[op for op in actions if op != "reassign" or can_nominate],
        can_nominate=can_nominate and bool(set(actions) & {"escalate", "reassign"}),
        sender=record.sender,
        takeover_basis=basis,
        review_outcome=record.review_outcome,
    )
    await add_pending(db, record[0], task, principal)
    if not task["can_work"]:
        task["operations"] = []
        task["can_nominate"] = False
    return task


def _check_fields(decision: Decision) -> None:
    op, reason = decision.operation, decision.reason
    if (op != "claim" and sum(c.isalnum() for c in reason) < 4) or any(
        "\x00" in field
        for field in (
            reason,
            decision.assignee or "",
            decision.command_id or "",
            decision.evidence_ref or "",
            decision.follow_up_ticket or "",
        )
    ):
        raise HTTPException(422, "请填写至少四个有效文字或数字的调查依据")
    if decision.assignee and op not in ("escalate", "reassign"):
        raise HTTPException(422, "交接对象仅适用于升级或改派")
    if op == "reassign" and not decision.assignee:
        raise HTTPException(422, "改派须指定新的接手人")
    if (op == "review") != (decision.outcome is not None):
        raise HTTPException(422, "复核须明确给出结论，其他操作不得指定结论")
    if decision.command_id and op not in ("review", "waive"):
        raise HTTPException(422, "命令引用仅限复核或豁免操作")
    if decision.evidence_ref and op != "waive":
        raise HTTPException(422, "变更依据仅限豁免操作")
    if op != "resolve" and (decision.follow_up_self or decision.follow_up_ticket):
        raise HTTPException(422, "后续责任仅用于办结")


def _resolution(decision: Decision, subject: str, outcome: str) -> dict[str, Any]:
    ticket = decision.follow_up_ticket
    details: dict[str, Any] = dict(outcome=outcome, reviewer=subject)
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


async def _verify_target(db, table, record, principal, settings, policy, target: str) -> None:
    if (
        target == principal.subject
        or target == record.assignee
        or not _can_nominate(settings, grants(principal), policy)
        or not await _listed_target(db, table, record[0], target, settings, named=True)
    ):
        raise HTTPException(422, "接手人须为另一名在册且具备本案全部设备权限的调查员")


async def _load_work_record(db, principal, incident_id: str, request: _Version, *, lock: bool):
    policy = probe_access_policy()
    settings = get_settings()
    tenant = principal.tenant_id
    if not investigator(principal, settings):
        raise HTTPException(403, "没有设备调查权限")
    access = _access(principal)
    if policy is not None:
        if not access or not access.investigate:
            raise HTTPException(403, "没有设备调查权限")
        scope: frozenset[str] | None = access.investigate
        read_scope = access.read
    else:
        scope = business_scope.grants(principal)
        read_scope = scope
    table = Cross if incident_id.startswith("cdinc-") else Probe
    if incident_id.startswith("alert-"):
        table = Urgent
        if lock:
            ev_q = select(Event.event_id).where(
                Event.event_id == incident_id[6:],
                ref["source_tenant_id"].astext == tenant,
            )
            if scope is not None:
                ev_q = ev_q.where(ref["connector_id"].astext.in_(scope))
            await db.scalar(ev_q.with_for_update())
        active = standalone(tenant, read_scope)
    else:
        active = current_evidence(table.observation_ids)
        if lock:
            lock_q = select(table.incident_id).where(
                table.incident_id == incident_id,
                table.source_tenant_id == tenant,
                active,
                permission(table, tenant, scope),
            )
            if not await db.scalar(lock_q.with_for_update()):
                raise HTTPException(404, "案件不可访问")
    conditions = (
        table.incident_id == incident_id,
        table.source_tenant_id == tenant,
        active,
        permission(table, tenant, scope),
    )
    stmt, *_ = projection(
        table,
        select(table).where(*conditions).execution_options(populate_existing=True),
        tenant,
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
    return table, record, conditions, scope, access, policy, settings


async def verify_nomination(db, principal, incident_id: str, request: Nomination) -> dict[str, str]:
    """只校验指定的接手人，不提供站点名册枚举。提交时重新加锁核验。"""
    table, record, _conds, _scope, _access_obj, policy, settings = await _load_work_record(
        db, principal, incident_id, request, lock=False
    )
    actions, _ = await _operations(db, table, record, principal.subject, settings, policy)
    if not set(actions) & {"escalate", "reassign"}:
        raise HTTPException(409, "当前状态不允许交接")
    await _verify_target(db, table, record, principal, settings, policy, request.assignee)
    return {"assignee": request.assignee}


def _required_target(response):
    target = [response["device_id"], response["event_id"], response["operations"]]
    if response.get("watch_digest"):
        target.append(response["watch_digest"])
    return target


async def _response(db, row, principal, scope, command):
    from app.adapters.contracts import get_endpoint_disposition_port

    disposition_port = get_endpoint_disposition_port()
    latest_approval = disposition_port.latest_approval
    pin = disposition_port.pin_approval
    from app.api.v1.connectors import _probe_receipt_views
    from app.core.probe_access import probe_action_digest

    deny = HTTPException(409, "未找到本版主证据对应的已审批命令")
    box = orm.DispositionOutbox
    tenant = principal.tenant_id
    stmt = (
        select(box)
        .join(Event, Event.event_id == box.event_id)
        .where(
            box.probe_command_id == command,
            box.probe_device_id.in_(scope),
            box.superseded_by_disposition_id.is_(None),
            ref["source_tenant_id"].astext == tenant,
            ref["connector_id"].astext == box.probe_device_id,
            ref["source_product"].astext.in_(PROBE_PRODUCTS),
        )
    )
    if isinstance(row, Urgent):
        stmt = stmt.where(box.event_id == row.event_id)
    else:
        linked = (
            linked_events(tenant, scope)
            .where(orm.BehaviorObservation.observation_id.in_(row.observation_ids))
            .subquery()
        )
        stmt = stmt.where(box.event_id.in_(select(linked.c.event_id)))
    outbox = await db.scalar(stmt.with_for_update(of=box))
    if not outbox:
        raise deny
    action = await db.get(orm.Action, outbox.action_id)
    approval = (
        await latest_approval(db, action) if action and action.event_id == outbox.event_id else None
    )
    body = outbox.probe_command_body or {}
    detail = (approval.detail or {}) if approval else {}
    if (
        not approval
        or not pin(approval)
        or pin(approval) != body.get("approval")
        or (detail.get("idempotency") or {}).get("operation") != "approve"
        or detail.get("probe_action_sha256") != probe_action_digest(action)
        or action.superseded_by_revision is not None
        or body.get("commandId", command) != command
    ):
        raise deny
    operations = [op.get("op") for op in body.get("operations", []) if isinstance(op, dict)]
    if operations and (
        len(operations) != len(body["operations"]) or operations != [action.tool_name]
    ):
        raise deny
    watch_digest = None
    if operations == ["UPDATE_WATCH_DIRS"]:
        from app.adapters.contracts import (
            EndpointCommandValidationError,
            get_endpoint_disposition_port,
            get_operation_catalog_port,
        )

        catalog_port = get_operation_catalog_port()
        _command_body = catalog_port.command_body
        validate_and_normalize_operation = catalog_port.validate_and_normalize_operation
        watch_target = get_endpoint_disposition_port().watch_readback_target

        # 重新审批后命令编号可变，但新增与移除共用操作名，必须核对方向和目录。
        try:
            approved, _ = _command_body(
                action.tool_name, action.parameters or {}, f"{action.target_type}:{action.target}"
            )
            normalized = validate_and_normalize_operation(action.tool_name, approved[0]["params"])
        except EndpointCommandValidationError as exc:
            raise deny from exc
        watch = watch_target(body["operations"][0])
        if not watch or watch != watch_target(normalized):
            raise deny
        watch_digest = watch[0]
    views = await _probe_receipt_views(
        outbox.probe_device_id,
        command_id=command,
        session_db=db,
        principal=principal,
        for_review=True,
    )
    view = views[0] if views else {}
    if view and view.get("event_id") != outbox.event_id:
        raise deny
    steps = view.get("results", [])
    verified = bool(
        operations
        and operations == [step.get("op") for step in steps]
        and outbox.probe_dispatch_state == "settled"
        and outbox.latest_writeback_status == "confirmed"
        and outbox.probe_claimed_at is not None
        and view.get("execution_verified")
        and view.get("current_effect_verified")
    )
    return dict(
        command_id=command,
        device_id=outbox.probe_device_id,
        event_id=outbox.event_id,
        action_id=outbox.action_id,
        approval_id=approval.approval_id,
        approval_cycle=approval.approval_cycle,
        operations=operations,
        watch_digest=watch_digest,
        target_digest=probe_action_digest(action),
        execution=view.get("execution_result", "unknown"),
        effective=verified,
        readbacks=[step.get("latest_readback", {}) for step in steps],
        evidence=[
            step["evidence_availability"] for step in steps if step.get("op") == "COLLECT_EVIDENCE"
        ],
    )


def binding(response: dict[str, Any]) -> dict[str, Any]:
    return {
        key: response.get(key)
        for key in (
            "command_id",
            "device_id",
            "event_id",
            "action_id",
            "approval_id",
            "approval_cycle",
            "operations",
            "watch_digest",
            "target_digest",
        )
    }


async def require_response(db, row, details, duties, actor):
    proof = details["response"]
    frozen = binding(proof)
    tenant = row.source_tenant_id
    prior = next((d for d in duties if d.command_id == proof["command_id"]), None)
    if prior:
        if prior.binding != frozen:
            raise HTTPException(409, "原命令的审批轮次或目标已变更")
        return
    ids = sorted({row.incident_id, "alert-" + proof["event_id"]})
    if duties:
        # 同目标重新审批可由显式复核替换。不同目标须先独立核销，禁止跨设备代偿。
        same = [d for d in duties if _required_target(d.binding) == _required_target(proof)]
        if len(same) != 1 or same[0].binding["action_id"] == proof["action_id"]:
            raise HTTPException(409, "不能替换其他目标或沿用原审批")
        previous = same[0]
        previous.pending = False
        duties.remove(previous)
        ids = sorted(set(previous.incident_ids) | set(ids))
        details["replaces"] = previous.binding
    duty = await db.get(Duty, (tenant, proof["command_id"]), with_for_update=True)
    if duty:
        if duty.binding != frozen or duty.pending:
            raise HTTPException(409, "命令已被其他调查绑定或审批已变更")
        duty.incident_ids, duty.actor, duty.pending = ids, actor, True
    else:
        duty = Duty(
            source_tenant_id=tenant,
            command_id=proof["command_id"],
            event_id=proof["event_id"],
            binding=frozen,
            incident_ids=ids,
            actor=actor,
            pending=True,
        )
        db.add(duty)
    duties.append(duty)


async def transition(db, principal, incident_id, decision):
    tenant, subject = principal.tenant_id, principal.subject
    table, record, conditions, scope, access, policy, settings = await _load_work_record(
        db, principal, incident_id, decision, lock=True
    )
    policy_snapshot = (settings.soc_investigators, settings.soc_device_grants)
    row = record[0]
    version = row.publication_version
    revision = record.work_revision or 0
    _check_fields(decision)
    op = decision.operation
    allowed, basis = await _operations(db, table, record, subject, settings, policy)
    if op != "waive" and op not in allowed:
        raise HTTPException(409, "当前状态或交接对象不允许此操作，请刷新案件")
    if decision.assignee:
        await _verify_target(db, table, record, principal, settings, policy, decision.assignee)
    duties = list(
        await db.scalars(
            select(Duty)
            .where(
                Duty.source_tenant_id == tenant,
                Duty.incident_ids.contains([incident_id]),
                Duty.pending,
            )
            .order_by(Duty.command_id)
            .with_for_update()
        )
    )
    if scope is not None and any(d.binding.get("device_id") not in scope for d in duties):
        raise HTTPException(403, "需要覆盖全部待处置设备的调查授权")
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
    last = recent.details if recent and (old or record.work_state == "escalated") else {}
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
    state = record.work_state
    if op in ("claim", "withdraw", "takeover"):
        state = "investigating"
        if op == "takeover":
            details["takeover_basis"] = basis
    elif op == "reopen":
        owner, state = None, "reopened"
    elif op in ("escalate", "reassign"):
        details.update(from_owner=subject, assignee=decision.assignee)
        owner, state = None, "escalated"
    elif op == "waive":
        if policy is None or access is None:
            raise HTTPException(403, "没有设备调查权限")
        duty = next((d for d in duties if d.command_id == decision.command_id), None)
        if not duty or not decision.evidence_ref:
            raise HTTPException(422, "必须指定待核命令和变更依据")
        if (
            duty.actor == subject
            or record.owner == subject
            or duty.binding["device_id"] not in access.respond
        ):
            raise HTTPException(403, "需由独立且具备处置权限的调查员确认")
        if decision.evidence_ref not in (
            [row.event_id] if table is Urgent else row.observation_ids
        ):
            raise HTTPException(409, "变更依据必须是本版主证据")
        duty.pending = False
        duties.remove(duty)
        details.update(waived=duty.binding, evidence_ref=decision.evidence_ref)
        owner = record.owner
        state = "reopened"
    elif op == "resolve":
        owner = record.owner
        independent = bool(
            policy and policy.independent_review and record.level in ("high", "critical")
        )
        if independent and record.reviewer == subject:
            raise HTTPException(409, "请按复核制度由独立复核人或负责人办结")
        if last.get("response") or duties:
            details.update(outcome=last.get("outcome", record.review_outcome), reviewer=record.reviewer)
            if last.get("response"):
                prior = last["response"]
                response = await _response(db, row, principal, scope, prior["command_id"])
                if any(
                    prior.get(key) != response[key]
                    for key in (
                        "device_id",
                        "event_id",
                        "action_id",
                        "approval_id",
                        "approval_cycle",
                        "operations",
                        "watch_digest",
                        "target_digest",
                    )
                ):
                    raise HTTPException(409, "命令或审批绑定已变更")
                details["response"] = response
            if last.get("outcome") == "response_required" and not details.get("response", {}).get(
                "effective"
            ):
                raise HTTPException(409, "需等待对应命令执行成功并取得有效的后续复核")
            if duties:
                if last.get("outcome") != "response_required" or not any(
                    duty.command_id == details.get("response", {}).get("command_id")
                    for duty in duties
                ):
                    raise HTTPException(409, "仍有待核实的处置要求")
                proofs = []
                for duty in duties:
                    proof = (
                        details["response"]
                        if duty.command_id == details["response"]["command_id"]
                        else await _response(db, row, principal, scope, duty.command_id)
                    )
                    if not proof["effective"] or binding(proof) != duty.binding:
                        raise HTTPException(409, "待核命令未满足冻结审批或持续效果")
                    proofs.append(proof)
                if len(proofs) > 1:
                    details["verified_responses"] = [
                        p for p in proofs if p["command_id"] != details["response"]["command_id"]
                    ]
                for duty in duties:
                    duty.pending = False
                duties.clear()
        elif policy is not None and record.review_outcome == "response_required":
            raise HTTPException(409, "需等待对应命令执行成功并取得有效的后续复核")
        else:
            details.update(_resolution(decision, subject, record.review_outcome))
        state = "resolved"
    elif op == "release":
        owner, state = None, "open"
    elif op == "review":
        outcome = decision.outcome
        if policy is not None:
            if outcome == "response_required" and not decision.command_id:
                raise HTTPException(422, "要求处置时必须引用命令")
            if decision.command_id:
                details["response"] = await _response(db, row, principal, scope, decision.command_id)
            if outcome == "response_required" and (
                not details["response"]["operations"]
                or not set(details["response"]["operations"])
                <= {"ISOLATE_HOST", "RELEASE_HOST_ISOLATION", "UPDATE_WATCH_DIRS"}
            ):
                raise HTTPException(422, "此操作无可验证的持续效果，只可用作调查记录")
        details["outcome"] = outcome
        state = "reviewed"
    else:
        raise HTTPException(409, "当前状态不允许此操作")
    if op == "review":
        if duties and details["outcome"] != "response_required":
            raise HTTPException(409, "已有待核实的处置要求")
        if policy is not None and details["outcome"] == "response_required":
            await require_response(db, row, details, duties, subject)
    if duties or policy is not None:
        details["response_required"] = bool(duties)
    if duties:
        details["required_target"] = _required_target(duties[0].binding)
        details["required_commands"] = [d.command_id for d in duties]
    if table is not Urgent and op != "waive":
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
            reason=decision.reason,
            details=details,
            created_at=datetime.now(UTC),
        )
    )
    await db.flush()
    # 告警已降级或关闭时，最后一项义务履行后会自然离开待办。仍复查锁定的原事件与权限。
    check = select(table.incident_id).where(*conditions)
    if table is Urgent and op in ("waive", "resolve") and not duties:
        check = select(Event.event_id).where(
            Event.event_id == row.event_id,
            Event.investigation_version == version,
            ref["source_tenant_id"].astext == tenant,
            *(
                (ref["connector_id"].astext.in_(scope),)
                if scope is not None
                else ()
            ),
        )
    now = get_settings()
    if (
        not await db.scalar(check)
        or _access(principal) != access
        or policy != probe_access_policy()
        or grants(principal) != scope
        or not investigator(principal, now)
        or policy_snapshot != (now.soc_investigators, now.soc_device_grants)
    ):
        raise HTTPException(409, "设备授权、名册或证据已变更")
    return {"state": state, "revision": revision + 1, "publication_version": version}
