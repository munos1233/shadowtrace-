"""Investigation cases. They reference evidence and do not create security events."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import defer

from app.api.v1.deps import _get_session_factory
from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal, require_roles
from app.core.probe_access import PROBE_PRODUCTS, probe_access_policy
from app.db import models as orm
from app.services import cross_context, cross_domain_case, pending_activity
from app.services import incident_work as work
from app.services.incident_model_review import case_version
from app.services.incident_publication import current_evidence


async def _private_response(response: Response):
    response.headers["Cache-Control"] = "private, no-store"


router = APIRouter(dependencies=[Depends(_private_response)])


class IncidentSummary(BaseModel):
    publication_version: int
    incident_id: str
    title: str
    device_id: str
    first_seen: str
    last_seen: str
    relation_codes: list[str] = Field(default_factory=list)
    order_status: str | None = None
    work: dict[str, Any] = Field(default_factory=dict)
    evidence_strength: str
    missing_steps: list[str] = Field(default_factory=list)


class IncidentDetail(IncidentSummary):
    case_version: str
    file_path: str
    boot_id: str
    timeline: list[dict[str, Any]]
    observation_ids: list[str]
    source_object_ids: list[str]
    context_alerts: list[dict[str, str]] = Field(default_factory=list)
    context_limited: bool = False
    security_event_ids: list[str]
    candidate_ids: list[str]


class IncidentListResponse(BaseModel):
    queue_order: list[str] = Field(default_factory=list)
    incidents: list[IncidentSummary]
    pending: list[dict[str, Any]]
    cross_domain: list[dict[str, Any]] = Field(default_factory=list)
    incident_total: int = 0
    pending_total: int = 0
    cross_domain_total: int = 0
    page: int = 1
    page_size: int = 50


def _cross_identity_scope(
    row: orm.CrossDomainIncident, aliases: dict[str, str] | None
) -> dict[str, Any]:
    """只返回案件已冻结的指纹和当前授权模式，避免把未授权设备线索带出接口。"""
    raw = row.identity_scope
    value = {
        k: raw[k]
        for k in (
            "authority",
            "session_instance",
            "strength",
            "trusted_device_fingerprint",
            "probe_device_fingerprints",
            "device_fingerprints",
        )
        if isinstance(raw, dict) and k in raw
    }
    fingerprints = value.get("device_fingerprints")
    if not isinstance(fingerprints, list):
        fingerprints = []
    value["device_fingerprints"] = [item for item in fingerprints if isinstance(item, str)]
    if aliases is not None:
        for key in ("device_fingerprints", "probe_device_fingerprints"):
            value[key] = [fp for fp in value.get(key, []) if isinstance(fp, str) and fp in aliases]
        if value.get("trusted_device_fingerprint") not in aliases:
            value["trusted_device_fingerprint"] = None
    value["device_ids"] = [aliases[key] for key in value["device_fingerprints"]] if aliases else []
    value["authorization_mode"] = "explicit_devices" if aliases is not None else "tenant_wide"
    return value


def _cross_risk_fields(row: orm.CrossDomainIncident) -> dict[str, Any]:
    reasons = row.risk_reasons if isinstance(row.risk_reasons, list) else []
    baseline = row.baseline_state if isinstance(row.baseline_state, dict) else {}
    return {
        "risk_score": row.risk_score,
        "risk_level": row.risk_level,
        "risk_reasons": [item for item in reasons if isinstance(item, str)],
        "baseline_state": baseline,
    }


def _scope(principal: Principal) -> tuple[str, frozenset[str]] | None:
    try:
        policy = probe_access_policy()
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "设备授权配置不可用") from exc
    if policy is None:
        from app.core.config import get_settings

        if get_settings().is_production():
            raise HTTPException(503, "设备授权配置缺失")
        return None
    if principal.tenant_id != policy.tenant_id:
        raise HTTPException(403, "组织未授权")
    return policy.tenant_id, policy.grants_for(principal).read


def _check_scope(principal, expected):
    # 请求期间权限发生变化时，不返回用旧授权取出的证据。
    if _scope(principal) != expected:
        raise HTTPException(403, "设备授权已变更，请重新读取")


def _summary(row: orm.ProbeIncident, task=None) -> IncidentSummary:
    return IncidentSummary(
        work=task or {},
        publication_version=row.publication_version,
        incident_id=row.incident_id,
        title=row.title,
        device_id=row.device_id,
        first_seen=row.first_seen.isoformat(),
        last_seen=row.last_seen.isoformat(),
        relation_codes=[s["relation_code"] for s in row.timeline if s.get("relation_code")],
        order_status=next((s["order_status"] for s in row.timeline if s.get("order_status")), None),
        evidence_strength=row.evidence_strength,
        missing_steps=list(row.missing_steps or []),
    )


def _linked_events(tenant, devices):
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


@router.get("/incidents", response_model=IncidentListResponse)
async def list_incidents(
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    tenant_id: Annotated[str | None, Query(max_length=128)] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
    device: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    account: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    rule: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    asset: Annotated[str | None, Query(min_length=1, max_length=512)] = None,
    investigator: Annotated[str | None, Query(min_length=1, max_length=256)] = None,
    state: Literal["open", "investigating", "reviewed", "escalated", "resolved", "reopened"]
    | None = None,
    risk: Literal["critical", "high", "medium", "low"] | None = None,
    overdue: bool = False,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    priority: bool = False,
    event_id: Annotated[str | None, Query(min_length=1, max_length=256)] = None,
) -> IncidentListResponse:
    scope = _scope(principal)
    if tenant_id is not None and tenant_id != principal.tenant_id:
        raise HTTPException(403, "组织未授权")
    tenant = principal.tenant_id
    devices = scope[1] if scope else None
    aliases = {cross_context.fingerprint(d): d for d in devices} if devices is not None else None
    start = (page - 1) * page_size
    investigate = work.grants(principal) if principal.has_any_role([ROLE_ANALYST]) else frozenset()
    if since and until and since > until:
        raise HTTPException(422, "起始时间晚于结束时间")
    if any(
        "\x00" in text for text in (device, account, rule, asset, investigator, event_id) if text
    ):
        raise HTTPException(422, "无效的过滤条件")
    async with session_factory() as session:
        # 计数、三类结果与分页共享一个已提交快照，避免读到同一次撤回的前后两版。
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})

        def filtered(table):
            filters = [table.source_tenant_id == tenant, current_evidence(table.observation_ids)]
            query = select(table)
            if table is orm.CrossDomainIncident:
                query = query.options(defer(table.weak_context), defer(table.timeline))
                if devices is not None:
                    filters.append(cross_context.readable(table.observation_ids, tenant, devices))
            elif devices is not None:
                filters.append(table.device_id.in_(devices))
            query, last, status, late = work.projection(table, query, tenant, investigate)
            if device:
                filters.append(
                    table.identity_scope["device_fingerprints"].contains(
                        [cross_context.fingerprint(device)]
                    )
                    if table is orm.CrossDomainIncident
                    else table.device_id == device
                )
            if table is orm.CrossDomainIncident:
                if account:
                    filters.append(table.account_id == account)
                if rule:
                    filters.append(table.sequence_ids.contains([rule]))
                if asset:
                    filters.append(table.timeline.contains([{"evidence": {"object_class": asset}}]))
            else:
                if account:
                    filters.append(False)
                if rule:
                    filters.append(table.timeline.contains([{"relation_code": rule}]))
                if asset:
                    filters.append(table.file_path == asset)
            if event_id:
                filters.append(
                    _linked_events(tenant, devices)
                    .where(
                        orm.SecurityEvent.event_id == event_id,
                        table.observation_ids.op("?")(orm.BehaviorObservation.observation_id),
                    )
                    .correlate(table)
                    .exists()
                )
            if investigator:
                filters.append(last.owner == investigator)
            if state:
                filters.append(status == state)
            if risk:
                filters.append(work.grade(table) == risk)
            if overdue:
                filters.append(late)
            if since:
                filters.append(table.last_seen >= since)
            if until:
                filters.append(table.first_seen <= until)
            return query.where(*filters), status, late

        case, cross = orm.ProbeIncident, orm.CrossDomainIncident
        plans = {table: filtered(table) for table in (case, cross)}
        queue = []
        if priority:
            # 仅合并已授权的轻量引用，统一分页后才读取两类案件的展示字段。
            def keys(table):
                query, status, late = plans[table]
                return query.with_only_columns(
                    table.incident_id,
                    table.last_seen,
                    (status == "resolved").label("closed"),
                    (status == "escalated").label("escalated"),
                    late.label("late"),
                    work.score(table).label("score"),
                    maintain_column_froms=True,
                )

            combined = keys(case).union_all(keys(cross)).subquery()
            c = combined.c
            queue = list(
                await session.scalars(
                    select(c.incident_id)
                    .order_by(
                        c.closed,
                        c.escalated.desc(),
                        c.late.desc(),
                        c.score.desc(),
                        c.last_seen.desc(),
                        c.incident_id,
                    )
                    .offset(start)
                    .limit(page_size)
                )
            )

        async def fetch(table):
            query = plans[table][0]
            count = await session.scalar(
                select(func.count()).select_from(
                    query.with_only_columns(
                        table.incident_id, maintain_column_froms=True
                    ).subquery()
                )
            )
            if priority:
                query = query.where(table.incident_id.in_(queue))
            else:
                query = (
                    query.order_by(table.last_seen.desc(), table.incident_id)
                    .offset(start)
                    .limit(page_size)
                )
            rows = (await session.execute(query)).all()
            return count, [(r[0], work.view(r, principal.subject)) for r in rows]

        incident_total, incident_rows = await fetch(case)
        pending_total, pending_rows = 0, []
        if not any(
            (account, rule, asset, investigator, state, risk, overdue, since, until, event_id)
        ):
            visible = devices
            if device:
                visible = frozenset({device}) if devices is None else devices & {device}
            pending_total, pending_rows = await pending_activity.page(
                session, tenant, visible, start, page_size
            )
        cross_domain_total, cross_rows = await fetch(cross)
    _check_scope(principal, scope)
    return IncidentListResponse(
        queue_order=queue,
        incidents=[_summary(row, task) for row, task in incident_rows],
        cross_domain=[
            {
                "incident_id": row.incident_id,
                "publication_version": row.publication_version,
                "work": task,
                "title": row.title,
                "account_id": row.account_id,
                "first_seen": row.first_seen.isoformat(),
                "last_seen": row.last_seen.isoformat(),
                "sequence_ids": list(row.sequence_ids or []),
                "identity_scope": _cross_identity_scope(row, aliases),
                **_cross_risk_fields(row),
            }
            for row, task in cross_rows
        ],
        pending=pending_rows,
        incident_total=incident_total,
        pending_total=pending_total,
        cross_domain_total=cross_domain_total,
        page=page,
        page_size=page_size,
    )


async def _detail(db, table, query, principal):
    investigate = work.grants(principal) if principal.has_any_role([ROLE_ANALYST]) else frozenset()
    query, *_ = work.projection(table, query, principal.tenant_id, investigate)
    result = (await db.execute(query)).first()
    if not result:
        return None
    item = result[0]
    task = work.view(result, principal.subject)
    task["history"] = await work.history(db, item)
    return item, task


@router.post("/incidents/{incident_id}/work")
async def update_work(
    incident_id: str,
    decision: work.Decision,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
) -> dict[str, Any]:
    async with session_factory() as db, db.begin():
        return await work.transition(db, principal, incident_id, decision)


@router.get("/cross-domain-incidents/{incident_id}/coverage")
async def get_case_coverage(
    incident_id: str,
    device: Annotated[str, Query(min_length=1, max_length=128)],
    publication_version: Annotated[int, Query(ge=1, le=2**63 - 1)],
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
) -> dict[str, Any]:
    """单独加载当前设备的业务审计接入状态。它不参与案件版本和风险判定。"""
    from app.ingestion.trusted_audit import source_health

    scope = _scope(principal)
    if not scope or device not in scope[1]:
        raise HTTPException(404, "案件或设备不可用")
    tenant, devices = scope
    table = orm.CrossDomainIncident
    async with session_factory() as session:
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        version = await session.scalar(
            select(table.publication_version).where(
                table.incident_id == incident_id,
                table.source_tenant_id == tenant,
                current_evidence(table.observation_ids),
                cross_context.readable(table.observation_ids, tenant, devices),
                table.identity_scope["device_fingerprints"].contains(
                    [cross_context.fingerprint(device)]
                ),
            )
        )
        if version is None:
            raise HTTPException(404, "案件或设备不可用")
        if version != publication_version:
            raise HTTPException(409, "案件版本已变更")
        try:
            policy = probe_access_policy()
        except (ValueError, OSError) as exc:
            raise HTTPException(503, "设备授权配置不可用") from exc
        if (
            policy is None
            or policy.tenant_id != tenant
            or device not in policy.grants_for(principal).read
        ):
            raise HTTPException(403, "设备授权已变更")
        result = await source_health(session, policy, device_id=device)
    _check_scope(principal, scope)
    return result


@router.get("/cross-domain-incidents/{incident_id}")
async def get_cross_domain_incident(
    incident_id: str,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    weak_after: Annotated[str | None, Query(max_length=1024)] = None,
    weak_limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> dict[str, Any]:
    scope = _scope(principal)
    tenant = principal.tenant_id
    devices = scope[1] if scope else None
    aliases = {cross_context.fingerprint(d): d for d in devices} if devices is not None else None
    async with session_factory() as session:
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        case = orm.CrossDomainIncident
        query = (
            select(case)
            .options(defer(case.weak_context))
            .where(
                case.incident_id == incident_id,
                case.source_tenant_id == tenant,
                current_evidence(case.observation_ids),
            )
        )
        if devices is not None:
            query = query.where(cross_context.readable(case.observation_ids, tenant, devices))
        result = await _detail(session, case, query, principal)
        if result is None:
            raise HTTPException(404, "案件不存在")
        row, task = result
        after = None
        if weak_after is not None:
            try:
                key = json.loads(weak_after)
                if not isinstance(key, list) or len(key) != 4:
                    raise ValueError
                cid, version, stamp, oid = key
                dt = datetime.fromisoformat(stamp)
                if not dt.tzinfo or not isinstance(oid, str) or not oid or "\x00" in oid:
                    raise ValueError
                oid.encode("utf-8")
                if (
                    cid != incident_id
                    or type(version) is not int
                    or version != row.publication_version
                ):
                    raise HTTPException(409, "案件版本已变更，请重新读取")
                after = dt, oid
            except (ValueError, TypeError, RecursionError) as exc:
                raise HTTPException(422, "弱上下文分页参数无效") from exc
        linked = set()
        if any(step["relation"] == "端侧同会话" for step in row.timeline):
            for offset in range(0, len(row.observation_ids), 1024):
                linked.update(
                    await session.scalars(
                        _linked_events(tenant, devices).where(
                            orm.BehaviorObservation.observation_id.in_(
                                row.observation_ids[offset : offset + 1024]
                            )
                        )
                    )
                )
        window = await cross_context.published_window(session, row)
        context, more = await cross_domain_case.weak_page(
            session,
            window,
            weak_limit,
            devices=devices,
            after=after,
        )
    _check_scope(principal, scope)
    cursor = (
        json.dumps(
            [
                incident_id,
                row.publication_version,
                context[-1]["observed_at"],
                context[-1]["source_id"],
            ]
        )
        if more
        else None
    )
    return {
        "incident_id": row.incident_id,
        "publication_version": row.publication_version,
        "title": row.title,
        "account_id": row.account_id,
        "timeline": list(row.timeline or []),
        "work": task,
        "security_event_ids": sorted(linked),
        "weak_context": context,
        "weak_context_count": len(context),
        "weak_context_next": cursor,
        "sequence_ids": list(row.sequence_ids or []),
        "candidate_ids": list(row.candidate_ids or []),
        "identity_scope": _cross_identity_scope(row, aliases),
        **_cross_risk_fields(row),
    }


@router.get("/incidents/{incident_id}", response_model=IncidentDetail)
async def get_incident(
    incident_id: str,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
) -> IncidentDetail:
    scope = _scope(principal)
    from app.services import probe_mapping_context

    async with session_factory() as session:
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        case = orm.ProbeIncident
        query = select(case).where(
            case.incident_id == incident_id,
            case.source_tenant_id == principal.tenant_id,
            current_evidence(case.observation_ids),
        )
        if scope:
            query = query.where(case.device_id.in_(scope[1]))
        result = await _detail(session, case, query, principal)
        if result is None:
            raise HTTPException(404, "案件不存在")
        row, task = result
        alerts, limited = await probe_mapping_context.for_case(session, row)
    _check_scope(principal, scope)
    summary = _summary(row, task)
    return IncidentDetail(
        **summary.model_dump(),
        context_alerts=alerts,
        context_limited=limited,
        case_version=case_version(row),
        file_path=row.file_path,
        boot_id=row.boot_id,
        timeline=list(row.timeline or []),
        observation_ids=list(row.observation_ids or []),
        source_object_ids=list(row.source_object_ids or []),
        security_event_ids=list(row.security_event_ids or []),
        candidate_ids=list(row.candidate_ids or []),
    )


@router.get("/incidents/{incident_id}/revisions")
async def get_incident_revisions(
    incident_id: str,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    before: Annotated[int | None, Query(ge=1)] = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> dict[str, Any]:
    """只读历史。只按证据版本关联旧结论，不返回可用于确认的请求参数。"""
    scope = _scope(principal)
    record, review = orm.IncidentRevision, orm.ProbeIncidentReview
    stmt = (
        select(
            record.revision,
            record.reason,
            record.retired_at,
            record.retired_by,
            record.snapshot["observation_ids"].label("observation_ids"),
            record.snapshot["candidate_ids"].label("candidate_ids"),
            review.conclusion,
            select(work.Log.state)
            .where(
                work.Log.incident_id == record.incident_id,
                work.Log.source_tenant_id == record.source_tenant_id,
                work.Log.publication_version == record.revision,
            )
            .order_by(work.Log.revision.desc())
            .limit(1)
            .scalar_subquery()
            .label("work_state"),
        )
        .select_from(record)
        .outerjoin(
            review,
            (record.family == "probe")
            & (record.incident_id == review.incident_id)
            & (record.case_version == review.case_version),
        )
        .where(
            record.source_tenant_id == (scope[0] if scope else principal.tenant_id),
            record.incident_id == incident_id,
        )
        .order_by(record.revision.desc())
        .limit(limit + 1)
    )
    if scope:
        stmt = stmt.where(
            or_(
                and_(record.family == "probe", record.scope_key.in_(scope[1])),
                and_(
                    record.family == "cross",
                    cross_context.readable(
                        record.snapshot["observation_ids"],
                        scope[0],
                        scope[1],
                    ),
                ),
            )
        )
    if before is not None:
        stmt = stmt.where(record.revision < before)
    async with session_factory() as db:
        rows = (await db.execute(stmt)).all()
    _check_scope(principal, scope)
    return {
        "history": [
            {
                "revision": row.revision,
                "current": False,
                "reason": row.reason,
                "retired_at": row.retired_at.isoformat(),
                "retired_by": row.retired_by,
                "observation_ids": row.observation_ids,
                "candidate_ids": row.candidate_ids,
                "review_conclusion": row.conclusion,
                "work_state": row.work_state,
            }
            for row in rows[:limit]
        ],
        "before": rows[limit - 1].revision if len(rows) > limit else None,
    }


@router.get("/incidents/pending/{batch_id}")
async def pending_sources(
    batch_id: str,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    page: Annotated[int, Query(ge=1, le=10000000)] = 1,
    page_size: Annotated[int, Query(ge=1, le=64)] = 32,
):
    scope = _scope(principal)
    async with session_factory() as session:
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        result = await pending_activity.members(
            session,
            principal.tenant_id,
            scope[1] if scope else None,
            batch_id,
            (page - 1) * page_size,
            page_size,
        )
    _check_scope(principal, scope)
    if not result["total"]:
        raise HTTPException(404, "待核批次不可访问")
    return result
