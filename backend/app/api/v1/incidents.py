"""Investigation cases. They reference evidence and do not create security events."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy import ColumnElement, Select, and_, func, literal, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import defer

from app.api.v1.dashboard_scope import mark_scope
from app.api.v1.deps import _get_session_factory
from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal, require_roles
from app.core.config import Settings, get_settings
from app.db import models as orm
from app.services import business_scope, cross_context, cross_domain_case, investigation_queue
from app.services import incident_work as work
from app.services.incident_publication import current_evidence


async def _private_response(response: Response) -> None:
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
    queue_snapshot: str | None = None
    queue_changed: bool = False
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
    value: dict[str, Any] = {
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
    scope = business_scope.scope_for(principal)
    if scope and scope[1] is not None:
        return scope[0], scope[1]
    return None


def _check_scope(principal: Principal, expected: tuple[str, frozenset[str]] | None) -> None:
    if _scope(principal) != expected:
        raise HTTPException(403, "设备授权已变更")


def _device_grants(
    principal: Principal, device: str | None, settings: Settings | None = None
) -> frozenset[str] | None:
    scope = business_scope.scope_for(principal, settings)
    devices = scope[1] if scope else None
    if devices is not None and device is not None and device not in devices:
        raise HTTPException(404, "设备不可用")
    return devices


def _retired_permission(scope: tuple[str, frozenset[str]]) -> ColumnElement[bool]:
    record = orm.IncidentRevision
    tenant, devices = scope
    return or_(
        and_(record.family == "probe", record.scope_key.in_(devices)),
        and_(
            record.family == "cross",
            cross_context.identity_readable(record.snapshot["identity_scope"], devices),
            cross_context.readable(record.snapshot["observation_ids"], tenant, devices),
        ),
    )


def _linked_events(tenant: str | None, devices: frozenset[str] | None) -> Select[tuple[str, str]]:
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
        .where(obs.source_tenant_id == tenant)
    )
    if tenant is not None:
        query = query.where(business_scope.event_filter((tenant, devices)))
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
    queue_snapshot: Annotated[
        str | None, Query(min_length=32, max_length=32, pattern="^[A-Za-z0-9_-]+$")
    ] = None,
) -> IncidentListResponse:
    scope = _scope(principal)
    if tenant_id is not None and tenant_id != principal.tenant_id:
        raise HTTPException(403, "组织未授权")
    tenant = principal.tenant_id
    devices = scope[1] if scope else None
    aliases = {cross_context.fingerprint(d): d for d in devices} if devices is not None else None
    start = (page - 1) * page_size
    investigate = work.investigate_scope(principal)
    if since and until and since > until:
        raise HTTPException(422, "起始时间晚于结束时间")
    if any(
        "\x00" in text for text in (device, account, rule, asset, investigator, event_id) if text
    ):
        raise HTTPException(422, "无效的过滤条件")
    async with session_factory() as session:
        # 计数、三类结果与分页共享一个已提交快照，避免读到同一次撤回的前后两版。
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})

        def filtered(
            table: type[orm.CrossDomainIncident],
        ) -> tuple[Select[Any], ColumnElement[str], ColumnElement[bool]]:
            filters: list[ColumnElement[bool]] = [
                table.source_tenant_id == tenant,
                current_evidence(table.observation_ids),
            ]
            query: Select[Any] = select(table).options(
                defer(table.weak_context), defer(table.timeline)
            )
            if devices is not None:
                filters.append(work.permission(table, tenant, devices))
            query, last, status, late = work.projection(table, query, tenant, investigate)
            if device:
                filters.append(
                    table.identity_scope["device_fingerprints"].contains(
                        [cross_context.fingerprint(device)]
                    )
                )
            if account:
                filters.append(table.account_id == account)
            if rule:
                filters.append(table.sequence_ids.contains([rule]))
            if asset:
                filters.append(table.timeline.contains([{"evidence": {"object_class": asset}}]))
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
                filters.append(
                    or_(
                        query.selected_columns.owner == investigator,
                        query.selected_columns.assignee == investigator,
                    )
                )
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

        cross = orm.CrossDomainIncident
        plans = {cross: filtered(cross)}
        queue: list[str] = []
        token, changed = None, False
        totals: dict[str, int] = {}
        if priority:

            def keys(table: type[orm.CrossDomainIncident]) -> Select[Any]:
                query, status, late = plans[table]
                return query.with_only_columns(
                    table.incident_id,
                    table.publication_version.label("version"),
                    status.label("state"),
                    query.selected_columns.work_revision.label("revision"),
                    table.last_seen,
                    (status == "resolved").label("closed"),
                    (status == "escalated").label("escalated"),
                    late.label("late"),
                    work.score(table).label("score"),
                    maintain_column_froms=True,
                )

            combined = keys(cross).add_columns(literal("cross").label("family")).subquery()
            queue, counts, token, changed = await investigation_queue.page_of(
                session,
                combined,
                principal=principal,
                devices=devices,
                filters=[
                    device,
                    account,
                    rule,
                    asset,
                    investigator,
                    state,
                    risk,
                    overdue,
                    since,
                    until,
                    event_id,
                ],
                page=page,
                size=page_size,
                token=queue_snapshot,
            )
            totals = {"cross": counts[1]}

        async def fetch(
            table: type[orm.CrossDomainIncident],
        ) -> tuple[int, list[tuple[orm.CrossDomainIncident, dict[str, Any]]]]:
            query = plans[table][0]
            count = (
                totals["cross"]
                if priority
                else await session.scalar(
                    select(func.count()).select_from(
                        query.with_only_columns(
                            table.incident_id, maintain_column_froms=True
                        ).subquery()
                    )
                )
            )
            if priority:
                query = query.where(table.incident_id.in_(queue or [""]))
            else:
                query = (
                    query.order_by(table.last_seen.desc(), table.incident_id)
                    .offset(start)
                    .limit(page_size)
                )
            rows = (await session.execute(query)).all()
            return int(count or 0), [(r[0], work.view(r, principal.subject)) for r in rows]

        incident_total = 0
        pending_total = 0
        pending_rows: list[dict[str, Any]] = []
        cross_domain_total, cross_rows = await fetch(cross)
    _check_scope(principal, scope)
    return IncidentListResponse(
        queue_snapshot=token,
        queue_changed=changed,
        queue_order=queue,
        incidents=[],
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


async def _detail(
    db: AsyncSession, table: type[orm.CrossDomainIncident], query: Select[Any], principal: Principal
) -> tuple[orm.CrossDomainIncident, dict[str, Any]] | None:
    investigate = work.investigate_scope(principal)
    query = query.where(work.permission(table, principal.tenant_id, work.grants(principal)))
    query, *_ = work.projection(table, query, principal.tenant_id, investigate)
    result = (await db.execute(query)).first()
    if not result:
        return None
    item = result[0]
    task = await work.detail(db, result, principal)
    task["history"] = await work.history(db, item)
    return item, task


@router.post("/incidents/{incident_id}/work-assignee")
async def verify_assignee(
    incident_id: str,
    nomination: work.Nomination,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
) -> dict[str, str]:
    async with session_factory() as db, db.begin():
        return await work.verify_nomination(db, principal, incident_id, nomination)


@router.post("/incidents/{incident_id}/work")
async def update_work(
    incident_id: str,
    decision: work.Decision,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
) -> dict[str, Any]:
    async with session_factory() as db, db.begin():
        return await work.transition(db, principal, incident_id, decision)


@router.get("/incidents/behavior-coverage")
async def get_behavior_coverage(
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    device: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
) -> dict[str, Any]:
    """按当前组织汇总账号、业务、上传、模型和影子规则状态。"""
    from app.services.behavior_coverage import snapshot

    devices = _device_grants(principal, device, settings)
    scope = (principal.tenant_id, devices) if principal.tenant_id else None
    mark_scope(response, principal, scope)
    async with session_factory() as session:
        return await snapshot(
            session,
            tenant_id=principal.tenant_id,
            devices=devices,
            device_id=device,
        )


@router.get("/incidents/audit-health")
async def get_audit_health(
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    device: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
) -> dict[str, Any]:
    from app.ingestion.trusted_audit import source_health

    devices = _device_grants(principal, device, settings)
    scope = (principal.tenant_id, devices) if principal.tenant_id else None
    mark_scope(response, principal, scope)
    async with session_factory() as session:
        return await source_health(
            session,
            None,
            device_id=device,
            tenant_id=principal.tenant_id,
            devices=devices,
        )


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

    tenant = principal.tenant_id
    devices = _device_grants(principal, device)
    table = orm.CrossDomainIncident
    async with session_factory() as session:
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        version = await session.scalar(
            select(table.publication_version).where(
                table.incident_id == incident_id,
                table.source_tenant_id == tenant,
                current_evidence(table.observation_ids),
                work.permission(table, tenant, devices),
                table.identity_scope["device_fingerprints"].contains(
                    [cross_context.fingerprint(device)]
                ),
            )
        )
        if version is None:
            raise HTTPException(404, "案件或设备不可用")
        if version != publication_version:
            raise HTTPException(409, "案件版本已变更")
        result = await source_health(
            session, None, device_id=device, tenant_id=tenant, devices=devices
        )
    return result


@router.get("/cross-domain-incidents/{incident_id}")
async def get_cross_domain_incident(
    incident_id: str,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    weak_after: Annotated[str | None, Query(max_length=1024)] = None,
    weak_limit: Annotated[int, Query(ge=1, le=100)] = 50,
    background_page: Annotated[int, Query(ge=1, le=2**31 - 1)] = 1,
    context_version: Annotated[int | None, Query(ge=1, le=2**63 - 1)] = None,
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
        result = await _detail(session, case, query, principal)
        if result is None:
            raise HTTPException(404, "案件不存在")
        row, task = result
        if (
            background_page > 1 or context_version is not None
        ) and context_version != row.context_version:
            raise HTTPException(409, "背景记录已更新，请重新读取")
        background = await cross_domain_case.background_page(
            session, row, background_page, 10, devices
        )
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
        linked: set[str] = set()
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
        "background": background,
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
    async with session_factory() as session:
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        case = orm.CrossDomainIncident
        query = select(case).where(
            case.incident_id == incident_id,
            case.source_tenant_id == principal.tenant_id,
            current_evidence(case.observation_ids),
        )
        result = await _detail(session, case, query, principal)
        if result is None:
            raise HTTPException(404, "案件不存在")
        row, task = result
    return IncidentDetail(
        publication_version=row.publication_version,
        incident_id=row.incident_id,
        title=row.title,
        device_id=row.account_id,
        first_seen=row.first_seen.isoformat(),
        last_seen=row.last_seen.isoformat(),
        work=task,
        evidence_strength=row.risk_level,
        case_version=str(row.publication_version),
        file_path="",
        boot_id="",
        timeline=list(row.timeline or []),
        observation_ids=list(row.observation_ids or []),
        source_object_ids=list(row.source_object_ids or []),
        security_event_ids=[],
        candidate_ids=list(row.candidate_ids or []),
    )


@router.get("/incidents/{incident_id}/work-history")
async def get_work_history(
    incident_id: str,
    version: Annotated[int, Query(ge=1, le=2**63 - 1)],
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    before: Annotated[int | None, Query(ge=1, le=2**31 - 1)] = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> dict[str, Any]:
    tenant = principal.tenant_id
    table = orm.CrossDomainIncident
    current = select(table.incident_id).where(
        table.source_tenant_id == tenant,
        table.incident_id == incident_id,
        table.publication_version == version,
        current_evidence(table.observation_ids),
    )
    retired = select(orm.IncidentRevision.incident_id).where(
        orm.IncidentRevision.source_tenant_id == tenant,
        orm.IncidentRevision.incident_id == incident_id,
        orm.IncidentRevision.revision == version,
    )
    scope = _scope(principal)
    if scope is not None:
        current = current.where(work.permission(table, tenant, scope[1]))
        retired = retired.where(_retired_permission(scope))
    async with session_factory() as db:
        await db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        if not await db.scalar(current) and not await db.scalar(retired):
            raise HTTPException(404, "案件版本不可访问")
        from types import SimpleNamespace

        row = SimpleNamespace(
            incident_id=incident_id, publication_version=version, source_tenant_id=tenant
        )
        rows = await work.history(db, row, before, limit + 1)
    _check_scope(principal, scope)
    return {
        "history": rows[:limit],
        "before": rows[limit - 1]["revision"] if len(rows) > limit else None,
    }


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
    record = orm.IncidentRevision
    # 只看同一组织、同一案号和发布版的已完成结论。重算后绝不作为当前研判返回。
    review = orm.IncidentModelReview
    previous = (
        select(review.result["conclusion"].astext.label("conclusion"), review.simulated)
        .where(
            record.family == "cross",
            review.source_tenant_id == record.source_tenant_id,
            review.incident_id == record.incident_id,
            review.publication_version == record.revision,
            review.state == "completed",
        )
        .order_by(review.finished_at.desc(), review.review_id.desc())
        .limit(1)
        .correlate(record)
        .lateral()
    )
    stmt = (
        select(
            record.revision,
            previous.c.conclusion,
            previous.c.simulated,
            record.reason,
            record.retired_at,
            record.retired_by,
            record.snapshot["observation_ids"].label("observation_ids"),
            record.snapshot["candidate_ids"].label("candidate_ids"),
            # 只显示该修订自身的风险及变更类别，不跨越后续版本的可见范围。
            record.snapshot["risk_score"].label("risk_score"),
            record.snapshot["risk_level"].label("risk_level"),
            record.snapshot["risk_reasons"].label("risk_reasons"),
            record.snapshot["baseline_state"]["policy_version"].label("policy_version"),
            record.snapshot["revision_causes"].label("revision_causes"),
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
        .outerjoin(previous, literal(True))
        .where(
            record.source_tenant_id == (scope[0] if scope else principal.tenant_id),
            record.incident_id == incident_id,
        )
        .order_by(record.revision.desc())
        .limit(limit + 1)
    )
    if scope:
        stmt = stmt.where(_retired_permission(scope))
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
                "risk_score": row.risk_score,
                "risk_level": row.risk_level,
                "risk_reasons": row.risk_reasons or [],
                "policy_version": row.policy_version,
                "revision_causes": row.revision_causes or [],
                "review_conclusion": row.conclusion,
                "review_simulated": row.simulated,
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
) -> Any:
    scope = _scope(principal)
    async with session_factory() as session:
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
    _check_scope(principal, scope)
    raise HTTPException(404, "待核批次不可访问")
