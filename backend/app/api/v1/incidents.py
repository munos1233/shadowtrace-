"""Investigation cases. They reference evidence and do not create security events."""

from __future__ import annotations

import json
from datetime import datetime
from types import SimpleNamespace
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy import and_, func, literal, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import defer

from app.api.v1.deps import _get_session_factory
from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal, require_roles
from app.core.probe_access import probe_access_policy
from app.db import models as orm
from app.services import (
    cross_context,
    cross_domain_case,
    file_activity_case,
    investigation_queue,
    investigation_search,
    pending_activity,
)
from app.services import incident_work as work
from app.services.incident_model_review import case_version
from app.services.incident_publication import current_evidence
from app.services.risk_verdict_projection import assessment_values, detection_severity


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
    queue_snapshot: str | None = None
    queue_changed: bool = False
    alerts: list[dict[str, Any]] = Field(default_factory=list)
    alert_total: int = 0
    export_rows: list[dict[str, Any]] = Field(default_factory=list)
    queue_order: list[str] = Field(default_factory=list)
    incidents: list[IncidentSummary]
    pending: list[dict[str, Any]]
    cross_domain: list[dict[str, Any]] = Field(default_factory=list)
    incident_total: int = 0
    pending_total: int = 0
    cross_domain_total: int = 0
    file_activity: list[dict[str, Any]] = Field(default_factory=list)
    file_activity_total: int = 0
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


def _alert_severity(item):
    return detection_severity(
        {
            "severity": item.initial_grade,
            "normalized": {"probe_severity": item.probe_grade},
        }
    )


def _alert_score(item):
    return assessment_values(item.assessment, item.risk_score, None)["assessment_score"]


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
    priority: bool = True,
    event_id: Annotated[str | None, Query(min_length=1, max_length=256)] = None,
    queue_snapshot: Annotated[
        str | None, Query(min_length=32, max_length=32, pattern="^[A-Za-z0-9_-]+$")
    ] = None,
    export_page: bool = False,
) -> IncidentListResponse:
    scope = _scope(principal)
    if tenant_id is not None and tenant_id != principal.tenant_id:
        raise HTTPException(403, "组织未授权")
    tenant = principal.tenant_id
    devices = scope[1] if scope else None
    aliases = {cross_context.fingerprint(d): d for d in devices} if devices is not None else None
    if (queue_snapshot or export_page) and not priority:
        raise HTTPException(422, "快照和导出仅用于调查队列")
    start = min((page - 1) * page_size, 2**31 - 1 - page_size)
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

        matches = await investigation_search.facets(session, tenant, devices, device, rule, asset)

        def filtered(table):
            def linked(event_ids):
                if table is work.Urgent:
                    return table.event_id.in_(event_ids)
                return (
                    work.linked_events(tenant, devices)
                    .where(
                        orm.SecurityEvent.event_id.in_(event_ids),
                        table.observation_ids.op("?")(orm.BehaviorObservation.observation_id),
                    )
                    .correlate(table)
                    .exists()
                )

            def source_match(key):
                if matches is None or key not in matches.c:
                    return False
                return linked(select(matches.c.event_id).where(matches.c[key]))

            filters = [
                table.source_tenant_id == tenant,
                work.standalone(tenant, devices)
                if table is work.Urgent
                else current_evidence(table.observation_ids),
            ]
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
                    filters.append(
                        or_(table.sequence_ids.contains([rule]), source_match("rule_match"))
                    )
                if asset:
                    filters.append(
                        or_(
                            source_match("asset_match"),
                            *(
                                table.timeline.contains([{"evidence": {key: asset}}])
                                for key in ("object_class", "resource_alias", "destination_alias")
                            ),
                        )
                    )
            elif table is work.Urgent:
                if account or (asset and not asset.startswith("/")):
                    # 告警无可信账号或业务别名，不能从目录名推导。
                    filters.append(False)
                elif matches is not None:
                    required = [
                        matches.c[k] for k in ("rule_match", "asset_match") if k in matches.c
                    ]
                    filters.append(linked(select(matches.c.event_id).where(*required)))
            else:
                if account:
                    filters.append(False)
                if rule:
                    filters.append(
                        or_(
                            table.timeline.contains([{"relation_code": rule}]),
                            source_match("rule_match"),
                        )
                    )
                if asset:
                    filters.append(or_(table.file_path == asset, source_match("asset_match")))
            if event_id:
                filters.append(linked([event_id]))
            if investigator:
                filters.append(or_(last.owner == investigator, last.assignee == investigator))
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
        token, changed = None, False
        totals = {}
        urgent = work.Urgent
        if priority:
            plans[urgent] = filtered(urgent)
            names = {case: "probe", cross: "cross", urgent: "alert"}

            # 仅合并已授权的轻量引用，统一分页后才读取展示字段。
            def keys(table):
                query, status, late = plans[table]
                return query.with_only_columns(
                    table.incident_id,
                    literal(names[table]).label("family"),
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

            combined = keys(case).union_all(keys(cross), keys(urgent)).subquery()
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
            totals = dict(zip(names, counts, strict=True))

        policy = probe_access_policy()

        async def fetch(table):
            query = plans[table][0]
            count = (
                totals[table]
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
                query = query.where(table.incident_id.in_(queue))
            else:
                query = (
                    query.order_by(table.last_seen.desc(), table.incident_id)
                    .offset(start)
                    .limit(page_size)
                )
            rows = (await session.execute(query)).all()
            return count, [(r[0], work.view(r, principal.subject, policy)) for r in rows]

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
        alert_total, alert_rows = await fetch(urgent) if priority else (0, [])
        if priority:
            if event_id:
                for alert, task in alert_rows:
                    task["history"] = await work.history(session, alert)
                    await work.add_pending(session, alert, task, principal)
            _check_scope(principal, scope)
            if principal.has_any_role([ROLE_ANALYST]) and work.grants(principal) != investigate:
                raise HTTPException(403, "调查权限已变更")
            session.expunge_all()
            await session.commit()
    _check_scope(principal, scope)
    exported = {}
    if export_page:
        for name, rows in (("probe", incident_rows), ("cross", cross_rows), ("alert", alert_rows)):
            for item, task in rows:
                exported[item.incident_id] = dict(
                    incident_id=item.incident_id,
                    kind=name,
                    event_id=item.event_id if name == "alert" else None,
                    device_id=item.device_id if name != "cross" else None,
                    publication_version=item.publication_version,
                    state=task["state"],
                    owner=task["owner"],
                    due_at=task["due_at"],
                    priority_level=task["priority_level"],
                    priority_score=task["priority_score"],
                    detection_severity=_alert_severity(item) if name == "alert" else None,
                    assessment_score=_alert_score(item) if name == "alert" else None,
                    sequence_risk_score=item.risk_score if name == "cross" else None,
                    revision=task["revision"],
                )
    return IncidentListResponse(
        export_rows=[exported[k] for k in queue] if export_page else [],
        alerts=[
            dict(
                incident_id=item.incident_id,
                event_id=item.event_id,
                device_id=item.device_id,
                publication_version=item.publication_version,
                title=item.title,
                detection_severity=_alert_severity(item),
                assessment_score=_alert_score(item),
                first_seen=item.first_seen.isoformat(),
                last_seen=item.last_seen.isoformat(),
                work=task,
            )
            for item, task in alert_rows
        ],
        alert_total=alert_total,
        queue_changed=changed,
        queue_snapshot=token,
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


@router.get("/incidents/file-activity")
async def list_file_activity(
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    device: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    directory: Annotated[str | None, Query(min_length=1, max_length=512)] = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 50,
) -> dict[str, Any]:
    """按设备、启动实例和目录查看文件活动案件，写者未知仍可见。"""
    scope = _scope(principal)
    devices = scope[1] if scope else None
    if device and devices is not None and device not in devices:
        raise HTTPException(404, "设备或文件活动不可用")
    if since and until and since > until:
        raise HTTPException(422, "起始时间晚于结束时间")
    query = select(orm.ProbeFileActivityCase).where(
        orm.ProbeFileActivityCase.source_tenant_id == principal.tenant_id
    )
    if devices is not None:
        query = query.where(orm.ProbeFileActivityCase.device_id.in_(devices))
    if device:
        query = query.where(orm.ProbeFileActivityCase.device_id == device)
    if directory:
        query = query.where(orm.ProbeFileActivityCase.directory == directory)
    if since:
        query = query.where(orm.ProbeFileActivityCase.last_seen >= since)
    if until:
        query = query.where(orm.ProbeFileActivityCase.first_seen <= until)
    async with session_factory() as db:
        total = await db.scalar(select(func.count()).select_from(query.subquery())) or 0
        rows = (
            await db.scalars(
                query.order_by(
                    orm.ProbeFileActivityCase.last_seen.desc(),
                    orm.ProbeFileActivityCase.activity_id,
                )
                .offset((page - 1) * page_size)
                .limit(page_size)
            )
        ).all()
    _check_scope(principal, scope)
    return {
        "items": [file_activity_case.case_view(row) for row in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "scope": "device_authorized" if devices is not None else "tenant",
    }


@router.get("/incidents/file-activity/{activity_id}")
async def get_file_activity(
    activity_id: Annotated[str, Path(min_length=1, max_length=128)],
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
) -> dict[str, Any]:
    scope = _scope(principal)
    devices = scope[1] if scope else None
    async with session_factory() as db:
        query = select(orm.ProbeFileActivityCase).where(
            orm.ProbeFileActivityCase.activity_id == activity_id,
            orm.ProbeFileActivityCase.source_tenant_id == principal.tenant_id,
        )
        if devices is not None:
            query = query.where(orm.ProbeFileActivityCase.device_id.in_(devices))
        row = await db.scalar(query)
    if row is None:
        raise HTTPException(404, "文件活动案件不存在")
    _check_scope(principal, scope)
    return file_activity_case.case_view(row)


async def _detail(db, table, query, principal):
    investigate = work.grants(principal) if principal.has_any_role([ROLE_ANALYST]) else frozenset()
    query, *_ = work.projection(table, query, principal.tenant_id, investigate)
    result = (await db.execute(query)).first()
    if not result:
        return None
    item = result[0]
    task = work.view(result, principal.subject, probe_access_policy())
    task["history"] = await work.history(db, item)
    await work.add_pending(db, item, task, principal)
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
        if devices is not None:
            query = query.where(cross_context.readable(case.observation_ids, tenant, devices))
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
        linked = set()
        if any(step["relation"] == "端侧同会话" for step in row.timeline):
            for offset in range(0, len(row.observation_ids), 1024):
                linked.update(
                    await session.scalars(
                        work.linked_events(tenant, devices).where(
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


@router.get("/incidents/{incident_id}/work-history")
async def get_work_history(
    incident_id: str,
    version: Annotated[int, Query(ge=1, le=2**63 - 1)],
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    before: Annotated[int | None, Query(ge=1, le=2**31 - 1)] = None,
    limit: Annotated[int, Query(ge=1, le=50)] = 20,
) -> dict[str, Any]:
    scope = _scope(principal)
    tenant = principal.tenant_id
    record = orm.IncidentRevision
    table = work.Cross if incident_id.startswith("cdinc-") else work.Probe
    if incident_id.startswith("alert-"):
        table = work.Urgent
        # 紧急告警并案或办结后，仍按不可变来源引用检查旧工作记录。
        current = select(work.Event.event_id).where(
            work.Event.event_id == incident_id[6:],
            work.Event.investigation_version >= version,
            work.ref["source_tenant_id"].astext == tenant,
            work.ref["source_product"].astext.in_(work.PROBE_PRODUCTS),
        )
        if scope:
            current = current.where(work.ref["connector_id"].astext.in_(scope[1]))
    else:
        current = select(table.incident_id).where(
            table.source_tenant_id == tenant,
            table.incident_id == incident_id,
            table.publication_version == version,
            current_evidence(table.observation_ids),
        )
        if scope:
            current = current.where(work.permission(table, *scope))
    retired = select(record.incident_id).where(
        record.source_tenant_id == tenant,
        record.incident_id == incident_id,
        record.revision == version,
    )
    if scope:
        retired = retired.where(_revision_access(record, scope))
    async with session_factory() as db:
        if not await db.scalar(current) and not await db.scalar(retired):
            raise HTTPException(404, "案件版本不可访问")
        row = SimpleNamespace(
            incident_id=incident_id, publication_version=version, source_tenant_id=tenant
        )
        rows = await work.history(db, row, before, limit + 1)
    _check_scope(principal, scope)
    return {
        "history": rows[:limit],
        "before": rows[limit - 1]["revision"] if len(rows) > limit else None,
    }


def _revision_access(record, scope):
    return or_(
        and_(record.family == "probe", record.scope_key.in_(scope[1])),
        and_(
            record.family == "cross",
            cross_context.readable(record.snapshot["observation_ids"], *scope),
        ),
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
            record.family,
            record.snapshot["candidate_evidence"].label("candidate_evidence"),
            record.snapshot["risk_score"].label("risk_score"),
            record.snapshot["risk_level"].label("risk_level"),
            record.snapshot["risk_reasons"].label("risk_reasons"),
            record.snapshot["baseline_state"].label("baseline_state"),
            review.conclusion,
            select(
                func.jsonb_build_object(
                    "state", work.Log.state, "actor", work.Log.actor, "reason", work.Log.reason
                )
            )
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
        stmt = stmt.where(_revision_access(record, scope))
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
                "work_state": (row.work_state or {}).get("state"),
                **(
                    {
                        "risk_score": row.risk_score,
                        "risk_level": row.risk_level,
                        "risk_reasons": row.risk_reasons or [],
                        "baseline_state": row.baseline_state or {},
                        "candidate_evidence": row.candidate_evidence or {},
                        "unavailable_candidate_ids": [
                            cid
                            for cid in row.candidate_ids or []
                            if cid not in (row.candidate_evidence or {})
                        ],
                        "last_review": row.work_state,
                    }
                    if row.family == "cross"
                    else {}
                ),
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
