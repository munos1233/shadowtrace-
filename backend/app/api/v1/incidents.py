"""Investigation cases. They reference evidence and do not create security events."""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from pydantic import AwareDatetime, BaseModel, Field
from sqlalchemy import and_, func, literal, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import defer

from app.api.v1.deps import _get_session_factory
from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal, require_roles
from app.core.probe_access import PROBE_PRODUCTS, probe_access_policy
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


async def _attach_file_event_ids(db, tenant_id: str, rows, views):
    sources_by_case: dict[str, list[str]] = {}
    source_ids: set[str] = set()
    for row in rows:
        members = await file_activity_case.case_members(db, row)
        ids = [str(item["source_object_id"]) for item in members if item.get("source_object_id")]
        if not ids:
            ids = [str(source_id) for source_id in (row.source_object_ids or []) if source_id]
        sources_by_case[row.activity_id] = ids
        source_ids.update(ids)
    devices = {row.device_id for row in rows if row.device_id}
    linked: dict[tuple[str, str], list[str]] = defaultdict(list)
    if source_ids and devices:
        found = (
            await db.execute(
                select(orm.SecurityEvent.event_id, orm.SecurityEvent.creation_source_ref).where(
                    orm.SecurityEvent.creation_source_ref["source_tenant_id"].astext == tenant_id,
                    orm.SecurityEvent.creation_source_ref["connector_id"].astext.in_(sorted(devices)),
                    orm.SecurityEvent.creation_source_ref["source_object_id"].astext.in_(sorted(source_ids)),
                    or_(
                        orm.SecurityEvent.creation_source_ref["source_product"].astext.in_(
                            PROBE_PRODUCTS
                        ),
                        orm.SecurityEvent.creation_source_ref["source_product"].astext.is_(None),
                    ),
                )
            )
        ).all()
        for event_id, ref in found:
            source_id = str((ref or {}).get("source_object_id") or "")
            device_id = str((ref or {}).get("connector_id") or "")
            key = (device_id, source_id)
            if source_id and device_id and event_id not in linked[key]:
                linked[key].append(event_id)
    for row, view in zip(rows, views, strict=True):
        event_ids: list[str] = []
        seen: set[str] = set()
        for source_id in sources_by_case.get(row.activity_id, []):
            for event_id in linked.get((row.device_id, source_id), []):
                if event_id not in seen:
                    seen.add(event_id)
                    event_ids.append(event_id)
        view["security_event_ids"] = event_ids
    return views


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
    from app.services import business_scope

    scope = business_scope.scope_for(principal)
    if scope is not None and scope[1] is not None:
        return scope[0], scope[1]
    return None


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


async def _alert_payloads_in_session(session: AsyncSession, alert_rows):
    from app.services.investigation_group import group_object_keys_for_many, stages_for_many
    from app.services.readonly_review import PURPOSE, review_view

    if not alert_rows:
        return []
    event_ids = [item.event_id for item, _task in alert_rows]
    stages_map = await stages_for_many(session, event_ids)
    group_keys = await group_object_keys_for_many(session, event_ids)
    member_ids_by_event: dict[str, set[str]] = {}
    all_member_ids: set[str] = set(event_ids)
    for eid in event_ids:
        members = {str(s["event_id"]) for s in stages_map.get(eid, []) if s.get("event_id")}
        members.add(eid)
        member_ids_by_event[eid] = members
        all_member_ids.update(members)
    unique_group_keys = sorted(set(group_keys.values()))
    review_cond = orm.ProbeReadonlyReview.event_id.in_(sorted(all_member_ids))
    if unique_group_keys:
        review_cond = or_(
            review_cond,
            orm.ProbeReadonlyReview.object_key.in_(unique_group_keys),
        )
    review_rows = list(
        await session.scalars(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.purpose == PURPOSE,
                review_cond,
            )
        )
    )
    reviews_by_event: dict[str, list[orm.ProbeReadonlyReview]] = {}
    reviews_by_group_key: dict[str, list[orm.ProbeReadonlyReview]] = {}
    for review in review_rows:
        reviews_by_event.setdefault(review.event_id, []).append(review)
        reviews_by_group_key.setdefault(review.object_key, []).append(review)

    def _pick_review(eid: str) -> orm.ProbeReadonlyReview | None:
        gkey = group_keys.get(eid)
        candidates: dict[str, orm.ProbeReadonlyReview] = {}
        for mid in member_ids_by_event.get(eid, {eid}):
            for rev in reviews_by_event.get(mid, ()):
                candidates[rev.review_id] = rev
        if gkey:
            for rev in reviews_by_group_key.get(gkey, ()):
                candidates[rev.review_id] = rev
        if not candidates:
            return None
        return max(
            candidates.values(),
            key=lambda rev: (
                rev.status != "superseded",
                bool(gkey and rev.object_key == gkey) if gkey else True,
                int(rev.version or 0),
                rev.updated_at or rev.created_at or datetime.min.replace(tzinfo=UTC),
            ),
        )

    payloads = []
    for item, task in alert_rows:
        stages = stages_map.get(item.event_id, [])
        review = _pick_review(item.event_id)
        payloads.append(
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
                stages=stages,
                stage_count=len(stages),
                readonly_review=review_view(review) if review else None,
            )
        )
    return payloads


def _build_incident_plans(
    *,
    tenant: str,
    devices: frozenset[str] | None,
    investigate: frozenset[str] | None,
    matches: Any,
    device: str | None,
    account: str | None,
    rule: str | None,
    asset: str | None,
    investigator: str | None,
    state: str | None,
    risk: str | None,
    overdue: bool,
    since: AwareDatetime | None,
    until: AwareDatetime | None,
    event_id: str | None,
    has_probe: bool = True,
    has_cross: bool = True,
):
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
            work.standalone(tenant, devices, has_probe=has_probe, has_cross=has_cross)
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
            if table is work.Urgent:
                filters.append(
                    or_(
                        table.event_id == event_id,
                        select(1)
                        .where(
                            orm.ProbeInvestigationGroup.split.is_(False),
                            orm.ProbeInvestigationGroup.primary_event_id == table.event_id,
                            orm.ProbeInvestigationGroup.member_event_ids.contains([event_id]),
                        )
                        .exists(),
                    )
                )
            else:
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

    return filtered


@router.get("/incidents", response_model=IncidentListResponse)
async def list_incidents(
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    tenant_id: Annotated[str | None, Query(max_length=128)] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 50,
    pending_page: Annotated[int | None, Query(ge=1)] = None,
    include_pending: bool = True,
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
    investigate = work.investigate_scope(principal)
    if since and until and since > until:
        raise HTTPException(422, "起始时间晚于结束时间")
    if any(
        "\x00" in text for text in (device, account, rule, asset, investigator, event_id) if text
    ):
        raise HTTPException(422, "无效的过滤条件")
    if priority:
        from app.services.investigation_group import sync_groups_if_needed

        await sync_groups_if_needed(session_factory, tenant, device)
    async with session_factory() as session:
        # 计数、三类结果与分页共享一个已提交快照，避免读到同一次撤回的前后两版。
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        has_probe, has_cross = (
            await session.execute(
                select(
                    select(literal(1))
                    .where(orm.ProbeIncident.source_tenant_id == tenant)
                    .limit(1)
                    .exists(),
                    select(literal(1))
                    .where(orm.CrossDomainIncident.source_tenant_id == tenant)
                    .limit(1)
                    .exists(),
                )
            )
        ).one()

        matches = await investigation_search.facets(session, tenant, devices, device, rule, asset)
        filtered = _build_incident_plans(
            tenant=tenant,
            devices=devices,
            investigate=investigate,
            matches=matches,
            device=device,
            account=account,
            rule=rule,
            asset=asset,
            investigator=investigator,
            state=state,
            risk=risk,
            overdue=overdue,
            since=since,
            until=until,
            event_id=event_id,
            has_probe=bool(has_probe),
            has_cross=bool(has_cross),
        )

        case, cross = orm.ProbeIncident, orm.CrossDomainIncident
        plans = {table: filtered(table) for table in (case, cross)}
        queue = []
        token, changed = None, False
        totals = {}
        urgent = work.Urgent
        if priority:
            plans[urgent] = filtered(urgent)
            names = {case: "probe", cross: "cross", urgent: "alert"}

            # 仅合并已授权的轻量引用，统一分页后才读取展示字段；同快照下无记录的家族跳过无用规划。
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

            branches = [keys(urgent)]
            if has_probe:
                branches.append(keys(case))
            if has_cross:
                branches.append(keys(cross))
            combined = (
                branches[0].union_all(*branches[1:]).subquery()
                if len(branches) > 1
                else branches[0].subquery()
            )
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
        probe_ids = [item for item in queue if not item.startswith(("cdinc-", "alert-"))]
        cross_ids = [item for item in queue if item.startswith("cdinc-")]
        alert_event_ids = [item[6:] for item in queue if item.startswith("alert-")]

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
                if table is case:
                    if not probe_ids:
                        return count, []
                    query = query.where(table.incident_id.in_(probe_ids))
                elif table is cross:
                    if not cross_ids:
                        return count, []
                    query = query.where(table.incident_id.in_(cross_ids))
                else:
                    if not alert_event_ids:
                        return count, []
                    query = query.where(table.event_id.in_(alert_event_ids))
            else:
                query = (
                    query.order_by(table.last_seen.desc(), table.incident_id)
                    .offset(start)
                    .limit(page_size)
                )
            rows = (await session.execute(query)).all()
            return count, [(r[0], work.view(r, principal.subject, policy)) for r in rows]

        incident_total, incident_rows = (await fetch(case)) if has_probe else (0, [])
        pending_total, pending_rows = 0, []
        if include_pending and not any(
            (account, rule, asset, investigator, state, risk, overdue, since, until, event_id)
        ):
            visible = devices
            if device:
                visible = frozenset({device}) if devices is None else devices & {device}
            pending_start = min(((pending_page or page) - 1) * page_size, 2**31 - 1 - page_size)
            pending_total, pending_rows = await pending_activity.page(
                session, tenant, visible, pending_start, page_size
            )
        cross_domain_total, cross_rows = (await fetch(cross)) if has_cross else (0, [])
        alert_total, alert_rows = await fetch(urgent) if priority else (0, [])
        if priority and event_id:
            for alert, task in alert_rows:
                task["history"] = await work.history(session, alert)
                await work.add_pending(session, alert, task, principal)
        alert_payloads = await _alert_payloads_in_session(session, alert_rows) if priority else []
        if priority:
            _check_scope(principal, scope)
            if work.investigate_scope(principal) != investigate:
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
        alerts=alert_payloads,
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


@router.get("/incidents/pending")
async def list_pending_incidents(
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    tenant_id: Annotated[str | None, Query(max_length=128)] = None,
    device: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 20,
) -> dict[str, Any]:
    """独立加载待核关联批次，与主调查队列和计数解耦。"""
    scope = _scope(principal)
    if tenant_id is not None and tenant_id != principal.tenant_id:
        raise HTTPException(403, "组织未授权")
    if device and "\x00" in device:
        raise HTTPException(422, "无效的过滤条件")
    tenant = principal.tenant_id
    devices = scope[1] if scope else None
    visible = devices
    if device:
        visible = frozenset({device}) if devices is None else devices & {device}
    start = min((page - 1) * page_size, 2**31 - 1 - page_size)
    async with session_factory() as session:
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        total, items = await pending_activity.page(session, tenant, visible, start, page_size)
    _check_scope(principal, scope)
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    }


@router.get("/incidents/counts")
async def get_incident_counts(
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    tenant_id: Annotated[str | None, Query(max_length=128)] = None,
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
) -> dict[str, int]:
    """独立加载当前授权范围内各类调查数量与待核数量。"""
    scope = _scope(principal)
    if tenant_id is not None and tenant_id != principal.tenant_id:
        raise HTTPException(403, "组织未授权")
    if since and until and since > until:
        raise HTTPException(422, "起始时间晚于结束时间")
    if any(
        "\x00" in text for text in (device, account, rule, asset, investigator, event_id) if text
    ):
        raise HTTPException(422, "无效的过滤条件")
    tenant = principal.tenant_id
    devices = scope[1] if scope else None
    investigate = work.grants(principal) if principal.has_any_role([ROLE_ANALYST]) else frozenset()
    if priority:
        from app.services.investigation_group import sync_groups_if_needed

        await sync_groups_if_needed(session_factory, tenant, device)
    async with session_factory() as session:
        await session.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        has_probe, has_cross = (
            await session.execute(
                select(
                    select(literal(1))
                    .where(orm.ProbeIncident.source_tenant_id == tenant)
                    .limit(1)
                    .exists(),
                    select(literal(1))
                    .where(orm.CrossDomainIncident.source_tenant_id == tenant)
                    .limit(1)
                    .exists(),
                )
            )
        ).one()
        matches = await investigation_search.facets(session, tenant, devices, device, rule, asset)
        filtered = _build_incident_plans(
            tenant=tenant,
            devices=devices,
            investigate=investigate,
            matches=matches,
            device=device,
            account=account,
            rule=rule,
            asset=asset,
            investigator=investigator,
            state=state,
            risk=risk,
            overdue=overdue,
            since=since,
            until=until,
            event_id=event_id,
            has_probe=bool(has_probe),
            has_cross=bool(has_cross),
        )

        async def count_table(table) -> int:
            query = filtered(table)[0]
            return int(
                await session.scalar(
                    select(func.count()).select_from(
                        query.with_only_columns(
                            table.incident_id, maintain_column_froms=True
                        ).subquery()
                    )
                )
                or 0
            )

        incident_total = await count_table(orm.ProbeIncident) if has_probe else 0
        cross_domain_total = await count_table(orm.CrossDomainIncident) if has_cross else 0
        alert_total = await count_table(work.Urgent) if priority else 0
        pending_total = 0
        if not any(
            (account, rule, asset, investigator, state, risk, overdue, since, until, event_id)
        ):
            visible = devices
            if device:
                visible = frozenset({device}) if devices is None else devices & {device}
            pending_total = await pending_activity.count_batches(session, tenant, visible)
    _check_scope(principal, scope)
    return {
        "incident_total": incident_total,
        "cross_domain_total": cross_domain_total,
        "alert_total": alert_total,
        "pending_total": pending_total,
        "total": incident_total + cross_domain_total + alert_total,
    }


@router.get("/incidents/behavior-coverage")
async def get_behavior_coverage(
    response: Response,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    device: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
) -> dict[str, Any]:
    """按授权设备汇总账号、业务、上传、对象链、模型和影子规则状态。"""
    from app.api.v1.dashboard_scope import mark_scope
    from app.services import business_scope
    from app.services.behavior_coverage import snapshot

    full_scope = business_scope.scope_for(principal)
    mark_scope(response, principal, full_scope)
    scope = (full_scope[0], full_scope[1]) if full_scope and full_scope[1] is not None else None
    if scope is not None and (not scope[1] or (device and device not in scope[1])):
        raise HTTPException(404, "设备不可访问")
    try:
        policy = probe_access_policy()
    except (ValueError, OSError) as exc:
        raise HTTPException(503, "设备授权配置不可用") from exc
    async with session_factory() as session:
        result = await snapshot(
            session,
            policy,
            devices=scope[1] if scope else None,
            device_id=device,
        )
    _check_scope(principal, scope)
    return result


@router.get("/incidents/file-activity")
async def list_file_activity(
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    device: Annotated[str | None, Query(min_length=1, max_length=128)] = None,
    directory: Annotated[str | None, Query(min_length=1, max_length=512)] = None,
    risk: Annotated[str | None, Query(min_length=1, max_length=32)] = None,
    writer: Annotated[str | None, Query(min_length=1, max_length=32)] = None,
    state: Annotated[str | None, Query(min_length=1, max_length=32)] = None,
    snapshot: AwareDatetime | None = None,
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
    frozen = snapshot or datetime.now(UTC)
    query = select(orm.ProbeFileActivityCase).where(
        orm.ProbeFileActivityCase.source_tenant_id == principal.tenant_id,
        orm.ProbeFileActivityCase.created_at <= frozen,
    )
    if devices is not None:
        query = query.where(orm.ProbeFileActivityCase.device_id.in_(devices))
    if device:
        query = query.where(orm.ProbeFileActivityCase.device_id == device)
    if directory:
        query = query.where(orm.ProbeFileActivityCase.directory.startswith(directory))
    if risk:
        query = query.where(orm.ProbeFileActivityCase.assessment["detected_level"].astext == risk)
    if writer:
        query = query.where(orm.ProbeFileActivityCase.writer["strength"].astext == writer)
    if state:
        query = query.where(orm.ProbeFileActivityCase.state == state)
    if since:
        query = query.where(orm.ProbeFileActivityCase.last_seen >= since)
    if until:
        query = query.where(orm.ProbeFileActivityCase.first_seen <= until)
    async with session_factory() as db:
        ordered_ids = list(
            await db.scalars(
                query.with_only_columns(orm.ProbeFileActivityCase.activity_id).order_by(
                    orm.ProbeFileActivityCase.last_seen.desc(),
                    orm.ProbeFileActivityCase.activity_id,
                )
            )
        )
        total = len(ordered_ids)
        page_ids = ordered_ids[(page - 1) * page_size : page * page_size]
        found = {
            row.activity_id: row
            for row in (
                await db.scalars(
                    select(orm.ProbeFileActivityCase).where(
                        orm.ProbeFileActivityCase.activity_id.in_(page_ids)
                    )
                )
            ).all()
        } if page_ids else {}
        rows = [found[item] for item in page_ids if item in found]
        grouped = (
            await db.execute(
                query.with_only_columns(
                    orm.ProbeFileActivityCase.device_id,
                    orm.ProbeFileActivityCase.directory,
                    func.count(),
                    func.min(orm.ProbeFileActivityCase.first_seen),
                    func.max(orm.ProbeFileActivityCase.last_seen),
                    func.coalesce(func.sum(orm.ProbeFileActivityCase.object_count), 0),
                    func.bool_or(
                        orm.ProbeFileActivityCase.assessment["detected_level"].astext.in_(
                            ("high", "critical")
                        )
                    ),
                    func.bool_or(
                        orm.ProbeFileActivityCase.writer["strength"].astext == "conflict"
                    ),
                    func.bool_or(orm.ProbeFileActivityCase.evidence_truncated.is_(True)),
                ).group_by(
                    orm.ProbeFileActivityCase.device_id,
                    orm.ProbeFileActivityCase.directory,
                )
            )
        ).all()
        items = await _attach_file_event_ids(
            db,
            principal.tenant_id,
            rows,
            [file_activity_case.case_view(row) for row in rows],
        )
    _check_scope(principal, scope)
    directory_groups = []
    for (
        group_device,
        group_directory,
        case_count,
        first_seen,
        last_seen,
        object_count,
        elevated,
        conflict,
        truncated,
    ) in grouped:
        recent = last_seen and (frozen - last_seen).total_seconds() <= 900
        directory_groups.append(
            {
                "device_id": group_device,
                "directory": group_directory,
                "case_count": case_count,
                "object_count": int(object_count or 0),
                "first_seen": first_seen.isoformat() if first_seen else None,
                "last_seen": last_seen.isoformat() if last_seen else None,
                "trend": "持续重复" if case_count > 1 and recent else (
                    "新出现" if recent else "平稳"
                ),
                "anomaly": bool(elevated or conflict or truncated),
                "expand": bool(
                    elevated
                    or conflict
                    or truncated
                    or object_count > case_count
                    or "/sensitive" in (group_directory or "")
                ),
            }
        )
    return {
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
        "snapshot": frozen.isoformat(),
        "scope": "device_authorized" if devices is not None else "tenant",
        "directory_groups": directory_groups,
        "filters": {
            "device": device,
            "directory": directory,
            "risk": risk,
            "writer": writer,
            "state": state,
            "since": since.isoformat() if since else None,
            "until": until.isoformat() if until else None,
        },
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
        view = file_activity_case.case_view(row)
        await _attach_file_event_ids(db, principal.tenant_id, [row], [view])
    _check_scope(principal, scope)
    return view


@router.get("/incidents/file-activity/{activity_id}/evidence")
async def get_file_activity_evidence(
    activity_id: Annotated[str, Path(min_length=1, max_length=128)],
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
    kind: Annotated[str, Query(pattern="^(observations|sources|objects|writers)$")],
    publication_version: Annotated[int | None, Query(ge=1)] = None,
    page: Annotated[int, Query(ge=1)] = 1,
    page_size: Annotated[int, Query(ge=1, le=100)] = 50,
) -> dict[str, Any]:
    """按当前公开版本续查被截断的文件活动证据。版本变化时要求重新读取。"""
    scope = _scope(principal)
    devices = scope[1] if scope else None
    async with session_factory() as db:
        async with db.begin():
            query = select(orm.ProbeFileActivityCase).where(
                orm.ProbeFileActivityCase.activity_id == activity_id,
                orm.ProbeFileActivityCase.source_tenant_id == principal.tenant_id,
            )
            if devices is not None:
                query = query.where(orm.ProbeFileActivityCase.device_id.in_(devices))
            row = await db.scalar(query)
            if row is None:
                raise HTTPException(404, "文件活动案件不存在")
            if publication_version is not None and publication_version != row.publication_version:
                raise HTTPException(409, "文件活动证据版本已变化")
            payload = await file_activity_case.evidence_page(
                db, row, kind, page=page, page_size=page_size
            )
    _check_scope(principal, scope)
    return payload


async def _detail(db, table, query, principal):
    investigate = work.investigate_scope(principal)
    query, *_ = work.projection(table, query, principal.tenant_id, investigate)
    result = (await db.execute(query)).first()
    if not result:
        return None
    item = result[0]
    task = await work.detail(db, table, result, principal)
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


class SplitRequest(BaseModel):
    reason: str = Field(min_length=4, max_length=500)


@router.post("/incidents/{incident_id}/split")
async def split_alert_group(
    incident_id: str,
    body: SplitRequest,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST)],
    session_factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
) -> dict[str, Any]:
    if not incident_id.startswith("alert-"):
        raise HTTPException(422, "只有合并后的告警主任务可以拆分")
    if not work.grants(principal):
        raise HTTPException(403, "没有设备调查权限")
    from app.services.investigation_group import split_group, stages_for

    async with session_factory() as db, db.begin():
        group = await split_group(db, principal.tenant_id, incident_id[6:])
        if group is None:
            raise HTTPException(404, "当前没有可拆分的主任务")
        stages = await stages_for(db, incident_id[6:])
    return {
        "incident_id": incident_id,
        "split": True,
        "reason": body.reason,
        "member_event_ids": list(group.member_event_ids),
        "stages": stages,
    }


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
            record.snapshot["baseline_state"]["policy_version"].label("policy_version"),
            record.snapshot["revision_causes"].label("revision_causes"),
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
                        "policy_version": row.policy_version,
                        "revision_causes": row.revision_causes or [],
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
