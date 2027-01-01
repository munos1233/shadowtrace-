"""业务读写共用的授权边界。组织隔离与角色门禁并行，设备授权只能收窄范围。"""

from __future__ import annotations

from typing import Any, cast

from fastapi import HTTPException
from sqlalchemy import String, and_, any_, case, column, func, literal, or_, select, true
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import aliased
from sqlalchemy.sql import ColumnElement

from app.core.auth import Principal
from app.core.config import Settings, configured_grants, get_settings
from app.core.probe_access import probe_access_policy
from app.db import models as orm

# None 仅限未绑定组织的开发身份。第二项 None 指组织内全量，空集明确表示没有设备。
Scope = tuple[str, frozenset[str] | None] | None


def tenant_required(settings: Settings) -> bool:
    return settings.is_production() or settings.soc_device_grants is not None


def scope_for(principal: Principal, settings: Settings | None = None) -> Scope:
    settings = settings or get_settings()
    try:
        policy = probe_access_policy()
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "设备授权配置不可用") from exc
    if policy is not None:
        if principal.tenant_id != policy.tenant_id or principal.subject not in policy.subjects:
            raise HTTPException(403, "组织或操作者未授权")
        devices = policy.grants_for(principal).read
        if principal.device_ids is not None:
            devices = devices & principal.device_ids
        if settings.soc_device_grants is not None:
            allowed = configured_grants(settings.soc_device_grants).get(
                (policy.tenant_id, principal.subject), frozenset()
            )
            devices = allowed & devices
        return policy.tenant_id, devices
    tenant = principal.tenant_id
    if not tenant:
        if tenant_required(settings) or principal.device_ids is not None:
            raise HTTPException(403, "组织未授权")
        return None
    devices_opt: frozenset[str] | None = principal.device_ids
    if settings.soc_device_grants is not None:
        allowed = configured_grants(settings.soc_device_grants).get(
            (tenant, principal.subject), frozenset()
        )
        devices_opt = allowed if devices_opt is None else allowed & devices_opt
    return tenant, devices_opt


def grants(principal: Principal) -> frozenset[str] | None:
    scope = scope_for(principal)
    return scope[1] if scope else None


def _field(ref: Any, key: str) -> object:
    return ref.get(key) if isinstance(ref, dict) else getattr(ref, key, None)


def can_read_ref(scope: Scope, ref: Any) -> bool:
    if scope is None:
        return True
    tenant, devices = scope
    if _field(ref, "source_tenant_id") != tenant:
        return False
    if devices is None:
        return True
    connector = _field(ref, "connector_id")
    # 受信审计日志的连接名不能证明设备身份，必须通过规范化记录查询。
    return (
        isinstance(connector, str)
        and connector in devices
        and _field(ref, "source_object_type") != "trusted-audit-v1"
    )


def can_read_event(scope: Scope, event: Any) -> bool:
    if scope is None:
        return True
    refs = getattr(event, "source_reference_snapshots", [])
    disposition = getattr(event, "disposition_source_ref", None)
    return (
        can_read_ref(scope, event.creation_source_ref)
        and isinstance(refs, list)
        and all(can_read_ref(scope, ref) for ref in refs)
        and (disposition is None or can_read_ref(scope, disposition))
    )


def may_read_event(principal: Principal, settings: Settings, event: Any) -> bool:
    if not principal.has_read_access():
        return False
    try:
        return can_read_event(scope_for(principal, settings), event)
    except HTTPException:
        return False


def _set(devices: frozenset[str]) -> Any:
    return any_(literal(sorted(devices), type_=ARRAY(String)))


def _ref_filter(scope: Scope, ref: Any, *, optional: bool = False) -> ColumnElement[bool]:
    if scope is None:
        return true()
    tenant, devices = scope
    checks = [
        func.jsonb_typeof(ref["source_tenant_id"]) == "string",
        ref["source_tenant_id"].astext == tenant,
    ]
    if devices is not None:
        checks.extend(
            [
                func.jsonb_typeof(ref["connector_id"]) == "string",
                ref["connector_id"].astext == _set(devices),
                func.coalesce(ref["source_object_type"].astext, "") != "trusted-audit-v1",
            ]
        )
    allowed = and_(*checks)
    if optional:
        return or_(ref.is_(None), func.jsonb_typeof(ref) == "null", allowed)
    return allowed


def event_filter(scope: Scope, event: Any = orm.SecurityEvent) -> ColumnElement[bool]:
    """先限定主来源，再排除任何不可见的合并来源。无效历史快照一律不可见。"""
    if scope is None:
        return true()
    snapshots = event.source_reference_snapshots
    valid = func.jsonb_typeof(snapshots) == "array"
    refs = func.jsonb_array_elements(
        case((valid, snapshots), else_=literal([], type_=JSONB))
    ).table_valued(column("value", JSONB))
    hidden = (
        select(1)
        .select_from(refs)
        .where(_ref_filter(scope, refs.c.value).is_not(True))
        .correlate_except(refs)
        .exists()
    )
    return and_(
        _ref_filter(scope, event.creation_source_ref),
        _ref_filter(scope, event.disposition_source_ref, optional=True),
        valid,
        ~hidden,
    )


def action_filter(scope: Scope, action: Any = orm.Action) -> ColumnElement[bool]:
    """动作自身的冻结来源。调用者必须同时关联并校验所属事件。"""
    if scope is None:
        return true()
    box, ref = aliased(orm.DispositionOutbox), aliased(orm.SourceObject)
    # 写回异常错绑时，不能拿动作自身的组织字段替代真实出站来源。
    hidden = (
        select(1)
        .select_from(box)
        .outerjoin(ref, ref.source_record_id == box.source_record_id)
        .where(
            box.action_id == action.action_id,
            box.superseded_by_disposition_id.is_(None),
            or_(box.event_id != action.event_id, source_filter(scope, ref).is_not(True)),
        )
        .correlate_except(box, ref)
        .exists()
    )
    return and_(_ref_filter(scope, action.disposition_source_ref, optional=True), ~hidden)


def outbox_filter(scope: Scope, box: Any = orm.DispositionOutbox) -> ColumnElement[bool]:
    if scope is None:
        return true()
    action, ref = aliased(orm.Action), aliased(orm.SourceObject)
    return (
        select(1)
        .select_from(action)
        .join(ref, ref.source_record_id == box.source_record_id)
        .where(
            action.action_id == box.action_id,
            action.event_id == box.event_id,
            action_filter(scope, action),
            source_filter(scope, ref),
        )
        .correlate_except(action, ref)
        .exists()
    )


def source_filter(scope: Scope, source: Any = orm.SourceObject) -> ColumnElement[bool]:
    if scope is None:
        return true()
    tenant, devices = scope
    belongs = cast(ColumnElement[bool], source.source_tenant_id == tenant)
    if devices is None:
        return belongs
    return and_(belongs, device_filter(devices, source, source.normalized))


def device_filter(devices: frozenset[str], source: Any, normalized: Any) -> ColumnElement[bool]:
    from app.services.cross_context import fingerprint

    return case(
        (
            source.source_object_type == "trusted-audit-v1",
            normalized["trusted_device_fingerprint"].astext
            == _set(frozenset(fingerprint(d) for d in devices)),
        ),
        else_=source.connector_id == _set(devices),
    )
