"""跨域主证据授权与上下文窗口。弱线索复用观察引用索引，不按案件复制完整历史。"""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import (
    DateTime,
    String,
    and_,
    any_,
    case,
    column,
    false,
    func,
    literal,
    literal_column,
    or_,
    select,
    tuple_,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased
from sqlalchemy.sql import ColumnElement

from app.audit_export import legacy_identity_v1 as legacy
from app.audit_export.identity import ADAPTER_OBSERVATION
from app.db import models as orm
from app.ingestion.audit_sources import AUDIT_PRODUCTS, LocalUser, local_user
from app.services.evidence_signals import IDENTITY_CONFLICT_FLAGS, SOURCE_CLOSED_FLAGS, WEAK_VALUES

Entry = orm.CorrelationEntry
Observation = orm.BehaviorObservation
PREVIEW_SIZE = 64


def fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _grant_set(values: Iterable[str]) -> Any:
    # 配置最多一万台设备。多个谓词共用数组，避免展开后超过驱动参数上限。
    return any_(literal(sorted(values), type_=ARRAY(String)))


def _endpoint_readable(
    obs: Any, entry: Any, devices: frozenset[str], keys: Any
) -> ColumnElement[bool]:
    # 旧来源按连接名校验。SDK 单连接可承载多台设备，不能拿连接名代替设备授权。
    device = obs.normalized_attributes["device_id"]
    declared = case(
        (
            obs.source_object_type == ADAPTER_OBSERVATION,
            and_(func.jsonb_typeof(device) == "string", device.astext == _grant_set(devices)),
        ),
        else_=obs.connector_id == _grant_set(devices),
    )
    return and_(declared, entry.device_key == keys)


def readable(ids: Any, tenant: str, devices: frozenset[str]) -> ColumnElement[bool]:
    """先过滤再计数。逐版解析不可变主证据，缺引用、无可信绑定或混合设备缺权均不可见。"""
    if not devices:
        return false()
    keys = _grant_set(fingerprint(device) for device in devices)
    refs = func.jsonb_array_elements_text(
        case((func.jsonb_typeof(ids) == "array", ids), else_=literal([], type_=JSONB))
    ).table_valued("value")
    obs, entry = aliased(Observation), aliased(Entry)
    login = (obs.source_product == "account_audit") & obs.action.in_(("login", "anomalous_login"))
    trusted = obs.normalized_attributes["trusted_device_fingerprint"].astext
    allowed = case(
        (
            obs.source_product == "account_audit",
            or_(trusted == keys, and_(~login, trusted.is_(None))),
        ),
        (
            obs.source_product.in_(AUDIT_PRODUCTS),
            or_(trusted.is_(None), trusted == keys),
        ),
        else_=_endpoint_readable(obs, entry, devices, keys),
    )
    # SQL NULL 不得被 bool_and 忽略。缺失的历史记录同样按拒绝处理。
    return (
        select(func.bool_or(login) & func.bool_and(allowed.is_(True)))
        .select_from(refs)
        .outerjoin(obs, and_(obs.observation_id == refs.c.value, obs.source_tenant_id == tenant))
        .outerjoin(
            entry,
            and_(entry.observation_id == obs.observation_id, entry.source_tenant_id == tenant),
        )
        .scalar_subquery()
        .is_(True)
    )


def identity_readable(identity: Any, devices: frozenset[str]) -> ColumnElement[bool]:
    """冻结的设备范围也必须是当前授权的子集，缺失或损坏的范围不能由相同账号代替。"""
    fingerprints = identity["device_fingerprints"]
    allowed = sorted(fingerprint(device) for device in devices)
    return and_(
        func.jsonb_typeof(fingerprints) == "array",
        fingerprints != literal([], type_=JSONB),
        fingerprints.contained_by(allowed),
    )


def sequence_scope(row: Any, scope_id: str) -> Any:
    """只有显式配置的受信序列可以联合某一个签发域。调用方另行限定租户。"""
    if not scope_id.startswith("signed-audit/"):
        return row.detection_scope_id == scope_id
    attrs = row.normalized_attributes
    issuer = attrs["audit_issuer"].astext
    realm = attrs["audit_realm"].astext
    source = scope_id.removeprefix("signed-audit/")
    if source.startswith("issuer/") and source[7:]:
        authority = realm.is_(None) & (issuer == source[7:])
    elif source.startswith("realm/") and source[6:]:
        authority = realm == source[6:]
    else:
        return False
    return and_(
        row.source_product.in_(AUDIT_PRODUCTS),
        row.source_kind == "log",
        row.source_object_type == "trusted-audit-v1",
        row.connector_id.startswith("ta-"),
        row.provenance["source_record_id"].astext.startswith("audit-"),
        issuer.is_not(None),
        authority,
    )


def active(row: Any) -> ColumnElement[bool]:
    newer = aliased(Observation)
    source = orm.SourceObject
    return and_(
        ~select(1)
        .select_from(newer)
        .where(newer.supersedes_observation_id == row.observation_id)
        .exists(),
        ~select(1)
        .select_from(source)
        .where(
            source.source_record_id == row.provenance["source_record_id"].astext,
            source.source_tenant_id == row.source_tenant_id,
            source.connector_id == row.connector_id,
            source.current_state_version > row.source_revision,
        )
        .exists(),
    )


@dataclass(frozen=True)
class Window:
    tenant: str
    account: str
    session: str
    start: datetime
    end: datetime
    devices: dict[str, set[LocalUser]]
    signed: bool
    claims: tuple[dict[str, Any], ...]
    # 受信审计的分区身份。只允许同一签发域、会话实例和受信设备的补证进入强证据。
    authority: str | None = None
    session_instance: str | None = None
    trusted_device: str | None = None


def window(tenant: str, account: str, session: str, times: list[datetime], bindings: Any) -> Window:
    users: dict[str, set[LocalUser]] = {}
    bindings = list(bindings)
    for attrs in bindings:
        key = attrs.get("trusted_device_fingerprint")
        if not isinstance(key, str) or not key:
            continue
        local = users.setdefault(key, set())
        user = local_user(attrs)
        if user is not None:
            local.add(user)
    instances = {
        value
        for value in (b.get("session_instance") for b in bindings)
        if isinstance(value, str) and value
    }
    authorities = {
        ("realm/" + str(b["audit_realm"]))
        if b.get("audit_realm")
        else ("issuer/" + str(b["audit_issuer"]))
        for b in bindings
        if b.get("audit_realm") or b.get("audit_issuer")
    }
    trusted_devices = {
        value
        for value in (b.get("trusted_device_fingerprint") for b in bindings)
        if isinstance(value, str) and value
    }
    return Window(
        tenant,
        account,
        session,
        min(times) - timedelta(days=1),
        max(times) + timedelta(days=1),
        users,
        any(b.get("audit_issuer") for b in bindings),
        tuple(b for b in bindings if b.get("binding_key") and b.get("binding")),
        next(iter(authorities)) if len(authorities) == 1 else None,
        next(iter(instances)) if len(instances) == 1 else None,
        next(iter(trusted_devices)) if len(trusted_devices) == 1 else None,
    )


async def published_window(db: AsyncSession, incident: orm.CrossDomainIncident) -> Window:
    # 仅业务主步骤决定时间边界，端侧补证和弱上下文均不能继续扩大窗口。
    audit = [step for step in incident.timeline if step["relation"] == "同一会话"]
    row = Observation
    bindings = await db.scalars(
        select(row.normalized_attributes).where(
            row.source_tenant_id == incident.source_tenant_id,
            row.source_product == "account_audit",
            row.observation_id
            == _grant_set(
                [step["source_id"] for step in audit if step["source_class"] == "account_audit"]
            ),
        )
    )
    return window(
        incident.source_tenant_id,
        incident.account_id,
        incident.session_id,
        [datetime.fromisoformat(step["observed_at"]) for step in audit],
        bindings,
    )


def _unique_owner(
    tenant: Any,
    session: Any,
    account: str | None = None,
    *,
    session_instance: str | None = None,
    authority: str | None = None,
    trusted_device: str | None = None,
    start: datetime | None = None,
    end: datetime | None = None,
) -> Any:
    # 只在同一签发域、会话实例和设备内核对账号归属。
    # 另一台设备的同名会话不能撤销本设备已经绑定的案件。
    other = aliased(Observation)
    owner = other.normalized_attributes["account_id"].astext
    stmt = select(owner).where(
        other.source_tenant_id == tenant,
        other.source_product == "account_audit",
        other.action.in_(("login", "anomalous_login")),
        other.normalized_attributes["session_id"].astext == session,
        active(other),
    )
    binding_expires = other.normalized_attributes["binding"]["expires_at"].astext.cast(
        DateTime(timezone=True)
    )
    stmt = stmt.where(
        or_(other.normalized_attributes["binding"].is_(None), binding_expires >= other.observed_at)
    )
    if start is not None:
        stmt = stmt.where(other.observed_at >= start)
    if end is not None:
        stmt = stmt.where(other.observed_at <= end)
    if session_instance:
        stmt = stmt.where(
            other.normalized_attributes["session_instance"].astext == session_instance
        )
    if authority:
        if authority.startswith("realm/"):
            stmt = stmt.where(other.normalized_attributes["audit_realm"].astext == authority[6:])
        elif authority.startswith("issuer/"):
            stmt = stmt.where(
                other.normalized_attributes["audit_realm"].astext.is_(None),
                other.normalized_attributes["audit_issuer"].astext == authority[7:],
            )
    if trusted_device:
        stmt = stmt.where(
            other.normalized_attributes["trusted_device_fingerprint"].astext == trusted_device
        )
    distinct_accounts = stmt.distinct()
    unique = ~distinct_accounts.offset(1).exists()
    if account is None:
        return unique
    return unique & stmt.where(owner == account).exists()


def _legacy_observation(attrs: Any) -> Any:
    # 明确声明的新身份无论是否完整，都不能回退到旧会话字符串或旧 UID。
    return and_(
        Observation.source_object_type.is_distinct_from(ADAPTER_OBSERVATION),
        Observation.provenance["scope_binding_unverified"].astext.is_distinct_from("true"),
        *(
            part[field].is_(None)
            for part in (attrs, attrs["attributes"])
            for field in ("platform_identity", "identity_version", "local_user_id")
        ),
    )


def _flags_clear(part: Any, fields: tuple[str, ...]) -> ColumnElement[bool]:
    # 不能把字符串 "false"、数字 0 等异常类型当成布尔否定，也不能让外层值覆盖内层反证。
    empty = literal_column("'null'::jsonb", type_=JSONB())
    negative = literal_column("'false'::jsonb", type_=JSONB())
    return and_(*(func.coalesce(part[key], empty).in_((empty, negative)) for key in fields))


def _signal_supported(part: Any) -> ColumnElement[bool]:
    return and_(
        _flags_clear(part, IDENTITY_CONFLICT_FLAGS),
        or_(
            part["evidence_complete"].is_(None),
            part["evidence_complete"] == literal_column("'true'::jsonb"),
        ),
        *(part[key].astext.in_(weak).is_not(True) for key, weak in WEAK_VALUES.items()),
    )


def _policy_supported(proof: Any) -> ColumnElement[bool]:
    # 旧、新适配器可能单独给出规则证据。撤回规则证据仅使归因失效，不删除原观测。
    affirmative = literal_column("'true'::jsonb", type_=JSONB())
    return or_(
        proof.is_(None),
        and_(
            proof["complete"] == affirmative,
            or_(
                proof["independent_process"].is_(None), proof["independent_process"] == affirmative
            ),
            proof["reason"].astext.in_(WEAK_VALUES["evidence_reason"]).is_not(True),
            _flags_clear(proof, SOURCE_CLOSED_FLAGS),
            _signal_supported(proof),
        ),
    )


def _attribution_supported(attrs: Any) -> ColumnElement[bool]:
    # 仅排除明确反证。缺失的可选字段延续历史语义，签发身份和时点仍需独立验证。
    return and_(
        *(
            and_(
                _signal_supported(part),
                _policy_supported(part["policy_evidence"]),
                _policy_supported(part["probe_policy_evidence"]),
            )
            for part in (attrs, attrs["attributes"])
        ),
    )


def _signed_match(scope: Window, attrs: Any) -> Any:
    # 可信服务证明特定应用进程与账号会话的对应关系。只在观测发生时的有效期内补证。
    if not scope.claims:
        return literal(False)
    # 多次续签共用一个 JSONB 参数，避免每次续签都生成一组 OR 与绑定参数。
    grants = func.jsonb_array_elements(
        literal(
            [
                {
                    "key": claim["binding_key"],
                    "start": claim["binding_start"],
                    "binding": claim["binding"],
                    "session_instance": claim.get("session_instance"),
                    "realm": claim.get("audit_realm") or "",
                    "issuer": claim["audit_issuer"],
                    "device": claim["trusted_device_fingerprint"],
                }
                for claim in scope.claims
            ],
            type_=JSONB,
        )
    ).table_valued(column("value", JSONB))
    claim = grants.c.value
    binding = claim["binding"]
    start = claim["start"].astext.cast(DateTime(timezone=True))
    end = binding["expires_at"].astext.cast(DateTime(timezone=True))
    other = aliased(Observation)
    owner = other.normalized_attributes
    # 同一进程更换会话，或者这个会话切换设备，均从切换时刻截断旧声明。
    switched = (
        select(1)
        .select_from(other)
        .where(
            other.source_tenant_id == scope.tenant,
            other.source_product == "account_audit",
            other.action.in_(("login", "anomalous_login")),
            or_(
                # 同一签发域、账号及实例的受信绑定换到另一设备。无实例的旧记录
                # 同样要求双方都缺实例，不能截断另一独立实例或无绑定的普通登录。
                and_(
                    owner["binding_key"].astext.is_not(None),
                    owner["session_id"].astext == scope.session,
                    owner["account_id"].astext == scope.account,
                    owner["session_instance"].astext.is_not_distinct_from(
                        claim["session_instance"].astext
                    ),
                    owner["trusted_device_fingerprint"].astext != claim["device"].astext,
                    func.coalesce(owner["audit_realm"].astext, "") == claim["realm"].astext,
                    or_(
                        claim["realm"].astext != "",
                        owner["audit_issuer"].astext == claim["issuer"].astext,
                    ),
                ),
                and_(
                    owner["binding_key"].astext == claim["key"].astext,
                    or_(
                        owner["session_id"].astext != scope.session,
                        owner["account_id"].astext != scope.account,
                        owner["session_instance"].astext.is_distinct_from(
                            claim["session_instance"].astext
                        ),
                        func.coalesce(owner["audit_realm"].astext, "") != claim["realm"].astext,
                        and_(
                            claim["realm"].astext == "",
                            owner["audit_issuer"].astext != claim["issuer"].astext,
                        ),
                    ),
                ),
            ),
            other.observed_at.between(start, Entry.observed_at),
            active(other),
        )
        .correlate(Entry, grants)
        .exists()
    )

    def fact(key: str) -> Any:
        return func.coalesce(attrs[key], attrs["attributes"][key])

    user = fact("user_id")
    legacy_match = and_(
        binding["identity_version"].is_(None),
        _legacy_observation(attrs),
        Observation.connector_id
        == func.coalesce(attrs["device_id"].astext, attrs["hostname"].astext),
        Observation.connector_id == attrs["attributes"]["device_id"].astext,
        # 同时出现在两层的字段必须一致，禁止用外层成功值遮盖另一个身份。
        *(
            or_(
                attrs[key].is_(None),
                attrs["attributes"][key].is_(None),
                attrs[key] == attrs["attributes"][key],
            )
            for key in (
                *legacy.PROCESS_FIELDS,
                legacy.USER_FIELD,
                "user_id",
                "subject_observation",
                "process_identity_timing",
            )
        ),
        func.coalesce(
            attrs["subject_observation"].astext,
            attrs["attributes"]["subject_observation"].astext,
        ).in_(("kernel_event", "proc_snapshot")),
        or_(user.is_(None), user == binding[legacy.USER_FIELD]),
        or_(
            fact(legacy.USER_FIELD).is_(None), fact(legacy.USER_FIELD) == binding[legacy.USER_FIELD]
        ),
        *(fact(key) == binding[key] for key in legacy.PROCESS_FIELDS),
    )
    # 不能因为 PID 或用户相同而跨版本匹配。独立 SDK 连接可以承载多台设备，
    # 因此核验已登记的来源类型、明确的设备和完整的封闭身份，而非连接名称。
    flat = [
        *legacy.PROCESS_FIELDS,
        legacy.USER_FIELD,
        "user_id",
        "identity_version",
        "local_user_id",
        "account_session_id",
        "namespace",
        "process",
    ]
    nested = [*flat, "platform_identity", "subject_observation", "process_identity_timing"]
    platform_match = and_(
        binding["identity_version"].astext == "2",
        claim["session_instance"].astext.is_not(None),
        Observation.source_object_type == ADAPTER_OBSERVATION,
        Observation.source_kind == "log",
        Observation.provenance["scope_binding_unverified"].astext == "false",
        func.jsonb_typeof(attrs["device_id"]) == "string",
        attrs["device_id"].astext.op("~")("^[a-zA-Z0-9_.@:-]+$"),
        or_(attrs["attributes"].is_(None), func.jsonb_typeof(attrs["attributes"]) == "object"),
        or_(
            attrs["attributes"]["device_id"].is_(None),
            attrs["device_id"] == attrs["attributes"]["device_id"],
        ),
        # JSONB 数字相等性会把 3.0 和 3 视为相同。比较库内规范化文本保留整数类型约束。
        attrs["platform_identity"].cast(String)
        == binding.op("-")(literal_column("'expires_at'::text")).cast(String),
        attrs.op("?|")(literal(flat, type_=ARRAY(String))).is_not(True),
        attrs["attributes"].op("?|")(literal(nested, type_=ARRAY(String))).is_not(True),
        or_(
            and_(
                attrs["subject_observation"].astext == "kernel_event",
                attrs["process_identity_timing"].astext == "at_event",
            ),
            and_(
                attrs["subject_observation"].astext == "proc_snapshot",
                attrs["process_identity_timing"].astext == "snapshot",
            ),
        ),
    )
    return (
        select(1)
        .select_from(grants)
        .where(
            Entry.observed_at >= start,
            Entry.observed_at < end,
            Entry.device_key == claim["device"].astext,
            ~switched,
            or_(legacy_match, platform_match),
        )
        .correlate(Entry, Observation)
        .exists()
    )


def context_query(scope: Window, *, strong: bool, devices: frozenset[str] | None = None) -> Any:
    """同一检索条件用于增量、重建、详情。强证据不设条数上限，弱证据有序分页。"""
    obs, entry = Observation, Entry
    attrs = obs.normalized_attributes
    local = func.coalesce(
        func.nullif(attrs["user_id"], literal_column("'null'::jsonb")),
        attrs["attributes"]["user_id"],
    )
    allowed = []
    for key, users in scope.devices.items():
        condition = entry.device_key == key
        value = func.coalesce(attrs["user_id"].astext, attrs["attributes"]["user_id"].astext)
        known = and_(func.jsonb_typeof(local) == "number", value.op("~")("^[0-9]+$"))
        if users:
            old = [str(u) for u in users if isinstance(u, int)]
            current = [u for u in users if isinstance(u, tuple)]
            incoming = attrs["platform_identity"]
            # 其他已知本地用户也不得出现在弱线索中。无身份的普通背景仍按原规则保留。
            condition &= or_(known.is_not(True), value.in_(old))
            condition &= or_(
                incoming["local_user_id"].astext.is_(None),
                tuple_(incoming["namespace"].astext, incoming["local_user_id"].astext).in_(current),
            )
        if len(scope.devices) != 1 or len(users) != 1:
            if strong:
                continue
        elif scope.signed:
            proof = (
                _attribution_supported(attrs)
                & _signed_match(scope, attrs)
                & _unique_owner(
                    scope.tenant,
                    scope.session,
                    scope.account,
                    session_instance=scope.session_instance,
                    authority=scope.authority,
                    trusted_device=key,
                    start=scope.start,
                    end=scope.end,
                )
            )
            condition &= proof if strong else proof.is_not(True)
        else:
            # 旧的规范化会话引用必须同时匹配已知本地用户；线上报文不能自填此字段。
            same = and_(
                _attribution_supported(attrs),
                _legacy_observation(attrs),
                entry.session_key == fingerprint(scope.session),
                attrs["account_session_id"].astext == scope.session,
                known,
            )
            condition &= same if strong else same.is_not(True)
        allowed.append(condition)
    if not allowed:
        return None
    stmt = (
        select(obs)
        .join(entry, entry.observation_id == obs.observation_id)
        .where(
            entry.source_tenant_id == scope.tenant,
            entry.device_key.in_(list(scope.devices)),
            entry.observed_at.between(scope.start, scope.end),
            obs.source_tenant_id == scope.tenant,
            obs.source_product.notin_(AUDIT_PRODUCTS),
            # 撤回的来源不能作为背景展示。仍有效但归因冲突的事实只退回弱线索。
            _flags_clear(attrs, SOURCE_CLOSED_FLAGS),
            _flags_clear(attrs["attributes"], SOURCE_CLOSED_FLAGS),
            or_(*allowed),
            active(obs),
        )
    )
    if devices is not None:
        keys = _grant_set(fingerprint(device) for device in devices)
        stmt = stmt.where(_endpoint_readable(obs, entry, devices, keys))
    if strong and not scope.signed:
        stmt = stmt.where(
            _unique_owner(
                scope.tenant,
                scope.session,
                scope.account,
                session_instance=scope.session_instance,
                authority=scope.authority,
                trusted_device=scope.trusted_device,
                start=scope.start,
                end=scope.end,
            )
        )
    elif not strong:
        stmt = stmt.where(
            or_(
                entry.session_key.is_(None),
                _unique_owner(
                    scope.tenant,
                    attrs["account_session_id"].astext,
                    session_instance=scope.session_instance,
                    authority=scope.authority,
                    trusted_device=scope.trusted_device,
                    start=scope.start,
                    end=scope.end,
                ),
            )
        )
    return stmt.order_by(entry.observed_at, entry.observation_id)
