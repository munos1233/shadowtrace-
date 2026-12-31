"""Closed actions for account, business, and upload audits.

Incomplete records keep their source object. They do not receive an action or a
strong account subject, and probe events are not rewritten here.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta
from typing import Any

from app.audit_export import legacy_identity_v1 as legacy
from app.audit_export.contract import EXCEPTIONS as _EXCEPTIONS
from app.audit_export.identity import PlatformIdentity, SessionBindingV2
from app.models.behavior_observation import BehaviorEntityRef

ACCOUNT_AUDIT = "account_audit"
BUSINESS_AUDIT = "business_audit"
UPLOAD_AUDIT = "upload_audit"
AUDIT_PRODUCTS = frozenset({ACCOUNT_AUDIT, BUSINESS_AUDIT, UPLOAD_AUDIT})

_LOGIN = frozenset({"login", "anomalous_login"})
_BUSINESS = frozenset({"sensitive_access", "bulk_read"})
_RESULTS = frozenset({"success", "failure", "denied", "partial"})
_DIRECTIONS = frozenset({"upload", "outbound"})
_CATEGORIES = {
    "login": "identity",
    "anomalous_login": "identity",
    "privilege_change": "identity",
    "sensitive_access": "data_access",
    "bulk_read": "data_access",
    "egress": "data_exfiltration",
}


LocalUser = int | tuple[str, str]


def local_user(attrs: dict[str, Any]) -> LocalUser | None:
    """本地身份只在命名空间和设备内比较，旧版数字与新版字符串绝不相等。"""
    binding = attrs.get("binding")
    if isinstance(binding, dict) and "identity_version" in binding:
        if binding["identity_version"] == 2 and legacy.USER_FIELD not in attrs:
            try:
                signed = SessionBindingV2.model_validate(binding)
            except ValueError:
                return None
            return signed.namespace, signed.local_user_id
        if binding["identity_version"] != 1:
            return None
    return legacy.local_user(attrs)


def process_key(device: str, attrs: dict[str, Any]) -> str | None:
    """仅用于唤醒相关会话。强关联还要由上下文查询核验来源与全部代次字段。"""
    nested = attrs.get("attributes")
    if not isinstance(nested, dict):
        nested = {}
    if "platform_identity" in attrs:
        # 适配连接名与设备可以不同，设备必须由适配器明确声明。
        explicit_device = attrs.get("device_id")
        if not isinstance(explicit_device, str) or not explicit_device:
            return None
        try:
            return PlatformIdentity.model_validate(attrs["platform_identity"]).process_key(
                explicit_device
            )
        except ValueError:
            return None
    if "identity_version" in attrs:
        try:
            return SessionBindingV2.model_validate(attrs).process_key(device)
        except ValueError:
            return None
    if "identity_version" in nested or "platform_identity" in nested:
        return None
    return legacy.process_key(device, {**nested, **attrs})


def _exception_reason(name: str, action: str, source: dict[str, Any]) -> str:
    if name == "shared_device":
        return "device_shared" if action in _LOGIN else "action_mismatch"
    if name in ("vpn", "legitimate_roam", "shared_egress"):
        return "login_location" if action in _LOGIN else "action_mismatch"
    if name == "permission_revocation":
        return (
            "revocation"
            if action == "privilege_change"
            and source.get("privilege_direction") not in ("grant", "elevate")
            else "action_mismatch"
        )
    if action not in (*_BUSINESS, "egress"):
        return "action_mismatch"
    if source.get("result") != "success":
        return "result_not_success"
    scope = source.get("exception_scope")
    if not scope:
        if (
            name in ("authorized_backup", "software_upgrade")
            and not source.get("task_id")
            and source.get("legacy_exception_until")
        ):
            try:
                end = datetime.fromisoformat(source["legacy_exception_until"])
                if all(
                    datetime.fromisoformat(source[key]) < end
                    for key in ("occurred_at", "exception_received_at")
                ):
                    return "signed_record"
            except (ValueError, TypeError, KeyError):
                pass
            return "legacy_expired"
        return "scope_missing"
    if not source.get("task_id") or scope.get("task_id") != source["task_id"]:
        return "task_mismatch"
    if scope.get("action") != action or not scope.get("approval_id"):
        return "action_mismatch"
    if scope.get("target") != source.get("read_object" if action in _BUSINESS else "destination"):
        return "target_mismatch"
    try:
        at, begin, end = (
            datetime.fromisoformat(v)
            for v in (source["occurred_at"], scope["valid_from"], scope["valid_until"])
        )
        if begin <= at < end and end - begin <= timedelta(hours=24):
            return "approved_task"
    except (TypeError, KeyError, ValueError):
        pass
    return "outside_window"


def _alias(source: dict[str, Any], kind: str, value: object) -> str:
    # 给工作台展示租户与信任域内的脱敏别名，不回传实际资源及地址。
    authority = (
        ("realm", source["audit_realm"])
        if source.get("audit_realm")
        else ("issuer", source["audit_issuer"])
    )
    return (
        kind
        + "-"
        + _fingerprint(json.dumps([source.get("tenant_id"), authority, kind, value]))[:24]
    )


def project_audit_source(
    product: str, normalized: dict[str, Any], *, verified: bool = False
) -> dict[str, Any]:
    """Return observation attributes. Action stays absent until every required field is present."""
    accounts = _accounts(normalized)
    session = _text(normalized.get("session_id"))
    exception = _exception(normalized)
    if exception == "permission_revocation" and not verified:
        exception = ""
    requested = _requested_action(product, normalized)
    projected: dict[str, Any] = {"source_class": product}
    if len(accounts) == 1:
        projected["account_id"] = accounts[0]
    if session:
        projected["session_id"] = session
    if verified and exception:
        reason = _exception_reason(exception, requested, normalized)
        projected.update(exception_declared=exception, exception_reason=reason)
        if reason not in ("login_location", "revocation", "signed_record", "approved_task"):
            exception = ""
        if scope := normalized.get("exception_scope"):
            projected["approval_alias"] = _alias(normalized, "approval", scope.get("approval_id"))
            projected["approval_valid_from"] = scope.get("valid_from")
            projected["approval_valid_until"] = scope.get("valid_until")
        if normalized.get("legacy_exception_until"):
            projected["legacy_exception_until"] = normalized["legacy_exception_until"]
        if (
            reason == "revocation"
            and normalized.get("trusted_device")
            and normalized.get("result") == "success"
        ):
            # 合规收权不是提权触发，但仍是此前授权失效的直接反证。
            exception = ""
    if verified and projected.get("exception_reason") == "device_shared":
        # 共享设备只解释新设备信号。独立的位置异常和数据操作继续关联。
        projected["device_exception"] = "shared_device"
        if not _coarse(normalized.get("coarse_location")):
            requested = "login"
        exception = ""
    if verified and projected.get("exception_reason") == "login_location":
        # 仅撤去位置异常判断。成功登录、新设备和后续独立的权限与数据风险仍然有效。
        projected["location_exception"] = exception
        requested = "login"
        exception = ""
    if exception:
        projected["audit_exception"] = exception
        if verified:
            projected["excepted_action"] = requested
    location = _coarse(normalized.get("coarse_location"))
    if location:
        projected["location_fingerprint"] = _fingerprint(location)
    device = _text(normalized.get("trusted_device"))
    if verified:
        projected["audit_issuer"] = normalized["audit_issuer"]
        projected["behavior_policy"] = 2
        for name, kind in (
            ("read_object", "resource"),
            ("destination", "destination"),
            ("privilege", "privilege"),
            ("task_id", "task"),
            ("transfer_ref", "transfer"),
            ("part_id", "part"),
        ):
            if value := normalized.get(name):
                projected[kind + "_alias"] = _alias(normalized, kind, value)
        if product == UPLOAD_AUDIT:
            if normalized.get("volume_kind"):
                projected["volume_kind"] = normalized["volume_kind"]
            trust = normalized.get("destination_trust")
            projected["destination_confidence"] = (
                trust if trust in ("trusted", "untrusted") else "unknown"
            )
            if trust == "new" or normalized.get("destination_new") is not None:
                projected["destination_new"] = trust == "new" or normalized["destination_new"]
        if product == BUSINESS_AUDIT and (use := normalized.get("authorization_use")):
            projected["used_grant_alias"] = _alias(normalized, "grant", use["grant_id"])
            projected["used_privilege_alias"] = _alias(normalized, "privilege", use["privilege"])
            projected["decision_alias"] = _alias(normalized, "decision", use["decision_id"])
            projected["use_attested"] = normalized.get("use_attested") is True
        if requested == "privilege_change":
            if value := normalized.get("grant_id"):
                projected["grant_alias"] = _alias(normalized, "grant", value)
            if value := normalized.get("privilege_resource"):
                projected["privilege_resource_alias"] = _alias(normalized, "resource", value)
            for field in ("privilege_valid_from", "privilege_valid_until"):
                if normalized.get(field):
                    projected[field] = normalized[field]
            projected["privilege_direction"] = normalized.get("privilege_direction", "unknown")
            projected["privilege_level"] = normalized.get("privilege_level", "unknown")
            if (
                projected.get("exception_reason") == "revocation"
                and projected["privilege_direction"] == "unknown"
            ):
                projected["privilege_direction"] = "revoke"
        if normalized.get("withdrawn"):
            projected["withdrawn"] = True
            return projected
        for key in (
            "baseline_samples",
            "object_class",
            "destination_trust",
            "session_instance",
            "audit_realm",
        ):
            if key in normalized:
                projected[key] = normalized[key]
        if normalized.get("binding"):
            binding = normalized["binding"]
            projected["binding_key"] = process_key(device, binding)
            projected["binding"] = binding
            projected["binding_start"] = normalized["occurred_at"]
    if device and (product == ACCOUNT_AUDIT or verified):
        projected["trusted_device_fingerprint"] = _fingerprint(device)
        # 必须是账号审计显式提供的设备本地用户。业务账号、UID、包名均不换算。
        user = local_user(normalized)
        if isinstance(user, int):
            projected[legacy.USER_FIELD] = user
    destination = _text(normalized.get("destination"))
    if destination and product == UPLOAD_AUDIT:
        projected["destination_fingerprint"] = _fingerprint(destination)
    quantity = _upload_quantity(normalized) if product == UPLOAD_AUDIT else _quantity(normalized)
    if quantity is not None:
        projected["quantity"] = quantity
    direction = _text(normalized.get("direction"))
    if direction in _DIRECTIONS:
        projected["direction"] = direction
    if normalized.get("new_device") is True and not projected.get("device_exception"):
        projected["new_device"] = True
    result = _text(normalized.get("result"))
    if requested in _LOGIN:
        result = _text(normalized.get("login_result"))
    if result in _RESULTS:
        projected["result"] = result
    if product == UPLOAD_AUDIT:
        for name in ("upload_bytes", "object_count"):
            if type(normalized.get(name)) is int and normalized[name] >= 0:
                projected[name] = normalized[name]
        # 旧来源可能把读取统计塞进上传记录。没有传输计量字段时仅保留原观察，
        # 不把读操作的成功结果晋升为上传线索。有独立传输证据时仍照常判定。
        if (
            not verified
            and not {"upload_bytes", "object_count"}.intersection(projected)
            and {"read_count", "read_object", "access_object"}.intersection(normalized)
        ):
            return projected
        # 不完整结果及微量传输保留待核信号，不得完成外发规则。
        if (
            requested == "egress"
            and not exception
            and len(accounts) == 1
            and session
            and destination
            and direction in _DIRECTIONS
        ):
            review_reason: str | None = None
            if "result" in normalized and not isinstance(normalized["result"], str):
                return projected
            if result in ("failure", "denied"):
                if verified:
                    projected.update(action="egress_failed", category="transfer_attempt")
                return projected
            if not quantity and result in ("", "unknown"):
                # 同时缺传输量和结果时只留观察，尚无证据支持一次上传尝试。
                return projected
            if result != "success":
                review_reason = "result_unconfirmed"
            elif verified and projected.get("volume_kind") == "retry":
                # 重试保留凭证，既不新增字节，也不把重试时刻当作一次独立成功。
                review_reason = "repeated_part"
            elif not quantity:
                review_reason = "quantity_unknown"
            elif projected.get("upload_bytes", 0) <= 1 and projected.get("object_count", 0) <= 1:
                review_reason = "minimal_volume"
            if review_reason:
                projected.update(
                    action="egress_review", category="transfer_review", review_reason=review_reason
                )
                return projected
    if verified and requested == "sensitive_access" and projected.get("object_class") == "ordinary":
        # 上游动作与分类相矛盾。保留原始读取量，不能把普通对象写成敏感读取。
        return projected
    if _complete(product, normalized, accounts, session, requested) and not exception:
        projected["action"] = requested
        projected["category"] = _CATEGORIES[requested]
    return projected


def audit_entity_refs(projected: dict[str, Any]) -> list[BehaviorEntityRef]:
    """One account plus its session. A trusted device is only an auxiliary entity."""
    if "action" not in projected:
        return []
    account = projected.get("account_id")
    session = projected.get("session_id")
    if not isinstance(account, str) or not isinstance(session, str):
        return []
    refs = [
        BehaviorEntityRef(entity_type="user", entity_id=account, role="subject"),
        BehaviorEntityRef(entity_type="session", entity_id=session, role="session"),
    ]
    device = projected.get("trusted_device_fingerprint")
    if isinstance(device, str) and device:
        refs.append(BehaviorEntityRef(entity_type="device", entity_id=device, role="auxiliary"))
    return refs


def _complete(
    product: str,
    normalized: dict[str, Any],
    accounts: list[str],
    session: str,
    requested: str,
) -> bool:
    if (
        product not in AUDIT_PRODUCTS
        or len(accounts) != 1
        or not session
        or requested not in _CATEGORIES
    ):
        return False
    if product == ACCOUNT_AUDIT and requested in _LOGIN:
        located = _coarse(normalized.get("coarse_location")) or normalized.get("new_device") is True
        trusted = bool(_text(normalized.get("trusted_device")))
        # 失败登录可以保留来源，但不能当作成功的异常登录步骤。
        return _text(normalized.get("login_result")) == "success" and (
            requested == "login" or (trusted and bool(located))
        )
    if product == ACCOUNT_AUDIT and requested == "privilege_change":
        outcome = _text(normalized.get("result"))
        return ("result" not in normalized or outcome == "success") and bool(
            _text(normalized.get("privilege")) or _text(normalized.get("account_operation"))
        )
    if product == BUSINESS_AUDIT and requested in _BUSINESS:
        return (
            bool(_text(normalized.get("read_object")) or _text(normalized.get("access_object")))
            and (_text(normalized.get("result")) == "success")
            and _quantity(normalized) is not None
        )
    if product == UPLOAD_AUDIT and requested == "egress":
        outcome = _text(normalized.get("result"))
        return (
            bool(_text(normalized.get("destination")))
            and _text(normalized.get("direction")) in _DIRECTIONS
            and (_upload_quantity(normalized) is not None)
            and outcome == "success"
        )
    return False


def _requested_action(product: str, normalized: dict[str, Any]) -> str:
    raw = normalized.get("audit_action") or normalized.get("action")
    if not isinstance(raw, str):
        return ""
    verb = raw.strip()
    if product == ACCOUNT_AUDIT and verb in {"login", "anomalous_login", "privilege_change"}:
        return verb
    if product == BUSINESS_AUDIT and verb in _BUSINESS:
        return verb
    if product == UPLOAD_AUDIT and verb == "egress":
        return verb
    return ""


def _accounts(normalized: dict[str, Any]) -> list[str]:
    many = normalized.get("accounts")
    if isinstance(many, list):
        return [item.strip() for item in many if isinstance(item, str) and item.strip()]
    one = normalized.get("account") or normalized.get("account_id")
    if isinstance(one, str) and one.strip():
        return [one.strip()]
    return []


def _exception(normalized: dict[str, Any]) -> str:
    raw = normalized.get("audit_exception")
    if isinstance(raw, str) and raw.strip() == "permission_revocation":
        return (
            "permission_revocation" if normalized.get("audit_action") == "privilege_change" else ""
        )
    if isinstance(raw, str) and raw.strip() in _EXCEPTIONS:
        return raw.strip()
    return ""


def _quantity(normalized: dict[str, Any]) -> int | None:
    return _number(normalized, "quantity", "read_count")


def _upload_quantity(normalized: dict[str, Any]) -> int | None:
    return _number(normalized, "upload_bytes", "object_count")


def _number(normalized: dict[str, Any], *keys: str) -> int | None:
    for key in keys:
        value = normalized.get(key)
        if type(value) is int and not isinstance(value, bool) and value > 0:
            return value
    return None


def _coarse(value: Any) -> str:
    text = _text(value)
    if not text or _looks_precise(text):
        return ""
    return text


def _looks_precise(value: str) -> bool:
    if any(separator in value for separator in ("/", "\\", "@")):
        return True
    parts = value.split(".")
    return len(parts) == 4 and all(part.isdigit() for part in parts)


def _fingerprint(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""
