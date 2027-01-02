"""OpenHarmony EDR Probe disposal command builder, recovery mapping, and receipt verification (Section 5 & 6.3)."""

from __future__ import annotations

import hashlib
import hmac
import json
import re
import time
from typing import TYPE_CHECKING, Any

from app.adapters.contracts import EndpointCommandValidationError
from app.adapters.ohos_probe.protocol import normalize_ndjson_frame

if TYPE_CHECKING:
    from .command_contract import CommandContract

IOC_UPDATE_OPERATION = "UPDATE_IOC_RULES"
HOST_ISOLATION_OPERATIONS = frozenset({"ISOLATE_HOST", "RELEASE_HOST_ISOLATION", "GET_HOST_ISOLATION"})
ENDPOINT_RESPONSE_OPERATIONS = frozenset({
    "KILL_NATIVE_PROCESS", "QUARANTINE_FILE", "RESTORE_QUARANTINED_FILE", "COLLECT_EVIDENCE",
})
_NATIVE_PATH = re.compile(r"/data/local/tmp/[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,63}")
_EVIDENCE_INBOX_PATH = re.compile(
    r"/data/service/el1/public/edr_probe_response/inbox/[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,63}"
)
_SHA256 = re.compile(r"[0-9a-f]{64}")
_BOOT_ID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_OBSERVER_ID = re.compile(r"[0-9]{1,10}-[0-9]{1,20}")
_KILL_FIELDS = {"pid", "startTicks", "exePath"}
KILL_GENERATION_FIELDS = _KILL_FIELDS | {"bootId", "processObserverId", "execGen"}
_REAL_EVIDENCE_ROOTS = ("/data/local/tmp/", "/data/app/", "/data/storage/", "/system/",
                        "/vendor/", "/data/service/el1/public/")
_PROBE_PRIVATE_ROOTS = tuple(
    f"/data/service/el1/public/{name}/" for name in ("edr_probe", "edr_probe_tls", "edr_probe_response")
)

ALLOWED_PROBE_OPERATIONS: frozenset[str] = frozenset(
    {
        "ADD_APP_RUNNING_CONTROL_RULE",
        "DELETE_APP_RUNNING_CONTROL_RULE",
        "ADD_APP_INSTALL_CONTROL_RULE",
        "DELETE_APP_INSTALL_CONTROL_RULE",
        "REVOKE_PERMISSION",
        "SET_MUTE_POLICY",
        "SET_DISABLE_POLICY",
        "UPDATE_WATCH_DIRS",
    }
) | HOST_ISOLATION_OPERATIONS | ENDPOINT_RESPONSE_OPERATIONS

# 本组处置只接受显式操作员指令，不进入推荐动作目录。
ALL_PROBE_TOOL_NAMES: frozenset[str] = (ALLOWED_PROBE_OPERATIONS - ENDPOINT_RESPONSE_OPERATIONS) | {IOC_UPDATE_OPERATION}

NON_REVERSIBLE_OPERATIONS: frozenset[str] = frozenset({
    "REVOKE_PERMISSION", "KILL_NATIVE_PROCESS", "COLLECT_EVIDENCE",
})

ALLOWED_INSTALL_RULE_TYPES: frozenset[str] = frozenset(
    {
        "DISALLOWED_INSTALL",
        "ALLOWED_INSTALL",
        "DISALLOWED_UNINSTALL",
    }
)

ALLOWED_MUTE_CALLER_TYPES: frozenset[str] = frozenset({"CAMERA", "MICROPHONE"})
ALLOWED_WATCH_DIR_MODES: frozenset[str] = frozenset({"ADD", "REMOVE"})

IOC_UPDATE_MAP_KEYS: frozenset[str] = frozenset(
    {
        "sha256Blacklist",
        "ipBlacklist",
        "portBlacklist",
        "bundleBlacklist",
    }
)

IOC_UPDATE_LIST_KEYS: frozenset[str] = frozenset(
    {
        "pathBlacklist",
        "cmdlineKeywords",
        "domainBlacklist",
        "exceptions",
    }
)

IOC_UPDATE_ALLOWED_KEYS: frozenset[str] = (
    frozenset({"version", "op", "scope"}) | IOC_UPDATE_MAP_KEYS | IOC_UPDATE_LIST_KEYS
)

# P0-04：增量语义。add 合并保留旧项；remove 仅删指定项；replace 整类替换；
# scope 限定本次只触碰哪些类目，其余类目原样保留、不被带入。
IOC_UPDATE_OPS: frozenset[str] = frozenset({"add", "remove", "replace"})
IOC_UPDATE_CATEGORY_KEYS: frozenset[str] = IOC_UPDATE_MAP_KEYS | IOC_UPDATE_LIST_KEYS
# 链式规则端侧内置自测，SOC 不开放运营；显式拒绝而非静默丢弃。
IOC_UPDATE_UNSUPPORTED_KEYS: frozenset[str] = frozenset({"chains"})

_INDICATOR_SEVERITIES: frozenset[str] = frozenset({"INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"})

# Section 6.3 Category-scoped recommendation whitelist
CATEGORY_ALLOWED_OPERATIONS: dict[str, frozenset[str]] = {
    "A8_HAP_PERM": frozenset(
        {
            "REVOKE_PERMISSION",
            "SET_MUTE_POLICY",
            "SET_DISABLE_POLICY",
            "ADD_APP_RUNNING_CONTROL_RULE",
            "DELETE_APP_RUNNING_CONTROL_RULE",
            "ADD_APP_INSTALL_CONTROL_RULE",
            "DELETE_APP_INSTALL_CONTROL_RULE",
        }
    ),
    "A1_PROCESS": frozenset(
        {
            "ADD_APP_RUNNING_CONTROL_RULE",
            "DELETE_APP_RUNNING_CONTROL_RULE",
            IOC_UPDATE_OPERATION,
        }
    ),
    "A4_MEM_INJECT": frozenset(
        {
            "ADD_APP_RUNNING_CONTROL_RULE",
            "DELETE_APP_RUNNING_CONTROL_RULE",
            IOC_UPDATE_OPERATION,
        }
    ),
    "A3_NETWORK": frozenset({IOC_UPDATE_OPERATION}),
    "A2_FILE": frozenset({"UPDATE_WATCH_DIRS"}),
    "A5_PERSISTENCE": frozenset(),
    "A7_BASELINE": frozenset(),
    "A9_SYS_LOG": frozenset(),
    "B1_DSOFTBUS": frozenset(),
}

_LEGACY_PAIR_PARTS: tuple[tuple[str, str], ...] = (
    ("block", "ip"),
    ("unblock", "ip"),
    ("block", "domain"),
    ("unblock", "domain"),
    ("isolate", "host"),
    ("cancel_host", "isolation"),
    ("quarantine", "file"),
    ("restore", "file"),
    ("block", "process"),
    ("scan_host_for", "virus"),
    ("disable", "account"),
    ("restore", "account"),
    ("force", "logout"),
    ("reset", "password"),
    ("revoke", "token"),
    ("create", "ticket"),
    ("close_false_positive", "ticket"),
    ("notify_security", "team"),
    ("update_source_event", "disposition"),
)
LEGACY_FORBIDDEN_TOOLS: frozenset[str] = frozenset(f"{a}_{b}" for a, b in _LEGACY_PAIR_PARTS)

MANUAL_FALLBACK_TEXT = "无自动动作，等待人工"


class ProbeCommandValidationError(EndpointCommandValidationError):
    """Raised when a probe disposal operation or COMMAND payload violates Section 5 / 6.3."""


def is_operation_reversible(op: str) -> bool:
    """Return True if *op* supports automatic recovery/reversal."""
    from app.adapters.ohos_probe.operation_catalog import AUTO_ROLLBACK, REVERSIBILITY

    return REVERSIBILITY.get(op) == AUTO_ROLLBACK


def _real_evidence_path(path: Any) -> bool:
    if not isinstance(path, str) or not path.startswith(_REAL_EVIDENCE_ROOTS) or len(path) > 4096:
        return False
    if path.startswith(_PROBE_PRIVATE_ROOTS) or any(part in path for part in ("..", "//", "/./", "\x00")):
        return False
    try:
        return len(path.encode("utf-8")) <= 4096 and bool(
            re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,63}", path.rsplit("/", 1)[-1])
        )
    except UnicodeEncodeError:
        return False


def _validate_endpoint_params(op: str, params: dict[str, Any] | None) -> dict[str, Any]:
    if not isinstance(params, dict):
        raise ProbeCommandValidationError(f"{op} requires explicit params")
    if op == "KILL_NATIVE_PROCESS":
        pid, ticks, exe = (params.get(key) for key in ("pid", "startTicks", "exePath"))
        valid = (
            params.keys() in (_KILL_FIELDS, KILL_GENERATION_FIELDS)
            and type(pid) is int and 1 < pid < 2**31
            and type(ticks) is int and 0 < ticks < 2**63
            and isinstance(exe, str) and _NATIVE_PATH.fullmatch(exe)
        )
        if valid and params.keys() == KILL_GENERATION_FIELDS:
            boot, observer, generation = (params[key] for key in ("bootId", "processObserverId", "execGen"))
            valid = (isinstance(boot, str) and _BOOT_ID.fullmatch(boot)
                     and isinstance(observer, str) and _OBSERVER_ID.fullmatch(observer)
                     and type(generation) is int and 0 < generation < 2**63)
    else:
        path = params.get("path")
        staged = isinstance(path, str) and _EVIDENCE_INBOX_PATH.fullmatch(path)
        staging_id = params.get("stagingId")
        pinned = isinstance(staging_id, str) and _SHA256.fullmatch(staging_id)
        digest = params.get("sha256")
        hashed = isinstance(digest, str) and _SHA256.fullmatch(digest)
        if op == "COLLECT_EVIDENCE":
            kind = params.get("kind")
            valid = (
                (
                    kind == "file"
                    and params.keys() == {"kind", "path", "stagingId", "sha256"}
                    and staged
                    and pinned
                    and hashed
                )
                or (
                    kind == "realfile"
                    and params.keys() == {"kind", "path"}
                    and _real_evidence_path(path)
                )
                or (kind == "processes" and params.keys() == {"kind"})
                or (
                    kind == "log"
                    and params.keys() == {"kind", "log"}
                    and params["log"] in ("probe_events", "command_audit")
                )
            )
        else:
            valid = staged and hashed
            if op == "RESTORE_QUARANTINED_FILE":
                quarantine_id = params.get("quarantineId")
                valid = (
                    valid
                    and (
                        params.keys() == {"path", "sha256", "quarantineId"}
                        or (
                            pinned
                            and params.keys() == {"path", "sha256", "stagingId", "quarantineId"}
                        )
                    )
                    and isinstance(quarantine_id, str)
                    and _SHA256.fullmatch(quarantine_id)
                )
            else:
                valid = valid and pinned and params.keys() == {"path", "sha256", "stagingId"}
    if not valid:
        raise ProbeCommandValidationError(f"{op} has invalid or out-of-scope params")
    return dict(params)


def validate_and_normalize_operation(
    op: str,
    params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate and fill defaults for one probe ``operations[]`` entry (Section 6.3).

    Raises ``ProbeCommandValidationError`` on invalid ``op`` or missing required parameters.
    Note: ``iocUpdate`` / ``UPDATE_IOC_RULES`` is NOT allowed inside ``operations[]``.
    """
    if not isinstance(op, str) or not op.strip():
        raise ProbeCommandValidationError("operation 'op' must be a non-empty string")
    op_clean = op.strip()
    if op_clean in {"iocUpdate", IOC_UPDATE_OPERATION}:
        raise ProbeCommandValidationError("iocUpdate must be a top-level sibling of operations, not inside operations")
    if op_clean not in ALLOWED_PROBE_OPERATIONS:
        raise ProbeCommandValidationError(f"unsupported probe operation: {op_clean!r}")

    if op_clean in HOST_ISOLATION_OPERATIONS:
        if params is not None and (not isinstance(params, dict) or params):
            raise ProbeCommandValidationError(f"{op_clean} requires empty params")
        return {"op": op_clean, "params": {}}
    if op_clean in ENDPOINT_RESPONSE_OPERATIONS:
        return {"op": op_clean, "params": _validate_endpoint_params(op_clean, params)}

    raw_params = dict(params or {})

    if op_clean in {"ADD_APP_RUNNING_CONTROL_RULE", "DELETE_APP_RUNNING_CONTROL_RULE"}:
        app_id = str(raw_params.get("appId") or raw_params.get("app_id") or "").strip()
        bundle_name = str(raw_params.get("bundleName") or raw_params.get("bundle_name") or "").strip()
        if not app_id and not bundle_name:
            raise ProbeCommandValidationError(f"{op_clean} requires non-empty appId or bundleName")
        user_id = raw_params.get("userId", raw_params.get("user_id"))
        if not isinstance(user_id, int) or isinstance(user_id, bool) or not 0 <= user_id < 2**31:
            # P0-07：不得静默默认 userId=100（可能误指向其他用户）；须显式合法 userId，否则拒绝。
            raise ProbeCommandValidationError(f"{op_clean} requires explicit valid userId (0..2^31-1)")
        allow_running = raw_params.get("allowRunning", raw_params.get("allow_running", False))
        if not isinstance(allow_running, bool):
            allow_running = False
        normalized: dict[str, Any] = {
            "userId": user_id,
            "allowRunning": allow_running,
        }
        if "tokenId" in raw_params:
            token = raw_params["tokenId"]
            if type(token) is not int or not 0 < token < 2**32:
                raise ProbeCommandValidationError("invalid application tokenId")
            normalized["tokenId"] = token
        if app_id:
            normalized["appId"] = app_id
        if bundle_name:
            normalized["bundleName"] = bundle_name
        control_msg = raw_params.get("controlMessage") or raw_params.get("control_message")
        if isinstance(control_msg, str) and control_msg.strip():
            normalized["controlMessage"] = control_msg.strip()
        return {"op": op_clean, "params": normalized}

    if op_clean in {"ADD_APP_INSTALL_CONTROL_RULE", "DELETE_APP_INSTALL_CONTROL_RULE"}:
        app_ids_raw = raw_params.get("appIds") or raw_params.get("app_ids")
        if not isinstance(app_ids_raw, list):
            raise ProbeCommandValidationError(f"{op_clean} requires non-empty appIds list")
        app_ids = [str(item).strip() for item in app_ids_raw if isinstance(item, str) and str(item).strip()]
        if not app_ids:
            raise ProbeCommandValidationError(f"{op_clean} requires at least one non-empty appId in appIds")
        rule_type = str(raw_params.get("ruleType") or raw_params.get("rule_type") or "DISALLOWED_INSTALL").strip()
        if rule_type not in ALLOWED_INSTALL_RULE_TYPES:
            raise ProbeCommandValidationError(
                f"{op_clean} ruleType must be one of {sorted(ALLOWED_INSTALL_RULE_TYPES)}, got {rule_type!r}"
            )
        user_id = raw_params.get("userId", raw_params.get("user_id"))
        if not isinstance(user_id, int) or isinstance(user_id, bool) or not 0 <= user_id < 2**31:
            # P0-07：不得静默默认 userId=100（可能误指向其他用户）；须显式合法 userId，否则拒绝。
            raise ProbeCommandValidationError(f"{op_clean} requires explicit valid userId (0..2^31-1)")
        return {
            "op": op_clean,
            "params": {
                "appIds": app_ids,
                "ruleType": rule_type,
                "userId": user_id,
            },
        }

    if op_clean == "REVOKE_PERMISSION":
        bundle_name = str(raw_params.get("bundleName") or raw_params.get("bundle_name") or "").strip()
        permission_name = str(raw_params.get("permissionName") or raw_params.get("permission_name") or "").strip()
        if not bundle_name or not permission_name:
            raise ProbeCommandValidationError("REVOKE_PERMISSION requires non-empty bundleName and permissionName")
        user_id = raw_params.get("userId", raw_params.get("user_id"))
        if not isinstance(user_id, int) or isinstance(user_id, bool) or not 0 <= user_id < 2**31:
            # P0-07：不得静默默认 userId=100（可能误指向其他用户）；须显式合法 userId，否则拒绝。
            raise ProbeCommandValidationError(f"{op_clean} requires explicit valid userId (0..2^31-1)")
        inst_index = raw_params.get("instIndex", raw_params.get("inst_index", 0))
        if not isinstance(inst_index, int) or isinstance(inst_index, bool):
            inst_index = 0
        kill_process = raw_params.get("killProcess", raw_params.get("kill_process", False))
        if not isinstance(kill_process, bool):
            kill_process = False
        return {
            "op": op_clean,
            "params": {
                "bundleName": bundle_name,
                "permissionName": permission_name,
                "userId": user_id,
                "killProcess": kill_process,
                "instIndex": inst_index,
            },
        }

    if op_clean == "SET_MUTE_POLICY":
        caller_type = str(raw_params.get("callerType") or raw_params.get("caller_type") or "").strip()
        if caller_type not in ALLOWED_MUTE_CALLER_TYPES:
            raise ProbeCommandValidationError(
                f"SET_MUTE_POLICY requires callerType in {sorted(ALLOWED_MUTE_CALLER_TYPES)}, got {caller_type!r}"
            )
        is_mute = raw_params.get("isMute", raw_params.get("is_mute", True))
        if not isinstance(is_mute, bool):
            is_mute = True
        return {
            "op": op_clean,
            "params": {
                "callerType": caller_type,
                "isMute": is_mute,
            },
        }

    if op_clean == "SET_DISABLE_POLICY":
        permission_name = str(raw_params.get("permissionName") or raw_params.get("permission_name") or "").strip()
        if not permission_name:
            raise ProbeCommandValidationError("SET_DISABLE_POLICY requires non-empty permissionName")
        is_disable = raw_params.get("isDisable", raw_params.get("is_disable", True))
        if not isinstance(is_disable, bool):
            is_disable = True
        return {
            "op": op_clean,
            "params": {
                "permissionName": permission_name,
                "isDisable": is_disable,
            },
        }

    if op_clean == "UPDATE_WATCH_DIRS":
        mode = str(raw_params.get("mode") or "").strip()
        if mode not in ALLOWED_WATCH_DIR_MODES:
            raise ProbeCommandValidationError(
                f"UPDATE_WATCH_DIRS requires mode in {sorted(ALLOWED_WATCH_DIR_MODES)}, got {mode!r}"
            )
        dirs_raw = raw_params.get("dirs")
        if not isinstance(dirs_raw, list):
            raise ProbeCommandValidationError("UPDATE_WATCH_DIRS requires non-empty dirs list")
        dirs = [str(d).strip() for d in dirs_raw if isinstance(d, str) and str(d).strip()]
        if not dirs:
            raise ProbeCommandValidationError("UPDATE_WATCH_DIRS requires at least one non-empty directory in dirs")
        return {
            "op": op_clean,
            "params": {
                "mode": mode,
                "dirs": dirs,
            },
        }

    raise ProbeCommandValidationError(f"unhandled probe operation: {op_clean!r}")


def _normalize_indicator(value: Any, *, where: str) -> dict[str, Any]:
    """Keep ruleId plus an explicit severity. A bare string is only a ruleId."""
    if isinstance(value, str):
        rule_id = value.strip()
        if not rule_id:
            raise ProbeCommandValidationError(f"{where} ruleId must be non-empty")
        return {"ruleId": rule_id}
    if not isinstance(value, dict):
        raise ProbeCommandValidationError(f"{where} must be a ruleId string or indicator object")
    rule_id = str(value.get("ruleId") or "").strip()
    if not rule_id:
        raise ProbeCommandValidationError(f"{where} requires ruleId")
    indicator: dict[str, Any] = {"ruleId": rule_id}
    severity = value.get("severity")
    if severity is not None:
        severity_name = str(severity).strip()
        if severity_name not in _INDICATOR_SEVERITIES:
            raise ProbeCommandValidationError(f"{where} severity must be one of {sorted(_INDICATOR_SEVERITIES)}")
        indicator["severity"] = severity_name
    confidence = value.get("confidence")
    if isinstance(confidence, int) and not isinstance(confidence, bool):
        if not 1 <= confidence <= 100:
            raise ProbeCommandValidationError(f"{where} confidence must be 1..100")
        indicator["confidence"] = confidence
    version = value.get("version")
    if isinstance(version, str) and version.strip():
        indicator["version"] = version.strip()
    expires_at = value.get("expiresAt")
    if expires_at is not None:
        if type(expires_at) is not int or not 1 <= expires_at < 2**63:
            raise ProbeCommandValidationError(f"{where} expiresAt must be a positive epoch millisecond")
        indicator["expiresAt"] = expires_at
    if "offlineBlock" in value:
        enabled = value["offlineBlock"]
        if type(enabled) is not bool or (enabled and (
            not where.startswith("iocUpdate.sha256Blacklist.")
            or not _SHA256.fullmatch(where.removeprefix("iocUpdate.sha256Blacklist.").strip().lower())
            or indicator.get("severity") != "CRITICAL"
            or indicator.get("confidence", 0) < 90
            or expires_at is None
        )):
            raise ProbeCommandValidationError(f"{where} offlineBlock requires SHA-256, CRITICAL, confidence >=90 and expiry")
        indicator["offlineBlock"] = enabled
    return indicator


def empty_ioc_category(key: str) -> dict[str, Any] | list[Any]:
    """Wire value that tells the probe to replace a category with an empty table.

    ``null`` stays in the desired document as this empty value. Omitting the key
    would leave the probe's previous table in place.
    """
    if key in IOC_UPDATE_LIST_KEYS:
        return []
    if key in IOC_UPDATE_MAP_KEYS:
        return {}
    raise ProbeCommandValidationError(f"iocUpdate.{key} cannot be cleared")


def action_ioc_document(parameters: dict[str, Any]) -> dict[str, Any] | None:
    """只有未提供 IOC 文档的裸目标才能从实体合成指标。"""
    nested = parameters.get("parameters")
    nested = nested if isinstance(nested, dict) else {}
    for source in (parameters, nested):
        if "iocUpdate" in source:
            doc = source["iocUpdate"]
            break
    else:
        doc = nested or parameters
        if IOC_UPDATE_ALLOWED_KEYS.isdisjoint(doc) and IOC_UPDATE_UNSUPPORTED_KEYS.isdisjoint(doc):
            return None
    if not isinstance(doc, dict) or not IOC_UPDATE_CATEGORY_KEYS.intersection(doc):
        raise ProbeCommandValidationError("iocUpdate requires an IOC category")
    return {"op": "add", **doc}


def validate_and_normalize_ioc_update(ioc_update: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize top-level ``iocUpdate`` object (Section 6.3)."""
    if not isinstance(ioc_update, dict) or not ioc_update:
        raise ProbeCommandValidationError("iocUpdate must be a non-empty object")

    unknown_keys = set(ioc_update.keys()) - IOC_UPDATE_ALLOWED_KEYS
    if unknown_keys:
        unsupported = unknown_keys & IOC_UPDATE_UNSUPPORTED_KEYS
        if unsupported:
            raise ProbeCommandValidationError(
                f"iocUpdate category unsupported for SOC operation: {sorted(unsupported)}"
            )
        raise ProbeCommandValidationError(f"iocUpdate contains unsupported keys: {sorted(unknown_keys)}")

    # P0-04：增删替换语义与作用域校验。
    op = str(ioc_update.get("op", "replace")).strip().lower()
    if op not in IOC_UPDATE_OPS:
        raise ProbeCommandValidationError(f"iocUpdate.op must be one of {sorted(IOC_UPDATE_OPS)}")
    scope_raw = ioc_update.get("scope")
    scope: list[str] | None = None
    if scope_raw is not None:
        if not isinstance(scope_raw, list) or not all(isinstance(s, str) for s in scope_raw):
            raise ProbeCommandValidationError("iocUpdate.scope must be an array of category names")
        scope = [s.strip() for s in scope_raw if s.strip()]
        bad_scope = set(scope) - IOC_UPDATE_CATEGORY_KEYS
        if bad_scope:
            raise ProbeCommandValidationError(f"iocUpdate.scope contains unknown categories: {sorted(bad_scope)}")

    version = str(ioc_update.get("version") or "").strip()
    if not version:
        version = f"soc-v{int(time.time())}"

    normalized: dict[str, Any] = {"version": version, "op": op}
    if scope is not None:
        normalized["scope"] = scope
    for key in ("sha256Blacklist", "ipBlacklist", "bundleBlacklist"):
        if key not in ioc_update:
            continue
        val = ioc_update[key]
        if val is None:
            normalized[key] = {}
            continue
        if not isinstance(val, dict):
            raise ProbeCommandValidationError(
                f"iocUpdate.{key} must be a JSON object mapping string -> ruleId"
            )
        normalized[key] = {
            str(k).strip(): _normalize_indicator(v, where=f"iocUpdate.{key}.{k}")
            for k, v in val.items()
            if str(k).strip()
        }

    array_fields = {
        "pathBlacklist": "path",
        "cmdlineKeywords": "keyword",
        "domainBlacklist": "domain",
    }
    for key, name_field in array_fields.items():
        if key not in ioc_update:
            continue
        val = ioc_update[key]
        if val is None:
            normalized[key] = []
            continue
        if isinstance(val, dict):
            raise ProbeCommandValidationError(
                f"iocUpdate.{key} must be an array of objects with {name_field} and ruleId"
            )
        if not isinstance(val, list):
            raise ProbeCommandValidationError(f"iocUpdate.{key} must be an array")
        items: list[dict[str, Any]] = []
        for item in val:
            if not isinstance(item, dict):
                raise ProbeCommandValidationError(f"iocUpdate.{key} items must be objects")
            name = str(item.get(name_field) or "").strip()
            if not name:
                raise ProbeCommandValidationError(f"iocUpdate.{key} item requires non-empty {name_field}")
            indicator = _normalize_indicator(item, where=f"iocUpdate.{key}")
            indicator[name_field] = name
            items.append(indicator)
        normalized[key] = items

    if "exceptions" in ioc_update:
        exceptions_raw = ioc_update["exceptions"]
        if exceptions_raw is None:
            normalized["exceptions"] = []
        elif not isinstance(exceptions_raw, list):
            raise ProbeCommandValidationError("iocUpdate.exceptions must be an array")
        else:
            exceptions: list[dict[str, str]] = []
            for item in exceptions_raw:
                if not isinstance(item, dict):
                    raise ProbeCommandValidationError("iocUpdate.exceptions items must be objects")
                kept: dict[str, str] = {}
                for field in ("ruleId", "path", "sha256", "bundleName"):
                    raw_field = item.get(field)
                    if isinstance(raw_field, str) and raw_field.strip():
                        kept[field] = raw_field.strip()
                if not kept:
                    raise ProbeCommandValidationError(
                        "iocUpdate.exceptions item requires ruleId, path, sha256, or bundleName"
                    )
                exceptions.append(kept)
            normalized["exceptions"] = exceptions

    if "portBlacklist" in ioc_update:
        if ioc_update["portBlacklist"] is None:
            normalized["portBlacklist"] = {}
            return normalized
        port_map = ioc_update["portBlacklist"]
        if not isinstance(port_map, dict):
            raise ProbeCommandValidationError("iocUpdate.portBlacklist must be a JSON object mapping decimal port string -> ruleId")
        norm_ports: dict[str, dict[str, Any]] = {}
        for k, v in port_map.items():
            key_str = str(k).strip()
            if not key_str.isdigit() or not (1 <= int(key_str) <= 65535):
                raise ProbeCommandValidationError(f"iocUpdate.portBlacklist key must be decimal port string 1..65535, got {k!r}")
            norm_ports[key_str] = _normalize_indicator(v, where=f"iocUpdate.portBlacklist.{key_str}")
        normalized["portBlacklist"] = norm_ports

    return normalized


def canonical_json(value: Any) -> str:
    """Match the probe CommandMacMaterial canonical JSON: sorted keys, no extra spaces."""
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True)


_IOC_LIST_NAME_FIELD = {
    "pathBlacklist": "path",
    "cmdlineKeywords": "keyword",
    "domainBlacklist": "domain",
}


def _ioc_list_item_key(key: str, item: Any) -> str:
    if not isinstance(item, dict):
        return ""
    name_field = _IOC_LIST_NAME_FIELD.get(key)
    if name_field:
        return str(item.get(name_field) or "")
    return canonical_json(item)


def merge_ioc_document(
    existing: dict[str, Any] | None,
    update: dict[str, Any],
) -> dict[str, Any]:
    """P0-04：按 add/remove/replace/scope 组装设备全量文档。

    - add：map 合并、array 去重追加，保留旧项；
    - remove：仅删除指定 key/项；
    - replace：整类替换（null 清类）；
    - scope：只触碰列出的类目，其余类目从基线原样保留，绝不被本次更新带入。
    返回的设备文档不含 op/scope（语义由 SOC 消费，端侧只收全量类目）。
    """
    base = dict(existing) if isinstance(existing, dict) else {}
    op = str(update.get("op") or "replace").strip().lower()
    scope = update.get("scope")
    scope_set = set(scope) if isinstance(scope, list) else None
    present = [k for k in update if k in IOC_UPDATE_CATEGORY_KEYS]
    targets = [k for k in present if scope_set is None or k in scope_set]

    merged: dict[str, Any] = dict(base)
    new_version = str(update.get("version") or "").strip()
    if new_version:
        merged["version"] = new_version

    for key in targets:
        value = update[key]
        cur = base.get(key)
        if value is None:
            merged[key] = empty_ioc_category(key)
            continue
        if op == "replace":
            merged[key] = value
        elif op == "add":
            if key in IOC_UPDATE_MAP_KEYS:
                cur_map = cur if isinstance(cur, dict) else {}
                add_map = value if isinstance(value, dict) else {}
                merged[key] = {**cur_map, **add_map}
            else:
                cur_list = list(cur) if isinstance(cur, list) else []
                seen = {_ioc_list_item_key(key, item) for item in cur_list}
                out = list(cur_list)
                for item in value if isinstance(value, list) else []:
                    ident = _ioc_list_item_key(key, item)
                    if ident and ident not in seen:
                        out.append(item)
                        seen.add(ident)
                merged[key] = out
        elif op == "remove":
            if key in IOC_UPDATE_MAP_KEYS:
                cur_map = dict(cur) if isinstance(cur, dict) else {}
                for k in value if isinstance(value, dict) else {}:
                    cur_map.pop(str(k), None)
                merged[key] = cur_map
            else:
                cur_list = cur if isinstance(cur, list) else []
                remove_ids = {
                    _ioc_list_item_key(key, item)
                    for item in (value if isinstance(value, list) else [])
                }
                merged[key] = [
                    item for item in cur_list if _ioc_list_item_key(key, item) not in remove_ids
                ]
    merged.pop("op", None)
    merged.pop("scope", None)
    return merged


def message_mac(token: str, message: dict[str, Any]) -> str:
    """MAC over the canonical message with the ``mac`` field removed.

    Heartbeats, events and receipts use this. COMMAND keeps ``command_mac``.
    """
    body = {key: value for key, value in message.items() if key != "mac"}
    return hmac.new(token.encode("utf-8"), canonical_json(body).encode("utf-8"), hashlib.sha256).hexdigest()


def device_mac(device_secret: str, message: dict[str, Any]) -> str:
    """MAC over the canonical message with ``mac`` and ``deviceMac`` removed.

    The key is the per-device secret, not the shared deployment token. A client
    that only knows the token cannot produce this value for another device.
    """
    body = {key: value for key, value in message.items() if key not in {"mac", "deviceMac"}}
    return hmac.new(
        device_secret.encode("utf-8"),
        canonical_json(body).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_uplink_mac(message: dict[str, Any], token: str) -> bool:
    if not token or not isinstance(message, dict):
        return False
    presented = message.get("mac")
    if not isinstance(presented, str) or not presented:
        return False
    return hmac.compare_digest(message_mac(token, message), presented)


def verify_uplink_device(message: dict[str, Any], token: str, device_secret: str) -> bool:
    """Require both the shared-token MAC and the device-secret MAC."""
    if not verify_uplink_mac(message, token) or not device_secret or not isinstance(message, dict):
        return False
    presented = message.get("deviceMac")
    if not isinstance(presented, str) or not presented:
        return False
    return hmac.compare_digest(device_mac(device_secret, message), presented)


def command_mac(token: str, command_id: str, timestamp_ms: int, operations: list[dict[str, Any]], ioc_update: dict[str, Any] | None) -> str:
    material = f"{command_id}\n{timestamp_ms}\n{canonical_json(operations)}\n"
    material += "null" if ioc_update is None else canonical_json(ioc_update)
    return hmac.new(token.encode("utf-8"), material.encode("utf-8"), hashlib.sha256).hexdigest()


def build_command_frame(
    *,
    command_id: str,
    operations: list[dict[str, Any]] | None = None,
    ioc_update: dict[str, Any] | None = None,
    timestamp_ms: int | None = None,
    token: str | None = None,
    contract: CommandContract | None = None,
) -> tuple[dict[str, Any], str]:
    """Build and validate a single-line NDJSON ``COMMAND`` frame (Section 5 & 6.3).

    Returns ``(command_dict, single_line_ndjson_with_newline)``.
    """
    if not isinstance(command_id, str) or not command_id.strip():
        raise ProbeCommandValidationError("commandId must be non-empty")

    if len(command_id.strip().encode("utf-8")) > 128:
        raise ProbeCommandValidationError("invalid_command_id")
    if operations is not None and (not isinstance(operations, list) or len(operations) > 64):
        raise ProbeCommandValidationError("invalid_operations")
    from .command_contract import LEGACY, classify, split_target_denial

    norm_ops: list[dict[str, Any]] = []
    for item in operations or []:
        if not isinstance(item, dict):
            raise ProbeCommandValidationError("each operation in operations must be an object")
        op_name = str(item.get("op") or "").strip()
        if op_name in HOST_ISOLATION_OPERATIONS and "params" in item and not isinstance(item["params"], dict):
            raise ProbeCommandValidationError(f"{op_name} requires empty object params")
        raw_params = item.get("params")
        op_params = raw_params if isinstance(raw_params, dict) else {}
        # 旧模式允许缺省布尔值。分域在归一化之前核对原始目标，不能把非法值替换成写操作。
        if contract and contract.response_owner:
            if reason := split_target_denial(op_name, op_params):
                raise ProbeCommandValidationError(reason)
        norm_ops.append(validate_and_normalize_operation(op_name, op_params))

    if any(item["op"] in HOST_ISOLATION_OPERATIONS for item in norm_ops) and (
        len(norm_ops) != 1 or ioc_update is not None
    ):
        raise ProbeCommandValidationError("host isolation requires one standalone operation")
    if any(item["op"] in ENDPOINT_RESPONSE_OPERATIONS for item in norm_ops) and (
        len(norm_ops) != 1 or ioc_update is not None or not token
    ):
        raise ProbeCommandValidationError("endpoint response requires a signed standalone command")

    norm_ioc: dict[str, Any] | None = None
    ioc_semantics = False
    if ioc_update is not None:
        norm_ioc = validate_and_normalize_ioc_update(ioc_update)
        # P0-04：op/scope 由 SOC 组装消费，端侧只收全量类目；携带语义时升 wireVersion。
        ioc_semantics = norm_ioc.get("op", "replace") != "replace" or "scope" in norm_ioc
        norm_ioc = {k: v for k, v in norm_ioc.items() if k not in ("op", "scope")}

    if not norm_ops and norm_ioc is None:
        raise ProbeCommandValidationError("COMMAND must contain non-empty operations or iocUpdate")

    # 协商只限制许可的组合，不改 v1 业务对象、步骤次序、签名材料或线上字段。
    (contract or LEGACY).check(classify(norm_ops, norm_ioc))
    if contract and contract.response_owner:
        for operation in norm_ops:
            if reason := split_target_denial(operation["op"], operation["params"]):
                raise ProbeCommandValidationError(reason)
    if contract and contract.mode == "single_plane" and not token:
        raise ProbeCommandValidationError("probe_command_contract_unverified")
    ts = timestamp_ms if isinstance(timestamp_ms, int) and timestamp_ms > 0 else int(time.time() * 1000)

    cmd_obj: dict[str, Any] = {
        "msgType": "COMMAND",
        "commandId": command_id.strip(),
        "timestampMs": ts,
        "operations": norm_ops,
    }
    if norm_ioc is not None:
        cmd_obj["iocUpdate"] = norm_ioc
    if ioc_semantics:
        cmd_obj["wireVersion"] = "2.0"
    if token:
        cmd_obj["mac"] = command_mac(token, cmd_obj["commandId"], ts, norm_ops, norm_ioc)

    frame = normalize_ndjson_frame(cmd_obj)
    if frame is None:
        raise ProbeCommandValidationError("failed to serialize COMMAND into valid 256KiB single-line NDJSON")
    return cmd_obj, frame


def ioc_rollback_document(
    previous: dict[str, Any] | None,
    applied: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Restore only known pre-images; absence is not an observed empty category."""
    if not isinstance(previous, dict) or not isinstance(previous.get("version"), str):
        return None
    if not previous["version"].strip() or previous.get("op", "replace") != "replace" or "scope" in previous:
        return None
    keys = IOC_UPDATE_CATEGORY_KEYS.intersection(previous)
    if isinstance(applied, dict):
        keys = IOC_UPDATE_CATEGORY_KEYS.intersection(applied)
        scope = applied.get("scope")
        if scope is not None:
            if not isinstance(scope, list) or not all(isinstance(k, str) for k in scope):
                return None
            keys = keys.intersection(scope)
    if not keys or any(not isinstance(previous.get(key), type(empty_ioc_category(key))) for key in keys):
        return None
    return {"version": previous["version"], **{key: previous[key] for key in keys}}


def build_recovery_operation(
    op: str,
    params: dict[str, Any] | None = None,
    *,
    previous_ioc_snapshot: dict[str, Any] | None = None,
) -> dict[str, Any] | None:
    """Build the inverse/recovery operation for a probe disposal action (Section 6.3).

    - ``ADD_APP_RUNNING_CONTROL_RULE`` -> ``DELETE_APP_RUNNING_CONTROL_RULE``
    - ``ADD_APP_INSTALL_CONTROL_RULE`` -> ``DELETE_APP_INSTALL_CONTROL_RULE``
    - ``REVOKE_PERMISSION`` -> ``None`` (explicitly not auto-reversible!)
    - ``SET_MUTE_POLICY(isMute=true)`` -> ``SET_MUTE_POLICY(isMute=false)``
    - ``SET_DISABLE_POLICY(isDisable=true)`` -> ``SET_DISABLE_POLICY(isDisable=false)``
    - ``UPDATE_WATCH_DIRS(mode=ADD)`` -> ``UPDATE_WATCH_DIRS(mode=REMOVE)``
    - ``UPDATE_IOC_RULES`` / ``iocUpdate`` -> previous ``iocUpdate`` snapshot if provided
    """
    if op in NON_REVERSIBLE_OPERATIONS:
        return None

    if op in {"iocUpdate", IOC_UPDATE_OPERATION}:
        previous = ioc_rollback_document(previous_ioc_snapshot, (params or {}).get("iocUpdate"))
        if previous is None:
            return None
        # Keep iocUpdate inside params. The opcode is not a member of operations[].
        normalized_ioc = validate_and_normalize_ioc_update(previous)
        return {
            "op": IOC_UPDATE_OPERATION,
            "params": {"iocUpdate": normalized_ioc},
        }

    validated = validate_and_normalize_operation(op, params)
    v_op = validated["op"]
    v_params = dict(validated["params"])

    if v_op == "ADD_APP_RUNNING_CONTROL_RULE":
        return {"op": "DELETE_APP_RUNNING_CONTROL_RULE", "params": v_params}
    if v_op == "DELETE_APP_RUNNING_CONTROL_RULE":
        return {"op": "ADD_APP_RUNNING_CONTROL_RULE", "params": v_params}
    if v_op == "ADD_APP_INSTALL_CONTROL_RULE":
        return {"op": "DELETE_APP_INSTALL_CONTROL_RULE", "params": v_params}
    if v_op == "DELETE_APP_INSTALL_CONTROL_RULE":
        return {"op": "ADD_APP_INSTALL_CONTROL_RULE", "params": v_params}
    if v_op == "SET_MUTE_POLICY":
        v_params["isMute"] = not bool(v_params.get("isMute", True))
        return {"op": "SET_MUTE_POLICY", "params": v_params}
    if v_op == "SET_DISABLE_POLICY":
        v_params["isDisable"] = not bool(v_params.get("isDisable", True))
        return {"op": "SET_DISABLE_POLICY", "params": v_params}
    if v_op == "UPDATE_WATCH_DIRS":
        v_params["mode"] = "REMOVE" if v_params.get("mode") == "ADD" else "ADD"
        return {"op": "UPDATE_WATCH_DIRS", "params": v_params}
    return None


def recovery_frame_parts(
    recovery: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Split a recovery result into operations[] and a sibling iocUpdate."""
    if not isinstance(recovery, dict):
        return [], None
    op_name = str(recovery.get("op") or "")
    params = recovery.get("params") if isinstance(recovery.get("params"), dict) else {}
    if op_name in {"iocUpdate", IOC_UPDATE_OPERATION}:
        ioc_update = params.get("iocUpdate")
        if not isinstance(ioc_update, dict):
            sibling = recovery.get("iocUpdate")
            ioc_update = sibling if isinstance(sibling, dict) else None
        return [], ioc_update
    if not op_name:
        return [], None
    return [{"op": op_name, "params": dict(params)}], None


def verify_command_receipt(
    receipt_msg: dict[str, Any],
    *,
    expected_command_id: str | None = None,
    expected_operation: dict[str, Any] | None = None,
    strict_target: bool = False,
) -> tuple[bool, str]:
    """Verify a ``COMMAND_RECEIPT`` against Section 5 & 6.3 closure rules.

    Closure requires:
    1. ``msgType == "COMMAND_RECEIPT"``
    2. ``commandId`` is non-empty and matches ``expected_command_id`` (if supplied)
    3. ``allSucceeded is True``
    4. ``results`` is a non-empty list where EVERY item has ``success is True``
       AND ``readbackVerified is True``.
    """
    if not isinstance(receipt_msg, dict) or receipt_msg.get("msgType") != "COMMAND_RECEIPT":
        return False, "invalid_msg_type"

    cmd_id = str(receipt_msg.get("commandId") or "").strip()
    if not cmd_id:
        return False, "empty_command_id"

    if expected_command_id is not None and cmd_id != expected_command_id:
        return False, f"command_id_mismatch:{cmd_id}!={expected_command_id}"

    if receipt_msg.get("allSucceeded") is not True:
        return False, "all_succeeded_false"

    results = receipt_msg.get("results")
    if not isinstance(results, list) or not results:
        return False, "empty_results"

    if expected_operation is not None:
        if len(results) != 1 or not isinstance(results[0], dict) or results[0].get("op") != expected_operation.get("op"):
            return False, "operation_mismatch"
        digest = results[0].get("targetDigest")
        params = expected_operation.get("params", {})
        material = canonical_json({"op": expected_operation["op"], "params": params})
        expected_digest = hashlib.sha256(material.encode()).hexdigest()
        if digest is not None and (not isinstance(digest, str) or not hmac.compare_digest(digest, expected_digest)):
            return False, "target_mismatch"
        if strict_target and params and digest is None:
            return False, "target_proof_missing"

    for idx, step in enumerate(results):
        if not isinstance(step, dict):
            return False, f"invalid_step_{idx}"
        op_name = str(step.get("op") or f"step_{idx}")
        if step.get("success") is not True:
            return False, f"step_failed:{op_name}:errCode={step.get('errCode')}"
        if step.get("readbackVerified") is not True:
            return False, f"readback_unverified:{op_name}"
        if op_name == "KILL_NATIVE_PROCESS" and (step.get("killVerified") is not True
                                                or step.get("rollbackSupported") is not False):
            return False, "native_exit_unverified"

    if expected_operation is not None and expected_operation.get("op") in ENDPOINT_RESPONSE_OPERATIONS:
        op = expected_operation["op"]
        if len(results) != 1 or results[0].get("op") != op:
            return False, "endpoint_operation_mismatch"
        params = expected_operation["params"]
        evidence = results[0].get("evidence")
        if not isinstance(evidence, dict):
            return False, "endpoint_evidence_missing"
        if "stagingId" in params:
            if (
                not isinstance(evidence.get("sourceTag"), str)
                or not _SHA256.fullmatch(evidence["sourceTag"])
                or evidence.get("scope") != "inbox_staged"
                or evidence.get("originalObjectVerified") is not False
                or evidence.get("targetLeaf") != params["path"].rsplit("/", 1)[-1]
                or evidence.get("stagingId") != params["stagingId"]
                or evidence.get("sha256") != params["sha256"]
                or any(
                    not isinstance(evidence.get(k), str)
                    or not re.fullmatch(r"[0-9]{1,20}", evidence[k])
                    for k in ("copyDev", "copyIno")
                )
                or (op == "COLLECT_EVIDENCE" and evidence.get("partial") is not False)
            ):
                return False, "staging_proof_mismatch"
            material = ":".join(
                [
                    "edr-inbox-v1",
                    evidence["sourceTag"],
                    evidence["targetLeaf"],
                    evidence["sha256"],
                    evidence["copyDev"],
                    evidence["copyIno"],
                ]
            )
            if hashlib.sha256(material.encode()).hexdigest() != params["stagingId"]:
                return False, "staging_proof_mismatch"
        if op == "KILL_NATIVE_PROCESS":
            if any(type(evidence.get(key)) is not int or evidence[key] != params[key]
                   for key in ("pid", "startTicks", "execGen") if key in params):
                return False, "end_process_identity_mismatch"
        elif op == "COLLECT_EVIDENCE":
            artifact_id, digest = evidence.get("artifactId"), evidence.get("sha256")
            if (evidence.get("kind") != params["kind"] or not isinstance(artifact_id, str)
                    or artifact_id != hashlib.sha256(cmd_id.encode()).hexdigest()
                    or not isinstance(digest, str) or not _SHA256.fullmatch(digest)
                    or type(evidence.get("bytes")) is not int or not 0 <= evidence["bytes"] <= 256 * 1024
                    or type(evidence.get("partial")) is not bool):
                return False, "invalid_evidence_artifact"
        else:
            expected_id = params.get("quarantineId") or hashlib.sha256(cmd_id.encode()).hexdigest()
            if evidence.get("sha256") != params["sha256"] or evidence.get("quarantineId") != expected_id:
                return False, "quarantine_identity_mismatch"
    return True, "verified"


def strip_legacy_enterprise_actions(text: str) -> str:
    """Replace any legacy enterprise disposal action mentions with ``无自动动作，等待人工``."""
    if not text:
        return text
    lowered = text.lower()
    for legacy in LEGACY_FORBIDDEN_TOOLS:
        if legacy in lowered:
            return MANUAL_FALLBACK_TEXT
    return text


def filter_actions_for_category(
    category: str,
    actions: list[dict[str, Any]],
    *,
    has_bundle_name: bool = False,
    has_sha256: bool = False,
    human_confirmed_watch_dir: bool = False,
) -> list[dict[str, Any]]:
    """Filter recommended actions strictly by probe category & entity constraints (Section 6.3)."""
    allowed_for_cat = CATEGORY_ALLOWED_OPERATIONS.get(category, frozenset())
    if not allowed_for_cat:
        return []

    filtered: list[dict[str, Any]] = []
    for action in actions:
        tool_name = str(action.get("tool_name") or action.get("op") or "").strip()
        if tool_name not in allowed_for_cat:
            continue
        if category in {"A1_PROCESS", "A4_MEM_INJECT"}:
            if tool_name in {"ADD_APP_RUNNING_CONTROL_RULE", "DELETE_APP_RUNNING_CONTROL_RULE"} and not has_bundle_name:
                continue
            if tool_name == IOC_UPDATE_OPERATION and not has_sha256:
                continue
        if category == "A2_FILE" and tool_name == "UPDATE_WATCH_DIRS" and not human_confirmed_watch_dir:
            continue
        filtered.append(action)
    return filtered


def parse_command_line_for_test(line: str) -> dict[str, Any]:
    """Parse a serialized COMMAND frame and verify single-line NDJSON compliance."""
    if not line.endswith("\n"):
        raise ProbeCommandValidationError("COMMAND frame must end with \\n")
    body = line[:-1]
    if "\n" in body or "\r" in body:
        raise ProbeCommandValidationError("COMMAND frame must be a single line without embedded CR/LF")
    return dict(json.loads(body))
