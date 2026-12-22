"""Build probe operation parameters from grounded entities.

Rule and playbook expansion used to store an empty ``parameters`` dict. The
disposition factory does not copy free text onto the wire, so the adapter
loaded that empty dict and most commands failed ``validate_and_normalize_operation``.
This module fills only fields the probe executor requires, and only from
entity attributes. A process comm name is never written into ``bundleName``.
"""

from __future__ import annotations

import re
from typing import Any

from app.adapters.ohos_probe.command import ALL_PROBE_TOOL_NAMES
from app.models.entities import EntitySet, FileEntity, IPEntity, ProcessEntity

_BUNDLE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")

_RUNNING = frozenset({"ADD_APP_RUNNING_CONTROL_RULE", "DELETE_APP_RUNNING_CONTROL_RULE"})
_INSTALL = frozenset({"ADD_APP_INSTALL_CONTROL_RULE", "DELETE_APP_INSTALL_CONTROL_RULE"})
USER_SCOPED_PROBE_OPERATIONS = _RUNNING | _INSTALL | {"REVOKE_PERMISSION"}


def ground_probe_proposal(
    tool_name: str,
    target_type: str | None,
    target: str | None,
    parameters: dict[str, Any] | None,
    entities: EntitySet,
    *,
    include_internal_ip: bool = False,
) -> list[tuple[str, str, dict[str, Any]]]:
    """Keep a proposal only when its probe fields can be executed.

    A complete parameter object is normalized and kept. An incomplete probe
    proposal is replaced by entity-grounded rows, or dropped when those fields
    are not on the entities. Non-probe tools pass through unchanged.
    """
    from app.adapters.ohos_probe.command import (
        IOC_UPDATE_OPERATION,
        ProbeCommandValidationError,
        action_ioc_document,
        validate_and_normalize_ioc_update,
        validate_and_normalize_operation,
    )

    if tool_name not in ALL_PROBE_TOOL_NAMES:
        return [(target_type or "", target or "", dict(parameters or {}))]

    supplied = dict(parameters or {})
    if tool_name in USER_SCOPED_PROBE_OPERATIONS:
        rows = probe_action_targets(tool_name, entities) or []
        user = supplied.get("userId", supplied.get("user_id"))
        matches = [
            (kind, name, params) for kind, name, params in rows
            if (not target or name == target)
            and (user is None or (type(user) is int and user == params["userId"]))
        ]
        if len(matches) != 1:
            return []
        kind, name, params = matches[0]
        # 模型可填写处置选项。目标标识和用户始终取自已观测实体。
        options = {key: supplied[key] for key in ("allowRunning", "controlMessage", "ruleType")
                   if key in supplied}
        try:
            normalized = validate_and_normalize_operation(tool_name, {**params, **options})
        except ProbeCommandValidationError:
            return []
        return [(kind, name, normalized["params"])]
    try:
        if tool_name == IOC_UPDATE_OPERATION:
            ioc_update = action_ioc_document(supplied)
            if ioc_update is not None:
                normalized = validate_and_normalize_ioc_update(ioc_update)
                if not str(ioc_update.get("version") or "").strip():
                    normalized.pop("version")
                return [(target_type or "ip", target or "", {"iocUpdate": normalized})]
        else:
            normalized_op = validate_and_normalize_operation(tool_name, supplied)
            return [(target_type or "process", target or "", dict(normalized_op.get("params") or {}))]
    except ProbeCommandValidationError:
        if tool_name == IOC_UPDATE_OPERATION:
            return []

    rows = probe_action_targets(
        tool_name,
        entities,
        include_internal_ip=include_internal_ip,
    )
    if not rows:
        return []
    wanted = (target or "").strip()
    if wanted:
        matched = [row for row in rows if row[1] == wanted]
        if matched:
            return matched
    return rows


def looks_like_bundle_name(value: str | None) -> bool:
    text = (value or "").strip()
    return bool(text) and _BUNDLE_RE.match(text) is not None


def probe_action_targets(
    tool_name: str,
    entities: EntitySet,
    *,
    watch_confirmed: bool = False,
    include_internal_ip: bool = False,
) -> list[tuple[str, str, dict[str, Any]]] | None:
    """Return ``(target_type, target, parameters)`` for a probe tool.

    ``None`` means *tool_name* is not a probe operation and the caller should
    keep its generic resolver. An empty list means the tool applies but the
    entities do not contain the fields the probe requires.
    """
    if tool_name not in ALL_PROBE_TOOL_NAMES:
        return None
    if tool_name in _RUNNING:
        return _running_targets(entities)
    if tool_name in _INSTALL:
        return _install_targets(entities)
    if tool_name == "REVOKE_PERMISSION":
        return _revoke_targets(entities)
    if tool_name == "SET_MUTE_POLICY":
        return _mute_targets(entities)
    if tool_name == "SET_DISABLE_POLICY":
        return _disable_targets(entities)
    if tool_name == "UPDATE_WATCH_DIRS":
        if not watch_confirmed:
            return []
        return _watch_targets(entities)
    if tool_name == "UPDATE_IOC_RULES":
        return _ioc_targets(entities, include_internal_ip=include_internal_ip)
    return []


def _attr(entity: Any, *keys: str) -> str:
    attrs = getattr(entity, "attributes", None) or {}
    for key in keys:
        raw = attrs.get(key)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return ""


def _bundle_of(proc: ProcessEntity) -> str:
    named = _attr(proc, "bundle_name", "bundleName")
    if looks_like_bundle_name(named):
        return named
    if looks_like_bundle_name(proc.name):
        return (proc.name or "").strip()
    return ""


def _permission_of(proc: ProcessEntity) -> str:
    return _attr(proc, "permission_name", "permissionName")


def _app_id_of(proc: ProcessEntity) -> str:
    return _attr(proc, "app_id", "appId")


def _caller_for_permission(permission: str) -> str:
    upper = permission.upper()
    if "MICROPHONE" in upper:
        return "MICROPHONE"
    if "CAMERA" in upper:
        return "CAMERA"
    return ""


def _observed_user(proc: ProcessEntity, bundle: str) -> int | None:
    identity = (proc.attributes or {}).get("probe_policy_application")
    if isinstance(identity, dict) and identity.get("bundle_name") == bundle:
        user = identity.get("user_id")
        if type(user) is int and 0 <= user < 2**31:
            return user
    return None


def _running_targets(entities: EntitySet) -> list[tuple[str, str, dict[str, Any]]]:
    found: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[tuple[str, int]] = set()
    for proc in entities.processes:
        bundle = _bundle_of(proc)
        user = _observed_user(proc, bundle)
        if not bundle or user is None or (bundle, user) in seen:
            continue
        seen.add((bundle, user))
        identity = proc.attributes["probe_policy_application"]
        params = {"bundleName": bundle, "userId": user, "allowRunning": False}
        if identity.get("token_id"):
            params["tokenId"] = identity["token_id"]
        if identity.get("app_id"):
            params["appId"] = identity["app_id"]
        found.append(
            (
                "process",
                bundle,
                params,
            )
        )
    return found


def _install_targets(entities: EntitySet) -> list[tuple[str, str, dict[str, Any]]]:
    found: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[tuple[str, int]] = set()
    for proc in entities.processes:
        app_id = _app_id_of(proc)
        bundle = _bundle_of(proc)
        user = _observed_user(proc, bundle)
        if not app_id or user is None or (app_id, user) in seen:
            continue
        seen.add((app_id, user))
        found.append(
            (
                "process",
                bundle or app_id,
                {
                    "appIds": [app_id],
                    "ruleType": "DISALLOWED_INSTALL",
                    "userId": user,
                },
            )
        )
    return found


def _revoke_targets(entities: EntitySet) -> list[tuple[str, str, dict[str, Any]]]:
    found: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[tuple[str, str, int]] = set()
    for proc in entities.processes:
        bundle = _bundle_of(proc)
        permission = _permission_of(proc)
        user = _observed_user(proc, bundle)
        if user is None:
            continue
        key = (bundle, permission, user)
        if not bundle or not permission or key in seen:
            continue
        seen.add(key)
        found.append(
            (
                "process",
                bundle,
                {
                    "bundleName": bundle,
                    "permissionName": permission,
                    "userId": user,
                    "killProcess": False,
                    "instIndex": 0,
                },
            )
        )
    return found


def _mute_targets(entities: EntitySet) -> list[tuple[str, str, dict[str, Any]]]:
    found: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[str] = set()
    for proc in entities.processes:
        caller = _caller_for_permission(_permission_of(proc))
        bundle = _bundle_of(proc)
        if not caller or caller in seen:
            continue
        seen.add(caller)
        target_type = "process" if bundle else "host"
        target = bundle or _first_host(entities)
        if not target:
            continue
        found.append((target_type, target, {"callerType": caller, "isMute": True}))
    return found


def _disable_targets(entities: EntitySet) -> list[tuple[str, str, dict[str, Any]]]:
    found: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[str] = set()
    for proc in entities.processes:
        permission = _permission_of(proc)
        if not permission or permission in seen:
            continue
        if _caller_for_permission(permission):
            # SET_MUTE_POLICY already calls SetDisablePolicy for camera and microphone.
            continue
        seen.add(permission)
        bundle = _bundle_of(proc)
        target = bundle or _first_host(entities)
        if not target:
            continue
        found.append(
            (
                "process" if bundle else "host",
                target,
                {"permissionName": permission, "isDisable": True},
            )
        )
    return found


def _watch_targets(entities: EntitySet) -> list[tuple[str, str, dict[str, Any]]]:
    found: list[tuple[str, str, dict[str, Any]]] = []
    seen: set[str] = set()
    for file_ent in entities.files:
        directory = _watch_directory(file_ent)
        path = (file_ent.path or file_ent.entity_id or "").strip()
        if not directory or directory in seen or not path:
            continue
        seen.add(directory)
        found.append(
            (
                "file",
                path,
                {
                    "mode": "ADD",
                    "dirs": [directory],
                    "human_confirmed_watch_dir": True,
                },
            )
        )
    return found


def _watch_directory(file_ent: FileEntity) -> str:
    explicit = _attr(file_ent, "watch_dir", "dir")
    if explicit.startswith("/") and ".." not in explicit.split("/"):
        return explicit.rstrip("/") or explicit
    path = (file_ent.path or "").strip()
    if not path.startswith("/") or ".." in path.split("/"):
        return ""
    parent, _, _name = path.rpartition("/")
    return parent or "/"


def _ioc_targets(
    entities: EntitySet,
    *,
    include_internal_ip: bool,
) -> list[tuple[str, str, dict[str, Any]]]:
    found: list[tuple[str, str, dict[str, Any]]] = []
    for ip in entities.ips:
        address = (ip.address or "").strip()
        if not address or not _ip_allowed(ip, include_internal_ip=include_internal_ip):
            continue
        body: dict[str, Any] = {
            "ipBlacklist": {address: {"ruleId": "IOC-IP-AUTO", "severity": "HIGH"}},
        }
        port = _port_of(ip)
        if port is not None:
            body["portBlacklist"] = {str(port): {"ruleId": "IOC-PORT-AUTO", "severity": "HIGH"}}
        found.append(("ip", address, {"iocUpdate": _increment(body)}))
    for domain in entities.domains:
        fqdn = (domain.fqdn or "").strip()
        if not fqdn:
            continue
        found.append(
            (
                "domain",
                fqdn,
                {
                    "iocUpdate": _increment(
                        {
                            "domainBlacklist": [
                                {"domain": fqdn, "ruleId": "IOC-DOM-AUTO", "severity": "HIGH"}
                            ]
                        }
                    )
                },
            )
        )
    seen_files: set[str] = set()
    for file_ent in entities.files:
        digest = (file_ent.hash or "").strip()
        path = (file_ent.path or "").strip()
        if _SHA256_RE.match(digest):
            key = digest.lower()
            if key in seen_files:
                continue
            seen_files.add(key)
            found.append(
                (
                    "file",
                    key,
                    {
                        "iocUpdate": _increment(
                            {
                                "sha256Blacklist": {
                                    key: {"ruleId": "IOC-SHA256-AUTO", "severity": "HIGH"}
                                }
                            }
                        )
                    },
                )
            )
            continue
        if path.startswith("/") and path not in seen_files:
            seen_files.add(path)
            found.append(
                (
                    "file",
                    path,
                    {
                        "iocUpdate": _increment(
                            {
                                "pathBlacklist": [
                                    {"path": path, "ruleId": "IOC-PATH-AUTO", "severity": "HIGH"}
                                ]
                            }
                        )
                    },
                )
            )
    return found


def _ip_allowed(ip: IPEntity, *, include_internal_ip: bool) -> bool:
    if include_internal_ip or ip.scope != "internal":
        return True
    return False


def _port_of(ip: IPEntity) -> int | None:
    raw = (ip.attributes or {}).get("remote_port", (ip.attributes or {}).get("remotePort"))
    if isinstance(raw, bool) or not isinstance(raw, int):
        return None
    if 1 <= raw <= 65535:
        return raw
    return None


def _first_host(entities: EntitySet) -> str:
    for host in entities.hosts:
        name = (host.hostname or host.ip or host.entity_id or "").strip()
        if name:
            return name
    return ""


def _increment(body: dict[str, Any]) -> dict[str, Any]:
    # 版本由 stage_outbox 按命令生成。同一指标删除后再加入也必须是新版本。
    return {"op": "add", **body}
