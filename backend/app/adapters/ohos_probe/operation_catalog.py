"""以当前 TLS 会话的设备观测为依据，投影操作目录和发包门槛。"""

from datetime import UTC, datetime, timedelta
from typing import Any

from app.adapters.ohos_probe.command import (
    ALLOWED_PROBE_OPERATIONS,
    ENDPOINT_RESPONSE_OPERATIONS,
    HOST_ISOLATION_OPERATIONS,
    IOC_UPDATE_OPERATION,
)

from .command_contract import negotiate, split_target_denial
from .network_evidence import RECENT_SAMPLE_MS, network_snapshot

OPERATIONS = ALLOWED_PROBE_OPERATIONS | {IOC_UPDATE_OPERATION}
APP_OPERATIONS = {
    "ADD_APP_RUNNING_CONTROL_RULE",
    "DELETE_APP_RUNNING_CONTROL_RULE",
    "ADD_APP_INSTALL_CONTROL_RULE",
    "DELETE_APP_INSTALL_CONTROL_RULE",
    "REVOKE_PERMISSION",
}
_ENDPOINT_KEYS = {
    "KILL_NATIVE_PROCESS": "nativePidfd",
    "QUARANTINE_FILE": "inboxQuarantine",
    "RESTORE_QUARANTINED_FILE": "inboxRestore",
    "COLLECT_EVIDENCE": "evidenceStaging",
}

# P0-03：可逆性四分类。文案与 prospect 状态必须与此一致；
# "可申请解除" != "支持自动恢复原状态"（approval_required_restore）。
READONLY = "readonly"
AUTO_ROLLBACK = "auto_rollback"
APPROVAL_RESTORE = "approval_required_restore"
IRREVERSIBLE = "irreversible"
REVERSIBILITY = {
    "GET_HOST_ISOLATION": READONLY,
    "COLLECT_EVIDENCE": READONLY,
    "ISOLATE_HOST": APPROVAL_RESTORE,
    "RELEASE_HOST_ISOLATION": APPROVAL_RESTORE,
    "KILL_NATIVE_PROCESS": IRREVERSIBLE,
    "QUARANTINE_FILE": APPROVAL_RESTORE,
    "RESTORE_QUARANTINED_FILE": APPROVAL_RESTORE,
    "ADD_APP_RUNNING_CONTROL_RULE": AUTO_ROLLBACK,
    "DELETE_APP_RUNNING_CONTROL_RULE": AUTO_ROLLBACK,
    "ADD_APP_INSTALL_CONTROL_RULE": AUTO_ROLLBACK,
    "DELETE_APP_INSTALL_CONTROL_RULE": AUTO_ROLLBACK,
    "REVOKE_PERMISSION": APPROVAL_RESTORE,
    "SET_MUTE_POLICY": AUTO_ROLLBACK,
    "SET_DISABLE_POLICY": AUTO_ROLLBACK,
    "UPDATE_WATCH_DIRS": AUTO_ROLLBACK,
    IOC_UPDATE_OPERATION: APPROVAL_RESTORE,
}


def mapping(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def recent_sample(sample: dict, now_ms: int) -> bool:
    checked = sample.get("checkedAtMs")
    return type(checked) is int and -60_000 <= now_ms - checked <= RECENT_SAMPLE_MS


def _directory_checks(endpoint: dict) -> list[dict]:
    """仅展示固定目录、失败阶段和错误码，不回显设备上报的路径或任意文本。"""
    checks = endpoint.get("directoryChecks")
    if not isinstance(checks, list):
        return []
    result = []
    for item in checks[:8]:
        row = mapping(item)
        directory, stage, code = row.get("directory"), row.get("stage"), row.get("errno")
        if (
            directory in ("root", "inbox", "quarantine", "evidence")
            and stage
            in (
                "open",
                "stat",
                "dac",
                "label",
                "search",
                "open_private",
                "write",
                "quota",
                "enumerate",
                "filesystem",
            )
            and type(code) is int
            and 0 < code <= 4095
        ):
            result.append({"directory": directory, "stage": stage, "errno": code})
    return result


def target_capability_denial(catalog: dict, op: str, parameters: Any) -> str | None:
    """可用操作不表示其所有目标都可读；候选、预览和派发使用同一快照。"""
    denial = catalog["operations"].get(op, "probe_capability_unreported")
    if denial:
        return denial
    params = mapping(parameters)
    params = mapping(params.get("parameters", params))
    if (
        op == "COLLECT_EVIDENCE"
        and params.get("kind") == "file"
        and catalog.get("evidence_inbox") is not True
    ):
        return "probe_capability_evidence_inbox_unavailable"
    if "stagingId" in params and catalog.get("staging_proof_v1") is not True:
        return "probe_capability_staging_proof_unavailable"
    if op in APP_OPERATIONS:
        user = params.get("userId", params.get("user_id"))
        if type(user) is not int or user not in catalog["app_users"]:
            return "probe_capability_app_control_unreported"
    if op in {"ADD_APP_RUNNING_CONTROL_RULE", "DELETE_APP_RUNNING_CONTROL_RULE"}:
        token = params.get("tokenId")
        if (
            type(token) is not int
            or not 0 < token < 2**32
            or not all(
                isinstance(v, str) and v.strip()
                for v in (
                    params.get("bundleName", params.get("bundle_name")),
                    params.get("appId", params.get("app_id")),
                )
            )
        ):
            return "probe_application_identity_mismatch"
    if op in {"SET_MUTE_POLICY", "SET_DISABLE_POLICY"}:
        if op == "SET_MUTE_POLICY":
            sensor = params.get("callerType", params.get("caller_type"))
        else:
            permission = params.get("permissionName", params.get("permission_name"))
            sensor = next(
                (s for s in catalog["privacy_targets"] if permission == "ohos.permission." + s),
                None,
            )
        if sensor not in catalog["privacy_targets"]:
            return "probe_capability_unreported"
    if mapping(catalog.get("command_contract")).get("response_owner"):
        return split_target_denial(op, params)
    return None


def operation_catalog(device, *, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    now_ms = int(now.timestamp() * 1000)
    reasons: dict[str, str | None] = {op: "probe_capability_unreported" for op in OPERATIONS}
    contract = negotiate(getattr(device, "device_id", ""), device, now=now)
    heartbeat = device.heartbeat_received_at if device and device.connected else None
    if not heartbeat or not timedelta(0) <= now - heartbeat <= timedelta(seconds=90):
        return {
            "command_contract": contract.summary(),
            "operations": dict.fromkeys(OPERATIONS, "probe_capability_heartbeat_stale"),
            "app_users": [],
            "app_user_source": "unknown",
            "privacy_targets": [],
            "reversibility": {op: REVERSIBILITY.get(op, APPROVAL_RESTORE) for op in OPERATIONS},
            "network": {},
            "endpoint_checks": [],
            "evidence_inbox": False,
        }
    disposition = mapping(device.disposition_json)
    caps = mapping(disposition.get("operationCapabilities"))
    network = mapping(caps.get("network"))
    endpoint = mapping(caps.get("endpoint"))
    live = mapping(disposition.get("live"))
    elapsed = int((now - heartbeat).total_seconds() * 1000)

    def fresh(key: str) -> bool:
        # 旧设备仅提供心跳时刻；新设备另报单调钟样本年龄，过期/缺样为 null。
        age = live.get(key, 0)
        return type(age) is int and 0 <= age <= 90_000 - elapsed

    controls = live.get("runningControls")
    app_users = (
        sorted(
            {
                row["userId"]
                for row in controls[:256]
                if isinstance(row, dict)
                and type(row.get("userId")) is int
                and 0 <= row["userId"] < 2**31
                and isinstance(row.get("appIds"), list)
            }
        )
        if isinstance(controls, list)
        else []
    )
    proof = network_snapshot(
        caps, now_ms, boot=device.boot_id, readbacks=disposition.get("latestReadbacks")
    )
    for op in HOST_ISOLATION_OPERATIONS:
        reasons[op] = proof.operation_reason(op)
    for op in ENDPOINT_RESPONSE_OPERATIONS:
        if not recent_sample(endpoint, now_ms):
            reasons[op] = "probe_endpoint_capability_stale"
        elif caps.get("endpointRecoveryPending") is not False:
            reasons[op] = "probe_endpoint_recovery_pending"
        elif endpoint.get(_ENDPOINT_KEYS[op]) is not True:
            reasons[op] = "probe_endpoint_unavailable"
        elif op == "QUARANTINE_FILE" and endpoint.get("stagingProofV1") is not True:
            reasons[op] = "probe_capability_staging_proof_unavailable"
        elif op == "COLLECT_EVIDENCE" and (
            endpoint.get("evidenceRead") is not True or endpoint.get("evidenceReclaim") is not True
        ):
            reasons[op] = "probe_endpoint_unavailable"
        elif op == "KILL_NATIVE_PROCESS" and (not device.boot_id or not device.process_observer_id):
            reasons[op] = "probe_process_observer_unreported"
        else:
            reasons[op] = None
    # P0-07：可用用户来自受权活跃用户查询；端侧标记 unknown 时不得臆造，
    # 与"未上报"区分展示。policy_readback 仅用于回读已存在策略，不代表全量可用用户。
    app_user_source = live.get("appUserSource")
    if app_user_source == "active_accounts":
        active = live.get("activeAppUsers")
        users = (
            {u for u in active if type(u) is int and 0 <= u < 2**31}
            if isinstance(active, list)
            else set()
        )
        app_users = [user for user in app_users if user in users]
    elif app_user_source not in (None, "policy_readback"):
        app_users = []
    if not fresh("bmsReadbackAgeMs"):
        app_users = []
        app_user_source = "unknown"
    for op in ("ADD_APP_RUNNING_CONTROL_RULE", "DELETE_APP_RUNNING_CONTROL_RULE"):
        if app_users:
            reasons[op] = (
                None
                if live.get("appTokenBinding") is True
                else "probe_application_generation_unavailable"
            )
        elif app_user_source == "unknown":
            reasons[op] = "probe_capability_app_users_unknown"
        else:
            reasons[op] = "probe_capability_app_control_unreported"
    for op in ("ADD_APP_INSTALL_CONTROL_RULE", "DELETE_APP_INSTALL_CONTROL_RULE"):
        reasons[op] = "probe_capability_install_target_unverified"
    reasons["REVOKE_PERMISSION"] = "probe_capability_permission_unreported"
    reasons[IOC_UPDATE_OPERATION] = (
        None if device.ioc_version else "probe_capability_ioc_unreported"
    )
    if mapping(device.collection_coverage.get("fileWatch")).get("available") is True:
        reasons["UPDATE_WATCH_DIRS"] = None
    else:
        reasons["UPDATE_WATCH_DIRS"] = "probe_capability_watch_unavailable"
    # P0-03：MUTE 与 DISABLE 共用同一隐私禁用读回，目录两处对齐，
    # 不得只开放 DISABLE 而生成器同时给出 MUTE。
    privacy_targets = [
        sensor
        for sensor, key in (("CAMERA", "cameraDisabled"), ("MICROPHONE", "microphoneDisabled"))
        if fresh("privacyReadbackAgeMs") and type(live.get(key)) is bool
    ]
    if privacy_targets:
        reasons["SET_DISABLE_POLICY"] = None
        reasons["SET_MUTE_POLICY"] = None
    # 显式不支持优先，声明了支持仍需通过上面的实际读回检查。
    for op in reasons:
        reasons[op] = contract.denial(op) or reasons[op]
    return {
        "command_contract": contract.summary(),
        "operations": reasons,
        "endpoint_checks": _directory_checks(endpoint) if recent_sample(endpoint, now_ms) else [],
        "staging_proof_v1": recent_sample(endpoint, now_ms)
        and endpoint.get("stagingProofV1") is True,
        "evidence_inbox": (
            reasons["COLLECT_EVIDENCE"] is None
            and endpoint.get("evidenceInbox") is True
            and endpoint.get("stagingProofV1") is True
        ),
        "app_users": app_users,
        "privacy_targets": privacy_targets,
        "app_user_source": app_user_source
        if app_user_source in ("unknown", "policy_readback", "active_accounts")
        else "unknown",
        "reversibility": {op: REVERSIBILITY.get(op, APPROVAL_RESTORE) for op in OPERATIONS},
        "network": {
            "dual_stack": network.get("dualStack") is True if network else None,
            "soc_tls": caps.get("socTlsChannel") is True if caps else None,
            "state": network.get("state")
            if network.get("state") in ("released", "isolated", "unverified")
            else None,
            "checked_at_ms": network.get("checkedAtMs")
            if type(network.get("checkedAtMs")) is int
            else None,
            "fresh": recent_sample(network, now_ms),
        },
    }
