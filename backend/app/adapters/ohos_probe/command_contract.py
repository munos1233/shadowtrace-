"""按设备协商单帧执行边界。能力只能缩小已授权范围，不能替代审批。"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from typing import Any

from .command import (
    ALLOWED_PROBE_OPERATIONS,
    ENDPOINT_RESPONSE_OPERATIONS,
    HOST_ISOLATION_OPERATIONS,
    IOC_UPDATE_OPERATION,
    ProbeCommandValidationError,
    validate_and_normalize_operation,
)

COLLECTOR = frozenset({IOC_UPDATE_OPERATION, "UPDATE_WATCH_DIRS", "TRIGGER_BASELINE"})
ARTIFACT = frozenset({"READ_EVIDENCE_CHUNK", "RECLAIM_EVIDENCE"})
ALL = ALLOWED_PROBE_OPERATIONS | COLLECTOR | ARTIFACT
STANDALONE = HOST_ISOLATION_OPERATIONS | ENDPOINT_RESPONSE_OPERATIONS | ARTIFACT
MAX_RESULTS = 64
# 仅收紧新模式的准入。每步保留一项回退，两项留给审计和台账持久化错误。
SINGLE_PLANE_MAX_STEPS = (MAX_RESULTS - 2) // 2


def classify(operations: Any, ioc_update: Any) -> tuple[str, ...]:
    """仅接受 COMMAND 普通操作。基线和制品各有独立入口。"""
    if operations is None:
        operations = []
    if not isinstance(operations, list) or len(operations) > MAX_RESULTS:
        raise ProbeCommandValidationError("invalid_operations")
    steps: list[str] = []
    if ioc_update is not None:
        if not isinstance(ioc_update, dict):
            raise ProbeCommandValidationError("invalid_ioc_update")
        steps.append(IOC_UPDATE_OPERATION)
    for item in operations:
        if not isinstance(item, dict) or not isinstance(item.get("params", {}), dict):
            raise ProbeCommandValidationError("invalid_operation_params")
        name = item.get("op")
        if not isinstance(name, str) or name.strip() not in ALLOWED_PROBE_OPERATIONS:
            raise ProbeCommandValidationError("unsupported_operation")
        steps.append(name.strip())
    if not 1 <= len(steps) <= MAX_RESULTS:
        raise ProbeCommandValidationError("invalid_step_count")
    if len(steps) > 1 and STANDALONE.intersection(steps):
        raise ProbeCommandValidationError("standalone_operation_required")
    return tuple(steps)


def is_mixed(steps: tuple[str, ...]) -> bool:
    return bool(COLLECTOR.intersection(steps) and not COLLECTOR.issuperset(steps))


@dataclass(frozen=True)
class CommandContract:
    mode: str = "compatible"
    revision: int = 0
    minimum_auth: str = "v1_hmac"
    operations: frozenset[str] = ALL
    reason: str | None = None
    boot: str = ""

    def denial(self, op: str) -> str | None:
        if self.reason:
            return self.reason
        if op not in self.operations or (
            op == "COLLECT_EVIDENCE" and not ARTIFACT.issubset(self.operations)
        ):
            return "probe_operation_not_supported"
        return None

    def check(self, steps: tuple[str, ...]) -> None:
        if self.reason:
            raise ProbeCommandValidationError(self.reason)
        if self.mode != "compatible" and is_mixed(steps):
            raise ProbeCommandValidationError("mixed_command_owners")
        if self.mode == "single_plane" and len(steps) > SINGLE_PLANE_MAX_STEPS:
            raise ProbeCommandValidationError("invalid_step_count")
        for op in steps:
            reason = self.denial(op)
            if reason:
                raise ProbeCommandValidationError(reason)

    def summary(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "revision": self.revision,
            "minimum_auth": self.minimum_auth,
            "reason": self.reason,
            "max_steps": SINGLE_PLANE_MAX_STEPS if self.mode == "single_plane" else MAX_RESULTS,
            # 原版未声明路由清单，不将兼容性推断展示为设备实报。
            "negotiated": bool(self.boot and not self.reason),
            "operations": sorted(self.operations) if self.boot and not self.reason else [],
        }


LEGACY = CommandContract()


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    values = dict(items)
    if len(values) != len(items):
        raise ValueError("duplicate key")
    return values


@lru_cache(maxsize=1)
def _policies(raw: str) -> dict[str, CommandContract] | None:
    # 部署侧审批后的只读配置，和探针上报分开。空配置沿用 v1。
    if not raw:
        return {}
    if len(raw) > 65536:
        return None
    try:
        data = json.loads(raw, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return None
    if not isinstance(data, dict):
        return None
    parsed: dict[str, CommandContract] = {}
    for did, entry in data.items():
        if not did or did != did.strip() or not isinstance(entry, dict):
            return None
        if set(entry) != {"mode", "revision", "minimumAuth"}:
            return None
        mode, rev, auth = entry["mode"], entry["revision"], entry["minimumAuth"]
        if (
            mode not in ("compatible", "drain", "single_plane")
            or type(rev) is not int
            or not 1 <= rev <= 2**31 - 1
            or auth not in ("v1_hmac", "independent")
        ):
            return None
        parsed[did] = CommandContract(mode, rev, auth)
    return parsed


def negotiate(did: str, device: Any, *, now: datetime | None = None) -> CommandContract:
    policies = _policies(os.environ.get("OHOS_PROBE_COMMAND_POLICIES", ""))
    if policies is None:
        return CommandContract(reason="probe_command_policy_invalid")
    policy = policies.get(did, LEGACY)

    def blocked(reason: str) -> CommandContract:
        return CommandContract(
            policy.mode, policy.revision, policy.minimum_auth, frozenset(), reason
        )

    if policy.minimum_auth != "v1_hmac":
        return blocked("probe_independent_auth_unavailable")
    if device is not None and getattr(device, "device_id", did) != did:
        return blocked("probe_command_device_mismatch")
    disposition = getattr(device, "disposition_json", None)
    caps = disposition.get("operationCapabilities") if isinstance(disposition, dict) else None
    declared = isinstance(caps, dict) and "commandRouting" in caps
    if not declared and policy.mode != "single_plane":
        return policy
    heartbeat = getattr(device, "heartbeat_received_at", None)
    if (
        not getattr(device, "connected", False)
        or not heartbeat
        or not timedelta(0) <= (now or datetime.now(UTC)) - heartbeat <= timedelta(seconds=90)
    ):
        return blocked("probe_capability_heartbeat_stale")
    if not isinstance(caps, dict) or not declared:
        return blocked("probe_command_contract_missing")
    if not getattr(device, "routing_authenticated", False) or not device.boot_id:
        return blocked("probe_command_contract_unverified")
    routing = caps["commandRouting"]
    if (
        not isinstance(routing, dict)
        or type(routing.get("version")) is not int
        or routing["version"] != 1
        or routing.get("mode") != "single_plane"
    ):
        return blocked("probe_command_contract_invalid")
    if policy.mode != "single_plane":
        return blocked("probe_command_policy_mismatch")
    supported = routing.get("operations")
    if (
        not isinstance(supported, list)
        or len(supported) > len(ALL)
        or not all(isinstance(x, str) and x in ALL for x in supported)
        or len(set(supported)) != len(supported)
    ):
        return blocked("probe_command_contract_invalid")
    return CommandContract(
        policy.mode, policy.revision, policy.minimum_auth, frozenset(supported), boot=device.boot_id
    )


def preflight(did: str, device: Any, operations: Any, ioc_update: Any) -> CommandContract:
    steps = classify(operations, ioc_update)
    # 显式目标只能收窄当前设备，不能在参数归一化时被抹去。
    for scope in [
        ioc_update,
        *(operations or []),
        *(item.get("params") for item in operations or []),
    ]:
        if isinstance(scope, dict) and any(
            name in scope and scope[name] != did for name in ("deviceId", "targetDeviceId")
        ):
            raise ProbeCommandValidationError("device_mismatch")
    contract = negotiate(did, device)
    contract.check(steps)
    # 旧兼容面保留既有回放行为。单平面模式必须同时满足当前设备读回和目标约束。
    if contract.mode == "single_plane":
        from .operation_catalog import operation_catalog, target_capability_denial

        catalog = operation_catalog(device)
        if ioc_update is not None and (reason := catalog["operations"][IOC_UPDATE_OPERATION]):
            raise ProbeCommandValidationError(reason)
        for item in operations or []:
            # 按实际将被签发的参数校验，避免外层参数与规范化目标不一致。
            name = item["op"].strip()
            normalized = validate_and_normalize_operation(name, item.get("params", {}))
            reason = target_capability_denial(catalog, name, normalized["params"])
            if reason:
                raise ProbeCommandValidationError(reason)
    return contract
