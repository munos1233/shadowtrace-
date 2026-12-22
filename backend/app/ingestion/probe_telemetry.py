"""Classify new OHOS probe records and assign a closed behavior vocabulary.

Account actions are copied only when the source itself names them and supplies
the corresponding evidence. Process, file, and connection records never stand
in for login, privilege change, bulk read, sensitive access, or egress.
"""

from __future__ import annotations

import re
from typing import Any

from app.adapters.ohos_probe.execution_evidence import projection_denial
from app.adapters.ohos_probe.file_writer import CANDIDATES
from app.core.probe_access import PROBE_PRODUCTS
from app.models.behavior_observation import BehaviorEntityRef

_OPERATIONAL = frozenset(
    {
        "COMMAND_EXECUTED",
        "FILE_WRITER_EVIDENCE",
        "COLLECTOR_GAP",
        "DIRECTORY_SNAPSHOT",
        "SELF_INTEGRITY_UNVERIFIED",
        "NET_ENV_SNAPSHOT",
    }
)
_BASELINE = frozenset({"MEM_LD_PRELOAD_BASELINE"})
# 本轮可回填的契约。不能把新增映射自动扩展为历史任务。
REPAIRABLE_EVENTS = {
    "TRANSPORT_BEHAVIOR": ("distributed", "transport_stage"),
    "PERSIST_PARAM_MODIFIED": ("persistence", "parameter_change"),
    "BUNDLE_INSTALL_EXCEPTION": ("package", "install_exception"),
    "HIGH_RISK_EVENT": ("package", "risk_report"),
}
_STAGES = frozenset({"TRANSPORT_BEHAVIOR", "CONNECTION_BEHAVIOR", "BUSCENTER_BEHAVIOR"})
_VOCABULARY = {
    **REPAIRABLE_EVENTS,
    "PROC_FORK": ("process", "fork"),
    "PROC_EXIT": ("process", "exit"),
    "PROC_EXEC": ("process", "execute"),
    "FILE_CREATE": ("file", "create"),
    "FILE_MODIFY": ("file", "modify"),
    "FILE_CLOSE_WRITE": ("file", "close_write"),
    "FILE_WRITER_EVIDENCE": ("file", "writer_evidence"),
    "FILE_DELETE": ("file", "delete"),
    "FILE_RENAME": ("file", "rename"),
    "FILE_ATTRIB": ("file", "attribute_change"),
    # 探针的改名事件用 MOVED_*，语义与 FILE_RENAME 相同。
    "FILE_MOVED_FROM": ("file", "rename"),
    "FILE_MOVED_TO": ("file", "rename"),
    "NET_CONNECT": ("network", "connect"),
    # 探针实际上报 SOCKET_CONNECT，不把它写成 egress。
    "SOCKET_CONNECT": ("network", "connect"),
    # 采集器上报 TCP_CONNECTION。它仍是连接，不是数据外传。
    "TCP_CONNECTION": ("network", "connect"),
    "TCP_LISTEN": ("network", "listen"),
    "MEM_LD_PRELOAD_DETECTED": ("memory", "preload"),
    "MEM_LD_PRELOAD_BASELINE": ("memory", "preload"),
    # 缺证据的预加载仍是遥测，不能因为没有动作进入投影死信。
    "MEM_LD_PRELOAD_UNRESOLVED": ("memory", "preload_unresolved"),
    "COLLECTOR_GAP": ("collector", "gap"),
    "DIRECTORY_SNAPSHOT": ("collector", "directory_snapshot"),
    "CONNECTION_BEHAVIOR": ("distributed", "connection_stage"),
    "BUSCENTER_BEHAVIOR": ("distributed", "buscenter_stage"),
    "DSOFTBUS_UNTRUSTED": ("distributed", "trust_warning"),
    "DSOFTBUS_AUTH_FAIL": ("distributed", "authentication_failure"),
    "BUNDLE_INSTALL": ("package", "install"),
    "BUNDLE_UPDATE": ("package", "update"),
    "BUNDLE_UNINSTALL": ("package", "uninstall"),
    "BUNDLE_STATE_CHANGE": ("package", "state_change"),
    "SPAWN_CHILD_PROCESS_FAIL": ("process", "spawn_failure"),
    "UNLOCK_MOUNT_APP_FAIL": ("package", "unlock_mount_failure"),
    "ADD_HAP": ("permission", "add_hap"),
    "PERMISSION_VERIFY_REPORT": ("permission", "verification_report"),
    "UPDATE_PERMISSION": ("permission", "permission_update"),
    "GRANT_TEMP_PERMISSION": ("permission", "temporary_grant"),
    "SENSITIVE_PERM_ACTIVE_CHANGE": ("permission", "active_change"),
    "OS_ACCOUNT_SWITCH": ("session", "user_switch"),
    "OS_ACCOUNT_LIFE_CYCLE": ("session", "account_lifecycle"),
    "DISTRIBUTED_ACCOUNT_CHANGE": ("session", "distributed_account_change"),
    "SCREEN_LOCKED": ("session", "screen_lock"),
    "SCREEN_UNLOCKED": ("session", "screen_unlock"),
    "CPP_CRASH": ("reliability", "crash"),
    "APP_FREEZE": ("reliability", "freeze"),
    "HILOG_CRASH_REPORT": ("reliability", "crash_report"),
    "KERNEL_AVC_DENIED": ("access_control", "avc_denied"),
    "HILOG_SELINUX_DENIED": ("access_control", "selinux_denied"),
    "KERNEL_OOPS_DETECTED": ("reliability", "kernel_oops"),
    "KERNEL_MODULE_LOAD_FAILED": ("kernel", "module_load_failed"),
    "PROC_PRIV_ESCALATION": ("process", "privilege_signal"),
    "PROC_MEMORY_WRITE": ("memory", "process_memory_write"),
    "PROC_MEMORY_READ": ("memory", "process_memory_read"),
    "PTRACE_ATTACH_REALTIME": ("memory", "ptrace_attach"),
    "PTRACE_ATTACH": ("memory", "ptrace_attempt"),
    "IMAGE_OPEN_CANDIDATE": ("process", "image_open_candidate"),
    "EXECUTABLE_MMAP": ("memory", "executable_mapping"),
    "MEM_SUSPICIOUS_LD_LIBRARY_PATH": ("memory", "library_path_signal"),
    "MEM_TRACER_PID_ACTIVE": ("memory", "active_tracer"),
    "MEM_SUSPICIOUS_EXEC_MAPPING": ("memory", "mapping_signal"),
    "MEM_WX_VIOLATION_RWX": ("memory", "writable_executable_mapping"),
    "SOCKET_CONNECT_FAILED": ("network", "connect_failed"),
    "SOCKET_BIND": ("network", "bind"),
    "SOCKET_CLOSED": ("network", "close"),
    "SOCKET_PID_RESOLVED": ("network", "socket_attribution"),
    "UDP_SOCKET": ("network", "udp_socket"),
    "PERSIST_INIT_CFG_ADDED": ("persistence", "init_config_added"),
    "PERSIST_INIT_CFG_TAMPERED": ("persistence", "init_config_changed"),
    "PERSIST_INIT_CFG_REMOVED": ("persistence", "init_config_removed"),
    "PERSIST_PARAM_STORAGE_ADDED": ("persistence", "parameter_storage_added"),
    "PERSIST_PARAM_STORAGE_UPDATED": ("persistence", "parameter_storage_updated"),
    "PERSIST_PARAM_STORAGE_REMOVED": ("persistence", "parameter_storage_removed"),
    "PERSIST_KERNEL_MODULE_LOADED": ("persistence", "module_loaded"),
    "PERSIST_KERNEL_MODULE_UNLOADED": ("persistence", "module_unloaded"),
    "PERSIST_KERNEL_MODULE_LOAD_ATTEMPT": ("persistence", "module_load_attempt"),
    "PERSIST_KERNEL_MODULE_UNLOAD_ATTEMPT": ("persistence", "module_unload_attempt"),
    "RANSOMWARE_ACTIVITY": ("file", "ransomware_signal"),
    "RANSOMWARE_CANARY_SIGNAL": ("file", "canary_signal"),
    "RANSOMWARE_CANARY_TAMPERED": ("file", "canary_tampered"),
    "SELF_INTEGRITY_UNVERIFIED": ("integrity", "unverified"),
    "SELF_INTEGRITY_TAMPERED": ("integrity", "tampered"),
    "SYSTEM_BASELINE_SNAPSHOT": ("baseline", "system_snapshot"),
    "COMMAND_EXECUTED": ("control", "command_execution"),
    "NET_ENV_SNAPSHOT": ("network", "environment_snapshot"),
    "SOFTWARE_INVENTORY_DELTA": ("inventory", "software_delta"),
    "SIGNATURE_EVIDENCE": ("integrity", "signature_evidence"),
    **{
        f"usual.event.{name}": ("package", name.lower())
        for name in (
            "PACKAGE_ADDED",
            "PACKAGE_REPLACED",
            "PACKAGE_REMOVED",
            "PACKAGE_FULLY_REMOVED",
            "PACKAGE_CHANGED",
            "SANDBOX_PACKAGE_ADDED",
            "SANDBOX_PACKAGE_REMOVED",
            "PACKAGE_CACHE_CLEARED",
        )
    },
    # RK3568 的 CES 常量包含分层名称。另兼容旧桩的账号别名。
    "common.event.DISTRIBUTED_ACCOUNT_LOGIN": ("session", "distributed_account_login"),
    "common.event.DISTRIBUTED_ACCOUNT_LOGOFF": ("session", "distributed_account_logoff"),
    "usual.event.wifi.CONN_STATE": ("network", "wifi_connection_state"),
    "usual.event.wifi.POWER_STATE": ("network", "wifi_power_state"),
    "usual.event.bluetooth.host.STATE_UPDATE": ("distributed", "bluetooth_host_state"),
    "usual.event.USER_UNLOCKED": ("session", "user_unlocked"),
    "usual.event.DISTRIBUTED_ACCOUNT_LOGIN": ("session", "distributed_account_login"),
    "usual.event.DISTRIBUTED_ACCOUNT_LOGOFF": ("session", "distributed_account_logoff"),
}
PROBE_EVENT_NAMES = frozenset(_VOCABULARY)
_ACCOUNT = {
    "login": "identity",
    "anomalous_login": "identity",
    "privilege_change": "identity",
    "bulk_read": "data",
    "sensitive_access": "data",
    "egress": "network",
}
_IDENTITY_KEYS = (
    "boot_id",
    "pid",
    "process_start_ticks",
    "process_exec_generation",
    "subject_observation",
    "writer_audit_state",
    "writer_source_event_id",
    "writer_attribution",
    "writer_open_age_ms",
    "writer_audit_operation",
    "writer_audit_serial",
    "writer_fd_result",
    "process_identity_timing",
    "process_observer_id",
    "capture_mono_ms",
    "capture_wall_ms",
    "clock_segment",
    "file_path",
    "remote_ip",
    "source_layer",
    "window_agg_count",
    "explicit_alert",
)


def is_probe_product(product: str | None, source_type: str | None = None) -> bool:
    return product in PROBE_PRODUCTS or source_type in PROBE_PRODUCTS


def requires_security_event(normalized: dict[str, Any]) -> bool:
    """True only for a new probe record that must open or promote one security event."""
    name = str(normalized.get("source_event_name") or "")
    if normalized.get("audit_only") is True or name in _OPERATIONAL or name in _BASELINE:
        return False
    severity = str(normalized.get("probe_severity") or "").lower()
    if severity in {"high", "critical"}:
        return True
    if normalized.get("ioc_matched") is True or normalized.get("auto_investigate") is True:
        return True
    if normalized.get("explicit_alert") is True:
        return True
    if (
        str(normalized.get("ioc_rule_id") or "").strip()
        or str(normalized.get("chain_rule_id") or "").strip()
    ):
        return True
    return False


def apply_probe_semantics(normalized: dict[str, Any]) -> None:
    """Write category/action and lift identity fields. Does not invent account meaning."""
    attrs = normalized.get("attributes")
    nested = attrs if isinstance(attrs, dict) else {}
    for key in _IDENTITY_KEYS:
        if key not in normalized and key in nested:
            normalized[key] = nested[key]
    name = str(normalized.get("source_event_name") or "")
    if name == "PROC_EXEC" and projection_denial(normalized):
        normalized["subject_observation"] = "unattributed"
    # 原生事件的含义不能被业务 payload 中同名的 action 或 upload_bytes 覆盖。
    mapped = _VOCABULARY.get(name)
    if mapped is not None:
        normalized["category"], normalized["action"] = mapped
        if name in REPAIRABLE_EVENTS or name in _STAGES:
            _project_report(normalized, nested, name)
        return
    account = _explicit_account(normalized, nested)
    if account is not None:
        normalized["category"], normalized["action"] = account


def softbus_outcome(payload: dict[str, Any], *, os_version: str = "", schema: str = "1.1") -> str:
    """按 OH 7.0 的有符号 INT32 解码，拒绝布尔、字符串及未支持的枚举版本。"""
    marker = payload.get("softbusStageSchema")
    if marker is not None and marker != "ohos-7.0":
        return "unknown"
    if marker is None and (
        schema not in ("1.0", "1.1")
        or (os_version and not re.search(r"(?<!\d)7\.0(?!\d)", os_version))
    ):
        return "unknown"
    stage, error = payload.get("STAGE_RES"), payload.get("ERROR_CODE")
    if not _bounded(stage, -(2**31), 2**31 - 1):
        return "unknown"
    if stage == 2:
        return "failed"
    if stage == 3:
        return "canceled"
    if stage != 1 or not _bounded(error, -(2**31), 2**31 - 1):
        return "unknown"
    return "success" if error == 0 else "inconsistent"


def same_process_registration(frame: dict[str, Any]) -> bool:
    """只接受 OH 7.0 实际上报的正错误码。不能用自报的 stageReason 推断。"""
    s, p = frame.get("source"), frame.get("payload")
    if not isinstance(s, dict) or not isinstance(p, dict):
        return False
    version = frame.get("osVersion")
    marker = p.get("softbusStageSchema")
    if version and (not isinstance(version, str) or not re.search(r"(?<!\d)7\.0(?!\d)", version)):
        return False
    if "softbusStageSchema" in p and marker != "ohos-7.0":
        return False
    expected = {"BIZ_SCENE": 10, "BIZ_STAGE": 1, "STAGE_RES": 2, "ERROR_CODE": 426442736}
    return (
        frame.get("category") == "B1_DSOFTBUS"
        and (s.get("layer"), s.get("domain"), s.get("eventName"))
        == ("HISYSEVENT", "DSOFTBUS", "TRANSPORT_BEHAVIOR")
        and frame.get("schemaVersion", "1.0") in ("1.0", "1.1")
        and bool(marker or version)
        and p.get("stageOutcome", "failed") == "failed"
        and p.get("FUNC") == "TransCreateSessionServer"
        and all(type(p.get(k)) is int and p[k] == v for k, v in expected.items())
    )


def registration_context_only(frame: dict[str, Any]) -> bool:
    d = frame.get("detection")
    if not isinstance(d, dict) or not same_process_registration(frame):
        return False
    p = frame["payload"]
    return (
        d.get("severity") in ("LOW", "MEDIUM", "HIGH")
        and not any(
            d.get(k)
            for k in (
                "iocMatched",
                "ruleMatched",
                "alert",
                "ruleId",
                "ruleIds",
                "detail",
                "confidence",
                "lossyFields",
            )
        )
        and not any(p.get(k) for k in ("chainRuleId", "chainRuleIds", "explicitAlert"))
    )


def legacy_transport_overrated(frame: dict[str, Any], outcome: str) -> bool:
    """只纠正可以从原帧证明由旧版阶段判断单独升高的风险。"""
    if outcome not in {"success", "canceled"} or frame.get("category") != "B1_DSOFTBUS":
        return False
    source, payload, detection = frame.get("source"), frame.get("payload"), frame.get("detection")
    if (
        not isinstance(source, dict)
        or not isinstance(payload, dict)
        or not isinstance(detection, dict)
    ):
        return False
    if (source.get("layer"), source.get("domain"), source.get("eventName")) != (
        "HISYSEVENT",
        "DSOFTBUS",
        "TRANSPORT_BEHAVIOR",
    ):
        return False
    if "softbusStageSchema" in payload or str(detection.get("severity")).strip().upper() != "HIGH":
        return False
    if (
        payload.get("chainRuleId")
        or payload.get("explicitAlert") is True
        or detection.get("iocMatched") is True
        or detection.get("alert") is True
        or any(detection.get(key) for key in ("ruleId", "ruleIds", "detail", "confidence"))
    ):
        return False
    return outcome == softbus_outcome(
        payload,
        os_version=str(frame.get("osVersion") or ""),
        schema=str(frame.get("schemaVersion") or "1.0"),
    )


def _project_report(out: dict[str, Any], attrs: dict[str, Any], name: str) -> None:
    # 只提升有类型的业务字段。报告可信度与进程身份、风险等级是三个独立量。
    out["semantic_confidence"] = "reported"
    raw = attrs.get("raw_alert_snapshot")
    detection = raw.get("detection") if isinstance(raw, dict) else None
    if isinstance(detection, dict) and _bounded(detection.get("confidence"), 0, 100):
        out["reported_match_confidence"] = detection["confidence"]
    if attrs.get("reported_probe_severity") or attrs.get("probe_severity"):
        out["reported_probe_severity"] = (
            attrs.get("reported_probe_severity") or attrs["probe_severity"]
        )
    fields = {"ERROR_CODE": "error_code"} if name != "PERSIST_PARAM_MODIFIED" else {}
    if name in _STAGES:
        result = softbus_outcome(
            attrs,
            os_version=str(attrs.get("os_version") or ""),
            schema=str(attrs.get("schema_version") or "1.0"),
        )
        out["stage_outcome"] = result
        if isinstance(raw, dict) and same_process_registration(raw):
            out["stage_reason"] = "same_process_registration"
            if (
                registration_context_only(raw)
                and not any(
                    out.get(k)
                    for k in (
                        "ioc_matched",
                        "rule_matched",
                        "ioc_rule_id",
                        "chain_rule_id",
                        "explicit_alert",
                    )
                )
                and out.get("severity") in ("low", "medium", "high")
            ):
                out.update(severity="low", probe_severity="low", auto_investigate=False)
        if (
            name == "TRANSPORT_BEHAVIOR"
            and out.get("probe_severity") == "high"
            and out.get("severity") == "high"
            and not any(
                out.get(key)
                for key in ("ioc_matched", "ioc_rule_id", "chain_rule_id", "explicit_alert")
            )
            and isinstance(raw, dict)
            and legacy_transport_overrated(raw, result)
        ):
            # 回填只在行为观察副本修正。安全事件、研判历史与原始分级保留。
            out.update(severity="medium", probe_severity="medium", auto_investigate=False)
        if result in ("unknown", "inconsistent"):
            out["semantic_confidence"] = result
        fields.update(
            {
                "STAGE_RES": "stage_result",
                "BIZ_SCENE": "biz_scene",
                "BIZ_STAGE": "biz_stage",
                "CHAN_ID": "channel_id",
                "REQ_ID": "request_id",
                "CONN_ID": "connection_id",
                "CALLER_PID": "reported_caller_pid",
                "SESSION_ID": "transport_session_id",
            }
        )
        for source, target in (
            ("HOST_PKG", "reported_caller_package"),
            ("to_call_pkg", "reported_callee_package"),
        ):
            package = _text(attrs.get(source))
            if package:
                out[target] = package[:256]
    elif name == "PERSIST_PARAM_MODIFIED":
        # 旧投影中的服务进程不是修改者，重建也不能重新提升其主体。
        for field in (
            "pid",
            "uid",
            "process_name",
            "exe_path",
            "cmdline",
            "bundle_name",
            "process_start_ticks",
            "process_exec_generation",
            "subject_observation",
            "process_identity_timing",
            "paramValue",
        ):
            out.pop(field, None)
        out["parameter_actor"] = "unknown"
        out["parameter_observer"] = "SYSPARA_WATCHER"
        for wire, field in (
            ("paramTransition", "parameter_transition"),
            ("paramRisk", "parameter_risk"),
            ("paramPreviousRisk", "previous_parameter_risk"),
            ("paramBatch", "parameter_batch"),
            ("paramBatchStartMs", "parameter_batch_start_ms"),
            ("paramSequence", "parameter_sequence"),
            ("paramCandidatePid", "parameter_candidate_pid"),
            ("paramObserverPid", "parameter_observer_pid"),
        ):
            if wire in attrs:
                out[field] = attrs[wire]
        key = _text(attrs.get("paramKey"))
        if key:
            out["parameter_key"] = key[:256]
        else:
            out["semantic_confidence"] = "unknown"
    else:
        fields.update({"USERID": "package_user_id", "APP_INDEX": "app_index"})
        if name == "HIGH_RISK_EVENT":
            fields.update(
                {"ACTION_TYPE": "risk_action_type", "OPERATION_TYPE": "risk_operation_type"}
            )
        bundle = _text(attrs.get("BUNDLE_NAME")) or _text(attrs.get("bundle_name"))
        if bundle:
            out["reported_bundle"] = bundle[:256]
        else:
            out["semantic_confidence"] = "unknown"
    for source, target in fields.items():
        value = attrs.get(source)
        if _bounded(
            value, -(2**31) if source == "ERROR_CODE" or source == "STAGE_RES" else 0, 2**31 - 1
        ):
            out[target] = value


def compact_report(out: dict[str, Any]) -> None:
    """行为观察保留关联依据。重复报文、参数值和对端原文只由来源记录承载。"""
    name = str(out.get("source_event_name") or "")
    if name not in REPAIRABLE_EVENTS and name not in _STAGES:
        return
    attrs = out.get("attributes")
    if not isinstance(attrs, dict):
        return
    if name == "PERSIST_PARAM_MODIFIED":
        out.pop("agg_key", None)
    if name == "TRANSPORT_BEHAVIOR":
        # 旧来源曾错误地把被调方提升为进程包。仅去除没有独立主体依据的推断。
        raw = attrs.get("raw_alert_snapshot")
        subject = raw.get("subject") if isinstance(raw, dict) else None
        if (
            isinstance(subject, dict)
            and not subject.get("bundleName")
            and not subject.get("bundle_name")
            and attrs.get("to_call_pkg")
            and attrs.get("to_call_pkg") == out.get("bundle_name")
        ):
            if out.get("process_name") == out.get("bundle_name") and not subject.get("comm"):
                out.pop("process_name", None)
            out.pop("bundle_name", None)
    out["attributes"] = {
        key: attrs[key]
        for key in (
            "device_id",
            "schema_version",
            "os_version",
            "source_domain",
            "source_layer",
            "source_event_name",
            "reported_probe_severity",
            "subject_observation",
            "process_identity_timing",
            "process_observer_id",
            "boot_id",
            "pid",
            "uid",
            "process_start_ticks",
            "process_exec_generation",
            "window_agg_count",
            "STAGE_RES",
            "ERROR_CODE",
            "BIZ_SCENE",
            "BIZ_STAGE",
            "softbusStageSchema",
            "FUNC",
            "ACTION_TYPE",
            "OPERATION_TYPE",
            "USERID",
            "APP_INDEX",
            "BUNDLE_NAME",
            "to_call_pkg",
            "link_type",
        )
        if key in attrs
        and not (
            name == "PERSIST_PARAM_MODIFIED"
            and key
            in {
                "pid",
                "uid",
                "subject_observation",
                "process_identity_timing",
                "process_start_ticks",
                "process_exec_generation",
            }
        )
    }


def probe_entity_refs(normalized: dict[str, Any]) -> list[BehaviorEntityRef]:
    """Role-bearing entities. Missing process identity is omitted, never filled with 0."""
    refs: list[BehaviorEntityRef] = []
    device = _text(normalized.get("hostname")) or _text(normalized.get("device_id"))
    if device:
        refs.append(BehaviorEntityRef(entity_type="device", entity_id=device, role="device"))
    process = _process_ref(normalized)
    if process is not None:
        refs.append(process)
    path = _text(normalized.get("path")) or _text(normalized.get("file_path"))
    if path:
        refs.append(BehaviorEntityRef(entity_type="file", entity_id=path[:256], role="object"))
    remote = _text(normalized.get("dst_ip")) or _text(normalized.get("remote_ip"))
    if remote:
        refs.append(BehaviorEntityRef(entity_type="ip", entity_id=remote[:64], role="destination"))
    return refs


def _explicit_account(normalized: dict[str, Any], attrs: dict[str, Any]) -> tuple[str, str] | None:
    raw = attrs.get("action") or attrs.get("event_action") or normalized.get("event_action")
    if not isinstance(raw, str) or raw not in _ACCOUNT:
        return None
    evidence = {**attrs, **normalized}
    if raw in {"login", "anomalous_login"} and not _any_text(
        evidence, "user", "account", "user_id", "session_id"
    ):
        return None
    if raw == "privilege_change" and not _any_text(evidence, "privilege", "account_operation"):
        return None
    if raw in {"bulk_read", "sensitive_access"} and not _any_text(
        evidence, "access_object", "read_object"
    ):
        return None
    if raw == "egress" and not (
        _any_text(evidence, "egress_object") or _positive_number(evidence.get("upload_bytes"))
    ):
        return None
    return _ACCOUNT[raw], raw


def _process_ref(normalized: dict[str, Any]) -> BehaviorEntityRef | None:
    boot = _text(normalized.get("boot_id"))
    pid = normalized.get("pid")
    ticks = normalized.get("process_start_ticks")
    if not _boot(boot) or not _bounded(pid, 1, 2**31 - 1) or not _bounded(ticks, 1, 2**63 - 1):
        return None
    observation = normalized.get("subject_observation")
    timing = normalized.get("process_identity_timing")
    candidate = observation in CANDIDATES or timing == "live_lookup"
    trusted = observation in {"kernel_event", "proc_snapshot"} and timing != "live_lookup"
    if not candidate and not trusted:
        return None
    observer = _text(normalized.get("process_observer_id"))
    identity = f"{observer}:{boot}:{pid}:{ticks}" if observer else f"{boot}:{pid}:{ticks}"
    generation = normalized.get("process_exec_generation")
    if _bounded(generation, 1, 2**63 - 1):
        identity = f"{identity}:{generation}"
    return BehaviorEntityRef(
        entity_type="process",
        entity_id=identity[:256],
        role="candidate" if candidate else "subject",
    )


def _boot(value: str | None) -> bool:
    if not value:
        return False
    parts = value.split("-")
    return (
        len(parts) == 5
        and [len(part) for part in parts] == [8, 4, 4, 4, 12]
        and all(c in "0123456789abcdef" for part in parts for c in part)
    )


def _bounded(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _any_text(payload: dict[str, Any], *keys: str) -> bool:
    return any(_text(payload.get(key)) for key in keys)


def _positive_number(value: Any) -> bool:
    return type(value) is int and value > 0
