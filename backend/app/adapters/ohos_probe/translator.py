"""OpenHarmony EDR Probe SECURITY_EVENT translator & evidence correlation (Section 6.1 & 6.2)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from app.adapters.ohos_probe import command_display
from app.adapters.ohos_probe.coverage import epoch_ms
from app.adapters.ohos_probe.event_clock import anchor
from app.adapters.ohos_probe.exec_revision import logical_id, withdrawn
from app.adapters.ohos_probe.file_writer import apply_writer_audit
from app.adapters.ohos_probe.policy_evidence import probe_policy_evidence
from app.adapters.ohos_probe.telemetry_rollup import META, expand_telemetry
from app.core.sanitization import REDACTED, sanitize_probe_event
from app.ingestion.probe_signals import calibrated_grade
from app.ingestion.probe_telemetry import (
    apply_probe_semantics,
    legacy_transport_overrated,
    registration_context_only,
    same_process_registration,
    softbus_outcome,
)
from app.models.entities import (
    DomainEntity,
    EntitySet,
    FileEntity,
    HostEntity,
    IPEntity,
    ProcessEntity,
)
from app.models.enums import DispositionPolicy, EventType, Severity, SourceObjectKind
from app.models.security_event import SecurityEvent
from app.models.source import SourceAlert, SourceReference

PROBE_CATEGORIES: frozenset[str] = frozenset(
    {
        "A1_PROCESS",
        "A2_FILE",
        "A3_NETWORK",
        "A4_MEM_INJECT",
        "A5_PERSISTENCE",
        "A7_BASELINE",
        "A8_HAP_PERM",
        "A9_SYS_LOG",
        "B1_DSOFTBUS",
    }
)

TIMELINE_ONLY_CATEGORIES: frozenset[str] = frozenset({"SYSTEM_CONTROL"})
TIMELINE_ONLY_EVENT_NAMES: frozenset[str] = frozenset({"COMMAND_EXECUTED", "FILE_WRITER_EVIDENCE"})
_SIGNATURE_SAMPLE_SOURCE = ("SIGNATURE", "CODE_SIGNATURE", "SIGNATURE_EVIDENCE")

_USER_SESSION_FIELDS = {
    "userId": "user_id",
    "previousUserId": "previous_user_id",
    "userContextSource": "user_context_source",
    "accountOperation": "account_operation",
    "accountOperationCode": "account_operation_code",
    "previousState": "previous_state",
    "newState": "new_state",
}
_USER_SESSION_SOURCES = frozenset({
    ("HISYSEVENT", "ACCOUNT"),
    ("CES", "CES_SCREENLOCK"),
    ("CES", "CES_ACCOUNT"),
})
_NORMALIZED_USER_SESSION_FIELDS = frozenset(_USER_SESSION_FIELDS.values())

_EXEC_EVIDENCE_FIELDS = {
    "commandLineSignal": "command_line_signal",
    "hapSignature": "hap_signature",
    "executableIntegrity": "executable_integrity",
    "sourceEventId": "signature_source_event_id",
}
_NORMALIZED_EXEC_EVIDENCE_FIELDS = frozenset(_EXEC_EVIDENCE_FIELDS.values())


def _bounded_int(value: Any, lower: int, upper: int) -> bool:
    return type(value) is int and lower <= value <= upper


def _inotify_move_id(
    source: dict, category: str, payload: dict, detection: dict, wire_cookie: Any,
) -> int | None:
    # 配对事实在采集源上。兼容旧探针真实数值，绝不从脱敏占位符、路径或布尔开关猜测。
    if (category != "A2_FILE" or source.get("layer") != "KERNEL_INOTIFY"
            or source.get("domain") != "FS" or source.get("eventName") != "FILE_MOVED_TO"
            or payload.get("isDir", False) is not False
            or payload.get("fileIdentitySource") != "path_snapshot"):
        return None
    move_id = source.get("inotifyMoveId", wire_cookie)
    if not _bounded_int(move_id, 1, 2**32 - 1):
        return None
    if "inotifyMoveId" in source:
        if (wire_cookie != REDACTED and wire_cookie is not None
                and not (type(wire_cookie) is int and wire_cookie == move_id)):
            return None
        if payload.get("isDir") is not False or "rawMask" not in payload:
            return None
    if "rawMask" in payload and not _bounded_int(payload["rawMask"], 0x80, 0x80):
        return None
    for flag in ("lossyFields", "sanitizedFields"):
        fields = detection.get(flag, [])
        if not isinstance(fields, list) or any(
            not isinstance(item, str) or item.split(".")[-1] in ("filePath", "fromPath")
            for item in fields
        ):
            return None
    old, new = payload.get("fromPath"), payload.get("filePath")
    for path in (old, new):
        if (not isinstance(path, str) or not path.startswith("/") or "\x00" in path
                or len(path.encode("utf-8", "surrogatepass")) > 512
                or any(part in ("", ".", "..") for part in path.split("/")[1:])):
            return None
    if old == new or payload.get("file_path", new) != new or payload.get("from_path", old) != old:
        return None
    from app.services.probe_fact_links import fields as object_fields

    identity = object_fields(payload)
    if not (identity["object"] and identity["stamp"] and identity["changed"]):
        return None
    return move_id


def _valid_writer_candidate(payload: dict[str, Any], subject: dict[str, Any]) -> bool:
    if not (
        payload.get("writerAttribution") == "writable_fd_version"
        and payload.get("subjectObservation") == "fd_candidate"
        and _bounded_int(payload.get("writerAgeMs"), 0, 2000)
        and _bounded_int(subject.get("pid"), 1, 2**31 - 1)
        and _bounded_int(subject.get("startTicks"), 1, 2**63 - 1)
        and _bounded_int(subject.get("execGen", 0), 0, 2**63 - 1)
        and payload.get("isDir", False) is False
    ):
        return False
    from app.services.probe_fact_links import fields as object_fields

    identity = object_fields(payload)
    return bool(identity["object"] and identity["stamp"] and identity["changed"])


def _exec_evidence(key: str, value: Any) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return None
    if key == "commandLineSignal":
        kind = value.get("kind")
        index = value.get("argumentIndex")
        length = value.get("argumentBytes")
        entropy = value.get("entropyMilli")
        if (kind in ("base64", "high_entropy") and _bounded_int(index, 1, 32)
                and _bounded_int(length, 24, 512) and _bounded_int(entropy, 0, 7000)):
            result = {
                "kind": kind, "argument_index": index,
                "argument_bytes": length, "entropy_milli": entropy,
            }
            for wire, name in (
                ("explicitOption", "explicit_option"), ("shellScript", "shell_script")
            ):
                if type(value.get(wire)) is bool:
                    result[name] = value[wire]
            if (kind == "high_entropy" and value.get("argumentRole") == "query_expression"
                    and value.get("explicitOption") is False and value.get("shellScript") is False):
                result["argument_role"] = "query_expression"
            return result
        return None
    sampled = value.get("sampledAtMs")
    if not _bounded_int(sampled, 1, 2**63 - 1):
        return None
    if key == "executableIntegrity":
        state = value.get("fsVerity")
        if (value.get("scope") == "executable_path" and value.get("source") == "kernel.statx"
                and state in ("enabled", "not_enabled", "unsupported", "unavailable")):
            return {"scope": "executable_path", "source": "kernel.statx", "fs_verity": state, "sampled_at_ms": sampled}
        return None
    status = value.get("certificateStatus")
    if (value.get("scope") != "installed_hap" or value.get("source") != "bms.install_record"
            or status not in ("digest_confirmed", "fingerprint_only", "record_mismatch", "unavailable")):
        return None
    result = {"scope": "installed_hap", "source": "bms.install_record",
              "certificate_status": status, "sampled_at_ms": sampled, "runtime_integrity": "unverified"}
    if status in ("digest_confirmed", "fingerprint_only"):
        sha256 = value.get("certificateSha256")
        if not isinstance(sha256, str) or len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
            return None
        result["certificate_sha256"] = sha256
    if status == "digest_confirmed":
        for raw, field in (("certificateSubjectCn", "certificate_subject_cn"),
                           ("certificateIssuerCn", "certificate_issuer_cn")):
            name = value.get(raw)
            if isinstance(name, str) and 0 < len(name) <= 128:
                result[field] = name
    bundle = value.get("bundleName")
    if isinstance(bundle, str) and 0 < len(bundle) <= 128:
        result["bundle_name"] = bundle
    app_id = value.get("appId")
    if isinstance(app_id, str) and 0 < len(app_id) <= 512 and app_id.isprintable():
        result["app_id"] = app_id
    version = value.get("bundleVersionCode")
    if _bounded_int(version, 0, 2**32 - 1):
        result["bundle_version_code"] = version
    return result


def normalized_boot_id(value: Any) -> str:
    if isinstance(value, str) and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", value):
        return value
    return ""


def _process_identity(attrs: dict[str, Any], pid: Any) -> tuple[str, int, int] | None:
    boot = normalized_boot_id(attrs.get("boot_id"))
    ticks = attrs.get("process_start_ticks")
    if (boot and _bounded_int(pid, 1, 2**31 - 1) and _bounded_int(ticks, 1, 2**63 - 1)
            and attrs.get("subject_observation") in ("kernel_event", "proc_snapshot")
            and attrs.get("process_identity_timing") != "live_lookup"):
        return boot, pid, ticks
    return None


def _valid_user_session_value(key: str, value: Any) -> bool:
    if key in {"userContextSource", "accountOperation"}:
        return isinstance(value, str) and 0 < len(value) <= 64
    minimum = 0 if key in {"userId", "previousUserId"} else -(2**31)
    return isinstance(value, int) and not isinstance(value, bool) and minimum <= value < 2**31


# Payload keys explicitly translated into snake_case attributes (Section 6.1)
_KNOWN_PAYLOAD_KEY_MAP: dict[str, str] = {
    "filePath": "file_path",
    "file_path": "file_path",
    "isDir": "is_dir",
    "is_dir": "is_dir",
    "rawMask": "raw_mask",
    "raw_mask": "raw_mask",
    "proto": "proto",
    "localIp": "local_ip",
    "local_ip": "local_ip",
    "localPort": "local_port",
    "local_port": "local_port",
    "remoteIp": "remote_ip",
    "remote_ip": "remote_ip",
    "remotePort": "remote_port",
    "remote_port": "remote_port",
    "socketInode": "socket_inode",
    "socket_inode": "socket_inode",
    "ruid": "ruid",
    "euid": "euid",
    "exitCode": "exit_code",
    "exit_code": "exit_code",
    "exitSignal": "exit_signal",
    "exit_signal": "exit_signal",
    "parentPid": "parent_pid",
    "parent_pid": "parent_pid",
    "childPid": "child_pid",
    "child_pid": "child_pid",
    "parentComm": "parent_comm",
    "parent_comm": "parent_comm",
    "parentCmdline": "parent_cmd_line",
    "parentCmdLine": "parent_cmd_line",
    "parent_cmd_line": "parent_cmd_line",
    "peerIp": "peer_ip",
    "peer_ip": "peer_ip",
    "PEER_IP": "peer_ip",
    "toCallPkg": "to_call_pkg",
    "to_call_pkg": "to_call_pkg",
    "TO_CALL_PKG": "to_call_pkg",
    "linkType": "link_type",
    "link_type": "link_type",
    "LINK_TYPE": "link_type",
    "connId": "conn_id",
    "conn_id": "conn_id",
    "CONN_ID": "conn_id",
    "auditType": "audit_type",
    "audit_type": "audit_type",
    "AUDIT_TYPE": "audit_type",
    "peerBrMac": "peer_br_mac",
    "peer_br_mac": "peer_br_mac",
    "PEER_BR_MAC": "peer_br_mac",
    "peerUdid": "peer_udid",
    "peer_udid": "peer_udid",
    "PEER_UDID": "peer_udid",
    "sha256": "sha256",
    "permissionName": "permission_name",
    "permission_name": "permission_name",
    "bundleName": "bundle_name",
    "bundle_name": "bundle_name",
    "appId": "app_id",
    "app_id": "app_id",
    "callerType": "caller_type",
    "caller_type": "caller_type",
    "state": "state",
}


@dataclass(frozen=True)
class TranslatedProbeEvent:
    """Result of translating one probe ``SECURITY_EVENT`` message."""

    accepted: bool
    timeline_only: bool = False
    reject_reason: str | None = None
    idempotency_key: str = ""
    device_id: str = ""
    event_id: str = ""
    auto_investigate: bool = False
    event: SecurityEvent | None = None
    source_reference: SourceReference | None = None
    normalized_attributes: dict[str, Any] = field(default_factory=dict)
    raw_payload: dict[str, Any] = field(default_factory=dict)

    @property
    def is_signature_sample(self) -> bool:
        # SIGNATURE 也会上报 COLLECTOR_GAP；只有冷签名样本需要关联原事件。
        attrs = self.normalized_attributes
        return (attrs.get("source_layer"), attrs.get("source_domain"),
                attrs.get("source_event_name")) == _SIGNATURE_SAMPLE_SOURCE


def should_auto_investigate(probe_severity: str | None, *, ioc_matched: bool) -> tuple[Severity, bool, bool]:
    """Map probe severity & ``iocMatched`` to ``(Severity, auto_investigate, unmapped)``.

    Section 6.1 table:
    - INFO     -> low,      auto=False
    - LOW      -> low,      auto=(ioc_matched is True)
    - MEDIUM   -> medium,   auto=False unless ioc_matched is True
    - HIGH     -> high,     auto=True
    - CRITICAL -> critical, auto=True
    - Missing/unrecognized -> low, auto=False, unmapped=True
    """
    if not isinstance(probe_severity, str) or not probe_severity.strip():
        return Severity.LOW, False, True

    norm = probe_severity.strip().upper()
    if norm == "INFO":
        return Severity.LOW, False, False
    if norm == "LOW":
        return Severity.LOW, bool(ioc_matched), False
    if norm == "MEDIUM":
        return Severity.MEDIUM, bool(ioc_matched), False
    if norm == "HIGH":
        return Severity.HIGH, True, False
    if norm == "CRITICAL":
        return Severity.CRITICAL, True, False
    return Severity.LOW, False, True


def _extract_bundle_name(subject: dict[str, Any], payload: dict[str, Any]) -> str:
    for candidate in (
        subject.get("bundleName"),
        subject.get("bundle_name"),
        payload.get("bundleName"),
        payload.get("bundle_name"),
    ):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    return ""


def _build_entities(
    *,
    device_id: str,
    os_version: str | None,
    subject: dict[str, Any],
    payload: dict[str, Any],
    ioc_matched: bool,
    source_ref: SourceReference | None = None,
) -> EntitySet:
    """Extract entities strictly following Section 6.2 (never creating AccountEntity)."""
    refs = [source_ref] if source_ref is not None else []
    hosts = [
        HostEntity(
            entity_id=f"host:{device_id}",
            hostname=device_id,
            os=os_version if isinstance(os_version, str) and os_version else None,
            source_refs=refs,
        )
    ]

    processes: list[ProcessEntity] = []
    pid_raw = subject.get("pid")
    comm_raw = subject.get("comm")
    cmdline_raw = subject.get("cmdline")
    bundle_name = _extract_bundle_name(subject, payload)
    exe_path = subject.get("exePath") if isinstance(subject.get("exePath"), str) else ""

    has_proc_info = (
        (isinstance(pid_raw, int) and pid_raw >= 0)
        or (isinstance(comm_raw, str) and bool(comm_raw.strip()))
        or (isinstance(cmdline_raw, str) and bool(cmdline_raw.strip()))
        or bool(bundle_name)
        or bool(exe_path)
    )
    if has_proc_info:
        proc_name = (
            comm_raw.strip()
            if isinstance(comm_raw, str) and comm_raw.strip()
            else (bundle_name or exe_path or f"pid-{pid_raw}")
        )
        proc_attrs: dict[str, Any] = {}
        for src_key, dst_key in (
            ("ppid", "ppid"),
            ("uid", "uid"),
            ("tokenId", "token_id"),
            ("gid", "gid"),
            ("tracerPid", "tracer_pid"),
            ("exePath", "exe_path"),
        ):
            val = subject.get(src_key)
            if val is not None and val != "" and not (
                src_key in {"ppid", "uid", "gid"} and isinstance(val, int) and val < 0
            ):
                proc_attrs[dst_key] = val
        if bundle_name:
            proc_attrs["bundle_name"] = bundle_name
        parent_comm = payload.get("parentComm") or payload.get("parent_comm")
        if isinstance(parent_comm, str) and parent_comm.strip():
            proc_attrs["parent_comm"] = parent_comm.strip()
        pid_int = (
            pid_raw
            if isinstance(pid_raw, int) and not isinstance(pid_raw, bool) and pid_raw >= 0
            else None
        )
        proc_id = f"process:{device_id}:{pid_int if pid_int is not None else proc_name}"
        processes.append(
            ProcessEntity(
                entity_id=proc_id,
                pid=pid_int,
                name=proc_name,
                command_line=cmdline_raw if isinstance(cmdline_raw, str) and cmdline_raw else None,
                source_refs=refs,
                attributes=proc_attrs,
            )
        )

    files: list[FileEntity] = []
    file_path = payload.get("filePath") or payload.get("file_path")
    if isinstance(file_path, str) and file_path.strip():
        sha256 = payload.get("sha256")
        clean_path = file_path.strip()
        file_name = clean_path.rsplit("/", 1)[-1] or None
        files.append(
            FileEntity(
                entity_id=f"file:{device_id}:{clean_path}",
                path=clean_path,
                name=file_name,
                hash=sha256.strip() if isinstance(sha256, str) and sha256.strip() else None,
                source_refs=refs,
            )
        )

    ips: list[IPEntity] = []
    remote_ip = payload.get("remoteIp") or payload.get("remote_ip")
    peer_ip = payload.get("PEER_IP") or payload.get("peerIp") or payload.get("peer_ip")
    ip_addr = (
        remote_ip.strip()
        if isinstance(remote_ip, str) and remote_ip.strip()
        else (peer_ip.strip() if isinstance(peer_ip, str) and peer_ip.strip() else "")
    )
    if ip_addr:
        ip_attrs: dict[str, Any] = {}
        for src_key, dst_key in (
            ("localIp", "local_ip"),
            ("local_ip", "local_ip"),
            ("localPort", "local_port"),
            ("local_port", "local_port"),
            ("remotePort", "remote_port"),
            ("remote_port", "remote_port"),
            ("proto", "proto"),
            ("state", "state"),
        ):
            val = payload.get(src_key)
            if val is not None and dst_key not in ip_attrs:
                ip_attrs[dst_key] = val
        ips.append(
            IPEntity(
                entity_id=f"ip:{ip_addr}",
                address=ip_addr,
                source_refs=refs,
                attributes=ip_attrs,
            )
        )

    domains: list[DomainEntity] = []
    for domain_key in ("domain", "host", "queryDomain"):
        dval = payload.get(domain_key)
        if isinstance(dval, str) and dval.strip():
            clean_domain = dval.strip()
            domains.append(
                DomainEntity(
                    entity_id=f"domain:{clean_domain}",
                    fqdn=clean_domain,
                    source_refs=refs,
                )
            )
            break

    return EntitySet(
        accounts=[],  # Never generate AccountEntity
        hosts=hosts,
        ips=ips,
        domains=domains,
        processes=processes,
        files=files,
    )


def translate_security_event(
    raw_msg: dict[str, Any],
    *,
    ingested_at: datetime | None = None,
) -> TranslatedProbeEvent:
    """Translate an inbound ``SECURITY_EVENT`` NDJSON object into internal snake_case models."""
    now = ingested_at or datetime.now(UTC)

    if not isinstance(raw_msg, dict) or raw_msg.get("msgType") != "SECURITY_EVENT":
        return TranslatedProbeEvent(accepted=False, reject_reason="not_security_event")

    # 旧协议的数值只在脱敏前读取，原始载荷仍走统一凭据清洗。
    wire_payload = raw_msg.get("payload")
    wire_cookie = wire_payload.get("cookie") if isinstance(wire_payload, dict) else None
    raw_msg = sanitize_probe_event(raw_msg)
    device_id_raw = raw_msg.get("deviceId")
    if not isinstance(device_id_raw, str) or not device_id_raw.strip():
        return TranslatedProbeEvent(accepted=False, reject_reason="empty_device_id")
    device_id = device_id_raw.strip()

    event_id_raw = raw_msg.get("eventId")
    if not isinstance(event_id_raw, str) or not event_id_raw.strip():
        return TranslatedProbeEvent(
            accepted=False,
            device_id=device_id,
            reject_reason="empty_event_id",
        )
    event_id = event_id_raw.strip()
    idempotency_key = f"{device_id}:{event_id}"
    root = logical_id(raw_msg) if "execRevision" in raw_msg else event_id
    if not root:
        return TranslatedProbeEvent(
            accepted=False, device_id=device_id, event_id=event_id,
            idempotency_key=idempotency_key, reject_reason="invalid_exec_revision",
        )

    category_raw = raw_msg.get("category")
    category = category_raw.strip() if isinstance(category_raw, str) else ""

    source_obj = raw_msg.get("source") if isinstance(raw_msg.get("source"), dict) else {}
    source_layer = str(source_obj.get("layer") or "")
    source_domain = str(source_obj.get("domain") or "")
    source_event_name = str(source_obj.get("eventName") or "")
    if source_event_name == "PERSIST_PARAM_MODIFIED":
        from app.ingestion.probe_signals import clean_parameter

        raw_msg = clean_parameter(raw_msg)

    # 命令回执和系统控制要入库留痕，但不进入自动调查。类别表里没有 SYSTEM_CONTROL，落到系统日志。
    audit_only = category in TIMELINE_ONLY_CATEGORIES or source_event_name in TIMELINE_ONLY_EVENT_NAMES
    if audit_only and category not in PROBE_CATEGORIES:
        category = "A9_SYS_LOG"

    if category not in PROBE_CATEGORIES:
        return TranslatedProbeEvent(
            accepted=False,
            device_id=device_id,
            event_id=event_id,
            idempotency_key=idempotency_key,
            reject_reason=f"unsupported_category:{category}",
        )

    schema_version_raw = raw_msg.get("schemaVersion")
    schema_version = (
        schema_version_raw
        if isinstance(schema_version_raw, str) and schema_version_raw
        else "1.0"
    )

    # Timestamp handling
    ts_ms = raw_msg.get("timestampMs")
    timestamp_missing = False
    if epoch_ms(ts_ms) is not None:
        occurred_at = datetime.fromtimestamp(ts_ms / 1000.0, tz=UTC)
    else:
        occurred_at = now
        timestamp_missing = True

    detection_obj = raw_msg.get("detection") if isinstance(raw_msg.get("detection"), dict) else {}
    payload_obj_early = raw_msg.get("payload") if isinstance(raw_msg.get("payload"), dict) else {}
    reported_ioc = detection_obj.get("iocMatched") is True
    rule_id = str(detection_obj.get("ruleId") or "").strip()
    chain_rule_id = str(payload_obj_early.get("chainRuleId") or "").strip()
    if not rule_id and chain_rule_id:
        rule_id = chain_rule_id
    # 旧帧曾借用 iocMatched 获得优先交付。只转换能证明为纯内建规则的命中。
    ids = detection_obj.get("ruleIds") or []
    chain_ids = payload_obj_early.get("chainRuleIds") or []
    pure_chain = bool(
        chain_rule_id
        and rule_id == chain_rule_id
        and isinstance(ids, list)
        and isinstance(chain_ids, list)
        and len(ids) <= 32 and len(chain_ids) <= 32
        and all(isinstance(i, str) for i in ids + chain_ids)
        and set(ids).issubset({chain_rule_id, *chain_ids})
    )
    kind = "none"
    if pure_chain:
        kind = "chain"
    elif ids in ([], [rule_id]) and not chain_rule_id:
        if (
            category == "A1_PROCESS"
            and source_event_name == "PROC_EXEC"
            and rule_id == command_display.RULE
        ):
            kind = "heuristic"
        elif (category, source_layer, source_domain) == ("A2_FILE", "RANSOMWARE_RULE", "FS") and (
            (
                source_event_name == "RANSOMWARE_ACTIVITY"
                and rule_id
                in (
                    "ransomware_bulk_rename",
                    "ransomware_high_entropy_writes",
                    "ransomware_combined",
                )
            )
            or (
                source_event_name == "RANSOMWARE_CANARY_TAMPERED" and rule_id == "ransomware_canary"
            )
        ):
            kind = "behavior"
    ioc_matched = reported_ioc and ("ruleMatched" in detection_obj or kind == "none")
    rule_matched = bool(ioc_matched or rule_id or detection_obj.get("ruleMatched") is True)
    if ioc_matched:
        kind = "indicator"
    elif rule_matched and kind == "none":
        kind = "rule"
    reported_priority = detection_obj.get("priorityDelivery")
    # 对旧帧仅按发送时的规则推断优先级，不能用 SOC 校准后的等级反推。
    priority = reported_priority if type(reported_priority) is bool else (
        source_event_name != "COLLECTOR_GAP" and (
            reported_ioc or detection_obj.get("severity") in ("HIGH", "CRITICAL")
            or source_event_name == "COMMAND_EXECUTED"
        )
    )
    ioc_detail = str(detection_obj.get("detail") or "")
    raw_probe_severity = detection_obj.get("severity")
    os_version = raw_msg.get("osVersion") if isinstance(raw_msg.get("osVersion"), str) else ""
    stage_outcome = None
    calibrated = calibrated_grade(raw_msg) if source_event_name in (
        "PERSIST_PARAM_MODIFIED", "MEM_SUSPICIOUS_EXEC_MAPPING"
    ) else None
    effective_severity = calibrated or raw_probe_severity
    if (category, source_layer, source_domain, source_event_name) == (
        "B1_DSOFTBUS", "HISYSEVENT", "DSOFTBUS", "TRANSPORT_BEHAVIOR"
    ):
        stage_outcome = softbus_outcome(
            payload_obj_early, os_version=os_version, schema=schema_version
        )
        # 旧探针成功、取消也报 HIGH。只修正无独立风险信号的旧帧，原始分级留作审计。
        if registration_context_only(raw_msg):
            effective_severity = "LOW"
        elif legacy_transport_overrated(raw_msg, stage_outcome):
            effective_severity = "MEDIUM"
    sanitized_fields_raw = detection_obj.get("sanitizedFields")
    sanitized_fields = (
        [str(x) for x in sanitized_fields_raw if isinstance(x, (str, int))]
        if isinstance(sanitized_fields_raw, list)
        else []
    )

    severity, auto_investigate, severity_unmapped = should_auto_investigate(
        effective_severity if isinstance(effective_severity, str) else None,
        ioc_matched=ioc_matched,
    )
    encoded_only = (
        category == "A1_PROCESS"
        and source_event_name == "PROC_EXEC"
        and rule_id == command_display.RULE
        and rule_matched
        and not ioc_matched
        and severity == Severity.MEDIUM
        and not chain_rule_id
        and detection_obj.get("ruleIds") in (None, [], [rule_id])
        and not detection_obj.get("alert")
        and not payload_obj_early.get("explicitAlert")
    )
    if encoded_only:
        auto_investigate = False
    if chain_rule_id and not audit_only:
        auto_investigate = True
    if source_layer == "RANSOMWARE_RULE" and source_event_name == "RANSOMWARE_ACTIVITY":
        # 聚合告警保留告警通道。目录窗口只进入人工复核，没有可供执行的进程身份。
        auto_investigate = False
    if audit_only:
        auto_investigate = False
        severity = Severity.LOW

    # Title format: "{category} / {eventName}" + optional " ({ruleId})"
    event_name_display = source_event_name or "UNKNOWN_EVENT"
    title_category = (
        category_raw.strip()
        if audit_only and isinstance(category_raw, str) and category_raw.strip()
        else category
    )
    title = f"{title_category} / {event_name_display}"
    if rule_id:
        title = f"{title} ({rule_id})"

    subject_obj = raw_msg.get("subject") if isinstance(raw_msg.get("subject"), dict) else {}
    payload_obj = raw_msg.get("payload") if isinstance(raw_msg.get("payload"), dict) else {}

    kernel_version = (
        raw_msg.get("kernelVersion") if isinstance(raw_msg.get("kernelVersion"), str) else ""
    )
    window_agg_count = raw_msg.get("windowAggCount")
    if not isinstance(window_agg_count, int) or isinstance(window_agg_count, bool) or window_agg_count < 1:
        window_agg_count = 1

    attributes: dict[str, Any] = {
        "device_id": device_id,
        "os_version": os_version,
        "source_layer": source_layer,
        "source_domain": source_domain,
        "source_event_name": source_event_name,
        "kernel_version": kernel_version,
        "window_agg_count": window_agg_count,
        "agg_key": raw_msg.get("aggKey") if isinstance(raw_msg.get("aggKey"), str) else "",
        "ioc_matched": ioc_matched,
        "reported_ioc_matched": reported_ioc,
        "rule_matched": rule_matched,
        "rule_id": rule_id,
        "match_kind": kind,
        "priority_delivery": priority,
        "priority_reported": type(reported_priority) is bool,
        # 保留旧字段用于检索和规则分组，统计只读 ioc_matched。
        "ioc_rule_id": rule_id,
        "chain_rule_id": chain_rule_id,
        "ioc_detail": ioc_detail,
        "sanitized_fields": sanitized_fields,
        "probe_severity": (
            effective_severity.strip().lower()
            if isinstance(effective_severity, str) and effective_severity.strip()
            else ""
        ),
        "auto_investigate": auto_investigate,
        "audit_only": audit_only,
        "explicit_alert": detection_obj.get("alert") is True or payload_obj_early.get("explicitAlert") is True,
        "schema_version": schema_version,
        "raw_alert_snapshot": dict(raw_msg),
    }

    if stage_outcome is not None:
        attributes["stage_outcome"] = stage_outcome
        if same_process_registration(raw_msg):
            attributes["stage_reason"] = "same_process_registration"
    if stage_outcome is not None or calibrated:
        attributes["reported_probe_severity"] = str(raw_probe_severity or "").strip().lower()
    if schema_version not in ("1.0", "1.1"):
        attributes["schema_warning"] = f"unexpected_schema_version:{schema_version}"
    if timestamp_missing:
        attributes["timestamp_missing"] = True
    if severity_unmapped:
        attributes["severity_unmapped"] = True

    # 旧版只有候选标记的帧仍是弱上下文。显式撤销或声明版本但证明不完整时，
    # 原帧保留供核对，进程实体、行为和关联键不能继续引用其中的主体。
    writer_report = (
        source_layer == "KERNEL_INOTIFY"
        and source_event_name in (
            "FILE_CLOSE_WRITE", "FILE_MODIFY", "FILE_CREATE", "FILE_WRITER_EVIDENCE",
        )
        and payload_obj.get("writerAttribution") is not None
    )
    raw_subject = subject_obj
    valid_fd = writer_report and _valid_writer_candidate(payload_obj, subject_obj)
    rejected_writer = writer_report and not valid_fd
    if rejected_writer:
        subject_obj = {}

    # Subject helper fields in attributes for fast correlation
    bundle_name = _extract_bundle_name(subject_obj, payload_obj)
    if bundle_name:
        attributes["bundle_name"] = bundle_name
    pid_val = subject_obj.get("pid")
    # pid -1 is the probe's unknown-process sentinel and must not become a correlation key.
    if isinstance(pid_val, int) and not isinstance(pid_val, bool) and pid_val >= 0:
        attributes["pid"] = pid_val
    boot_id = normalized_boot_id(raw_msg.get("bootId"))
    if boot_id:
        attributes["boot_id"] = boot_id
    captured = anchor(raw_msg.get("eventClock"))
    if captured:
        (
            attributes["capture_wall_ms"],
            attributes["capture_mono_ms"],
            attributes["clock_segment"],
        ) = captured
    observer = raw_msg.get("processObserverId")
    if isinstance(observer, str) and re.fullmatch(r"[0-9]{1,10}-[0-9]{1,20}", observer):
        attributes["process_observer_id"] = observer
    for wire_key, key in (("startTicks", "process_start_ticks"), ("execGen", "process_exec_generation"),
                          ("parentStartTicks", "parent_start_ticks")):
        value = subject_obj.get(wire_key)
        if _bounded_int(value, 1, 2**63 - 1):
            attributes[key] = value
    if source_event_name == "PROC_EXEC" and withdrawn(raw_msg):
        attributes["subject_observation"] = "unattributed"
    elif payload_obj.get("subjectObservation") == "fd_candidate":
        attributes["subject_observation"] = "fd_candidate"
    elif source_layer in {"KERNEL_NETLINK", "KERNEL_AUDIT"} and _bounded_int(pid_val, 1, 2**31 - 1):
        attributes["subject_observation"] = "kernel_event"
    elif source_layer == "KERNEL_PROCFS" and _bounded_int(pid_val, 1, 2**31 - 1):
        attributes["subject_observation"] = "proc_snapshot"
    elif source_layer == "KERNEL_INOTIFY":
        attributes["subject_observation"] = "unattributed"
    if rejected_writer:
        attributes["subject_observation"] = "unattributed"
        attribution = payload_obj["writerAttribution"]
        if attribution in (
            "multiple_candidates", "generation_conflict", "version_mismatch", "object_unavailable",
            "not_observed", "observed_after_event", "observation_expired",
        ):
            attributes["writer_attribution"] = attribution
    elif writer_report:
        attributes.update(
            writer_attribution="writable_fd_version", writer_age_ms=payload_obj["writerAgeMs"]
        )
    apply_writer_audit(raw_msg, attributes, payload_obj, raw_subject, valid_fd)
    if attributes.get("writer_audit_state") in ("invalid", "pending"):
        # 未决回执不能留下以后可能被竞争证据推翻的主体。
        subject_obj = {}
        pid_val = None
        for key in ("pid", "bundle_name", "process_start_ticks", "process_exec_generation",
                    "parent_start_ticks", "writer_age_ms"):
            attributes.pop(key, None)
        attributes.update(subject_observation="unattributed", writer_attribution="unverified")
    if not rejected_writer and payload_obj.get("processIdentityTiming") == "live_lookup":
        attributes["process_identity_timing"] = "live_lookup"
    for subj_src, subj_dst in (
        ("ppid", "ppid"),
        ("uid", "uid"),
        ("gid", "gid"),
        ("tokenId", "token_id"),
        ("tracerPid", "tracer_pid"),
        ("comm", "comm"),
        ("exePath", "exe_path"),
        ("cmdline", "cmdline"),
    ):
        val = subject_obj.get(subj_src)
        if val is not None and val != "" and not (
            subj_src in {"ppid", "uid", "gid"} and isinstance(val, int) and val < 0
        ):
            attributes[subj_dst] = val

    is_user_session = (source_layer, source_domain) in _USER_SESSION_SOURCES
    is_signature_sample = (source_layer, source_domain, source_event_name) == _SIGNATURE_SAMPLE_SOURCE
    is_exec = category == "A1_PROCESS" and source_event_name == "PROC_EXEC"
    is_fork = category == "A1_PROCESS" and source_event_name == "PROC_FORK"
    is_package = category == "A8_HAP_PERM" and (source_layer, source_domain) == ("CES", "CES_PACKAGE")
    # Known keys win. Unmapped scalar HiSysEvent fields are kept without overwriting them.
    # 结构化明细只在已脱敏来源中保存一份，不展开成任意属性或新案件。
    if "telemetryParts" in payload_obj:
        details = expand_telemetry(raw_msg)
        if details:
            attributes.update(
                telemetry_class=payload_obj["telemetryClass"],
                telemetry_records=len(details),
                telemetry_first_ms=details[0]["timestampMs"],
                telemetry_last_ms=details[-1]["timestampMs"],
            )
        else:
            attributes["telemetry_invalid"] = True
    for p_key, p_val in payload_obj.items():
        if p_val is None or p_key in META or p_key in {
            "telemetry_class", "telemetry_records", "telemetry_first_ms", "telemetry_last_ms",
            "telemetry_invalid",
        }:
            continue
        if is_user_session and p_key in _USER_SESSION_FIELDS:
            if _valid_user_session_value(p_key, p_val):
                attributes[_USER_SESSION_FIELDS[p_key]] = p_val
            continue
        if is_user_session and p_key in _NORMALIZED_USER_SESSION_FIELDS:
            continue
        if p_key in _EXEC_EVIDENCE_FIELDS:
            mapped = _EXEC_EVIDENCE_FIELDS[p_key]
            if p_key == "sourceEventId":
                if is_signature_sample and isinstance(p_val, str) and 0 < len(p_val) <= 128:
                    attributes[mapped] = p_val
            elif ((p_key == "commandLineSignal" and is_exec)
                  or (p_key == "executableIntegrity" and (is_exec or is_signature_sample))
                  or (p_key == "hapSignature" and (is_exec or is_fork or is_package or is_signature_sample))):
                projected = _exec_evidence(p_key, p_val)
                if projected is not None:
                    attributes[mapped] = projected
            continue
        if p_key in _NORMALIZED_EXEC_EVIDENCE_FIELDS or p_key in {
            # 业务会话、启动实例和进程身份不能由任意业务载荷赋值。
            "account_session_id", "binding_key", "audit_issuer", "pid", "uid",
            "command_candidate", "command_generation", "reported_probe_severity",
            "ransomware_batch", "rename_paired", "inotifyMoveId", "inotify_move_id",
            "attribute_verified", "clock_reason", "clock_at_receive", "capture_wall_ms",
            "capture_mono_ms", "clock_segment", "stage_reason",
            "signature_evidence", "current_exec_version", "exec_revision",
            "subjectObservation", "subject_observation", "boot_id",
            "writer_attribution", "writer_age_ms", "writerAudit", "writerSourceEventId",
            "writer_audit_state", "writer_source_event_id", "writer_open_age_ms",
            "writer_fd_result",
            "writer_audit_serial", "writer_audit_operation",
            "process_start_ticks", "process_exec_generation", "process_observer_id",
            "processIdentityTiming", "process_identity_timing", "parent_start_ticks",
        }:
            continue
        mapped_key = _KNOWN_PAYLOAD_KEY_MAP.get(p_key)
        if mapped_key is not None:
            if mapped_key not in attributes:
                attributes[mapped_key] = p_val
            continue
        stored = p_val
        if isinstance(p_val, (dict, list)):
            stored = json.dumps(p_val, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
        elif not isinstance(p_val, (str, int, float, bool)):
            continue
        if p_key not in attributes:
            attributes[p_key] = stored
        extra_key = f"payload_{p_key}"
        if extra_key not in attributes:
            attributes[extra_key] = stored

    if (category, source_layer, source_domain, source_event_name) == (
        "A2_FILE", "RANSOMWARE_RULE", "FS", "RANSOMWARE_ACTIVITY"
    ):
        from app.adapters.ohos_probe.ransomware import board_key

        attributes["ransomware_batch"] = board_key(raw_msg, boot_id)
    if encoded_only and not detection_obj.get("lossyFields"):
        candidate = command_display.display_candidate(attributes, subject_obj, payload_obj)
        if candidate:
            attributes["command_candidate"] = candidate
            attributes["command_generation"] = "/".join(
                str(subject_obj[key]) for key in ("pid", "startTicks", "execGen")
            )
    if source_event_name == "FILE_ATTRIB":
        # 只有原始 inotify 属性观察能解释版本变化。禁止占位路径或载荷自报证明。
        path = payload_obj.get("filePath")
        attributes["attribute_verified"] = (
            category == "A2_FILE" and source_layer == "KERNEL_INOTIFY"
            and source_domain == "FS" and payload_obj.get("isDir") is False
            and _bounded_int(payload_obj.get("rawMask"), 4, 4)
            and _bounded_int(payload_obj.get("fileMode"), 0, 0o7777)
            and isinstance(path, str) and path.startswith("/data/local/tmp/")
            and payload_obj.get("file_path", path) == path
            and not any(x in ("", ".", "..") for x in path.split("/")[1:])
            and all(
                isinstance(detection_obj.get(flag, []), list)
                and all(isinstance(x, str) and x.split(".")[-1] != "filePath"
                        for x in detection_obj.get(flag, []))
                for flag in ("sanitizedFields", "lossyFields")
            )
        )
    if source_event_name == "FILE_MOVED_TO":
        move_id = _inotify_move_id(source_obj, category, payload_obj, detection_obj, wire_cookie)
        attributes["rename_paired"] = move_id is not None
        if move_id is not None:
            attributes["inotify_move_id"] = move_id
    attributes["probe_policy_evidence"] = probe_policy_evidence(
        attributes, payload_obj, subject_obj, ts_ms,
    )
    entities = _build_entities(
        device_id=device_id,
        os_version=os_version,
        subject=subject_obj,
        payload=payload_obj,
        ioc_matched=ioc_matched,
    )
    if entities.processes and boot_id:
        process = entities.processes[0]
        identity = _process_identity(attributes, pid_val)
        if identity is not None:
            boot, pid, ticks = identity
            process.entity_id = f"process:{device_id}:{boot}:{pid}:{ticks}"
        else:
            process.entity_id = f"process-observation:{device_id}:{event_id}"

    from app.core.probe_access import probe_access_policy

    scope = probe_access_policy()
    source_ref = SourceReference(
        source_kind=SourceObjectKind.ALERT,
        source_product="ohos_edr_probe",
        source_tenant_id=scope.tenant_id if scope else "ohos",
        connector_id=device_id,
        source_object_id=root,
        ingested_at=now,
        schema_version=schema_version,
    )

    description_parts = [f"Device {device_id} reported {title}."]
    if ioc_detail:
        label = "IOC" if ioc_matched else "Rule"
        description_parts.append(f"{label} detail: {ioc_detail}.")
    if bundle_name:
        description_parts.append(f"Bundle: {bundle_name}.")
    if isinstance(attributes.get("file_path"), str) and attributes["file_path"]:
        description_parts.append(f"File: {attributes['file_path']}.")
    if isinstance(attributes.get("remote_ip"), str) and attributes["remote_ip"]:
        description_parts.append(f"Remote IP: {attributes['remote_ip']}.")

    # High/Critical or IOC-matched events require disposal verification via COMMAND_RECEIPT
    disposition_policy = (
        DispositionPolicy.REQUIRED
        if (auto_investigate or severity in {Severity.HIGH, Severity.CRITICAL} or ioc_matched)
        else DispositionPolicy.NOT_REQUIRED
    )

    security_event = SecurityEvent(
        event_id=event_id,
        event_type=EventType(category),
        title=title,
        description=" ".join(description_parts),
        severity=severity,
        creation_source_ref=source_ref,
        disposition_policy=disposition_policy,
        entities=entities,
        attributes=attributes,
        occurred_at=occurred_at,
        created_at=now,
        updated_at=now,
    )

    return TranslatedProbeEvent(
        accepted=True,
        timeline_only=False,
        idempotency_key=idempotency_key,
        device_id=device_id,
        event_id=event_id,
        auto_investigate=auto_investigate,
        event=security_event,
        source_reference=source_ref,
        normalized_attributes=attributes,
        raw_payload=dict(raw_msg),
    )


def build_source_alert(translated: TranslatedProbeEvent) -> SourceAlert:
    """Build a SourceAlert the existing ingester accepts (extra=forbid)."""
    if translated.event is None or translated.source_reference is None:
        raise ValueError("translated event is not ingestible")
    event = translated.event
    reference = translated.source_reference.model_copy(
        update={"source_updated_at": event.occurred_at}
    )
    remote_ip = translated.normalized_attributes.get("remote_ip") or translated.normalized_attributes.get(
        "peer_ip"
    )
    source_ip = remote_ip.strip() if isinstance(remote_ip, str) and remote_ip.strip() else None
    attrs = translated.normalized_attributes
    normalized: dict[str, Any] = {
        "event_type": event.event_type.value,
        "severity": event.severity.value,
        "probe_severity": attrs.get("probe_severity") or event.severity.value,
        "title": event.title,
        "description": event.description,
        "hostname": translated.device_id,
        "attributes": dict(attrs),
        "ioc_matched": bool(attrs.get("ioc_matched") is True),
        "rule_matched": attrs.get("rule_matched") is True,
        "rule_id": attrs.get("rule_id") or "",
        "match_kind": attrs.get("match_kind") or "none",
        "priority_delivery": attrs.get("priority_delivery") is True,
        "ioc_rule_id": attrs.get("ioc_rule_id") or "",
        "chain_rule_id": attrs.get("chain_rule_id") or "",
        "source_event_name": attrs.get("source_event_name") or "",
        "window_agg_count": attrs.get("window_agg_count") or 1,
        "agg_key": attrs.get("agg_key") or attrs.get("aggKey") or "",
        "auto_investigate": bool(attrs.get("auto_investigate") is True),
        "audit_only": bool(attrs.get("audit_only") is True),
        "explicit_alert": attrs.get("explicit_alert") is True,
        "probe_policy_evidence": attrs["probe_policy_evidence"],
    }
    if attrs.get("clock_at_receive"):
        normalized["clock_at_receive"] = attrs["clock_at_receive"]
    if attrs.get("telemetry_records"):
        # 只由已验证的结构化成员生成。看板时间切片无需扫描原始载荷。
        normalized["telemetry_last_ms"] = attrs["telemetry_last_ms"]
        normalized["telemetry_windows"] = [
            [part["timestampMs"], part["windowAggCount"]]
            for part in translated.raw_payload["payload"]["telemetryParts"]
        ]
    if "execRevision" in translated.raw_payload:
        normalized["exec_revision"] = translated.raw_payload["execRevision"]["number"]
    for key in ("command_candidate", "command_generation", "reported_probe_severity"):
        if attrs.get(key):
            normalized[key] = attrs[key]
    if attrs.get("ransomware_batch"):
        normalized["ransomware_batch"] = attrs["ransomware_batch"]
    if (attrs.get("source_layer"), attrs.get("source_domain")) in _USER_SESSION_SOURCES:
        for field in _USER_SESSION_FIELDS.values():
            if field in attrs:
                normalized[field] = attrs[field]
    for field in _NORMALIZED_EXEC_EVIDENCE_FIELDS:
        if field in attrs:
            normalized[field] = attrs[field]
    if event.entities.processes:
        proc = event.entities.processes[0]
        if proc.name:
            normalized["process_name"] = proc.name
        if proc.pid is not None:
            normalized["pid"] = proc.pid
        if proc.command_line:
            normalized["cmdline"] = proc.command_line
        bundle = (proc.attributes or {}).get("bundle_name")
        if bundle:
            normalized["bundle_name"] = bundle
    if event.entities.files and event.entities.files[0].path:
        normalized["path"] = event.entities.files[0].path
    permission = attrs.get("permission_name")
    if isinstance(permission, str) and permission in (
        "ohos.permission.CAMERA", "ohos.permission.MICROPHONE"
    ):
        normalized["sensor"] = permission.rsplit(".", 1)[1]
    path = normalized.get("path")
    if isinstance(path, str) and path.startswith("/") and not set(path.split("/")[1:]) & {
        "", ".", ".."
    }:
        parent = path.rpartition("/")[0]
        if parent:
            normalized["watch_directory"] = parent
        # 只认探针协议允许的 inbox 对象，不能将一般业务路径转成隔离命令。
        payload = translated.raw_payload.get("payload")
        if isinstance(payload, dict) and "stagingId" in payload:
            from app.adapters.ohos_probe.command import (
                ProbeCommandValidationError,
                validate_and_normalize_operation,
            )

            staged = {
                "path": path,
                "stagingId": payload["stagingId"],
                "sha256": payload.get("sha256"),
            }
            try:
                checked = validate_and_normalize_operation("QUARANTINE_FILE", staged)
            except ProbeCommandValidationError:
                pass
            else:
                normalized["staged_object"] = checked["params"]
    if source_ip:
        normalized["dst_ip"] = source_ip
    if event.entities.domains and event.entities.domains[0].fqdn:
        normalized["domain"] = event.entities.domains[0].fqdn
    apply_probe_semantics(normalized)
    return SourceAlert(
        reference=reference,
        raw_payload=dict(translated.raw_payload),
        normalized=normalized,
        source_ip=source_ip,
    )


def extract_correlation_keys(
    event: SecurityEvent | dict[str, Any],
) -> tuple[str, datetime | None, dict[str, Any]]:
    """Return ``(device_id, occurred_at, match_keys)`` for an event."""
    if isinstance(event, SecurityEvent):
        attrs = event.attributes or {}
        device_id = str(
            attrs.get("device_id")
            or (event.creation_source_ref.connector_id if event.creation_source_ref else "")
            or ""
        )
        occurred_at = event.occurred_at
        pid = attrs.get("pid")
        if pid is None and event.entities.processes:
            pid = event.entities.processes[0].pid
        bundle_name = attrs.get("bundle_name")
        if not bundle_name and event.entities.processes:
            bundle_name = event.entities.processes[0].attributes.get("bundle_name")
        comm = attrs.get("comm")
        # 探针实体展示名会回退到包名、路径或 pid-N，不是独立的 comm 观测。
        if not comm and "source_layer" not in attrs and event.entities.processes:
            comm = event.entities.processes[0].name
        exe_path = attrs.get("exe_path")
        if not exe_path and event.entities.processes:
            exe_path = event.entities.processes[0].attributes.get("exe_path")
        file_path = attrs.get("file_path")
        if not file_path and event.entities.files:
            file_path = event.entities.files[0].path
        remote_ip = attrs.get("remote_ip") or attrs.get("peer_ip")
        if not remote_ip and event.entities.ips:
            remote_ip = event.entities.ips[0].address
    else:
        attrs = event.get("attributes") or event
        device_id = str(
            attrs.get("device_id") or event.get("device_id") or event.get("connector_id") or ""
        )
        occurred_at = event.get("occurred_at")
        pid = attrs.get("pid")
        bundle_name = attrs.get("bundle_name")
        comm = attrs.get("comm")
        exe_path = attrs.get("exe_path")
        file_path = attrs.get("file_path")
        remote_ip = attrs.get("remote_ip") or attrs.get("peer_ip")

    keys: dict[str, Any] = {}
    boot_id = normalized_boot_id(attrs.get("boot_id"))
    if boot_id:
        keys["boot_id"] = boot_id
    identity = _process_identity(attrs, pid)
    if identity is not None:
        keys["process_instance"] = identity
        observer = attrs.get("process_observer_id")
        generation = attrs.get("process_exec_generation")
        if (
            isinstance(observer, str)
            and re.fullmatch(r"[0-9]{1,10}-[0-9]{1,20}", observer)
            and _bounded_int(generation, 1, 2**63 - 1)
        ):
            keys["process_exec"] = (*identity, observer, generation)
        # 未映射的 payload.ppid 可能出现在扁平属性中；不能与主体刻度拼出父进程。
        raw = attrs.get("raw_alert_snapshot")
        subject = raw.get("subject") if isinstance(raw, dict) else None
        ppid = subject.get("ppid") if isinstance(subject, dict) else attrs.get("ppid")
        parent_ticks = attrs.get("parent_start_ticks")
        # 父子可能在同一 tick 启动，但不能自指，父进程也不能更晚启动。
        if (
            _bounded_int(ppid, 1, 2**31 - 1)
            and ppid != pid
            and _bounded_int(parent_ticks, 1, identity[2])
        ):
            keys["parent_process"] = (boot_id, ppid, parent_ticks)
    for key, value in (
        ("comm", comm),
        ("exe_path", exe_path),
        # 被调包可作为弱上下文参与匹配，不能充当发起进程的应用身份。
        ("bundle_name", bundle_name or attrs.get("to_call_pkg")),
        ("file_path", file_path),
        ("remote_ip", remote_ip),
    ):
        if not isinstance(value, str):
            continue
        value = value.strip()
        if value.lower() in {"", "-", "unknown", "null", "n/a", "<unknown>"} or REDACTED in value:
            continue
        if key == "comm" and value == f"pid-{pid}":
            continue
        if key == "remote_ip" and value in {"0.0.0.0", "::"}:
            continue
        keys[key] = value
    return device_id, occurred_at, keys


# Probe WindowAggregator collapses one burst for 10 seconds. Device correlation
# is a different clock: 60 of those windows, so later events on the same device
# still link. Both values are timedeltas; callers do not pass a bare "10".
PROBE_AGGREGATION_WINDOW = timedelta(seconds=10)
SAME_DEVICE_CORRELATION_WINDOW = PROBE_AGGREGATION_WINDOW * 60


def _correlation_tenant(event: SecurityEvent | dict[str, Any]) -> str | None:
    if isinstance(event, SecurityEvent):
        ref = event.creation_source_ref
        return ref.source_tenant_id if ref else None
    ref = event.get("creation_source_ref")
    if isinstance(ref, dict) and ref.get("source_tenant_id"):
        return ref["source_tenant_id"]
    return event.get("source_tenant_id") or (event.get("attributes") or {}).get("source_tenant_id")


def correlate_device_events(
    target_event: SecurityEvent | dict[str, Any],
    candidates: list[SecurityEvent | dict[str, Any]],
    *,
    window: timedelta | None = None,
    max_items: int = 20,
) -> list[tuple[SecurityEvent | dict[str, Any], list[str]]]:
    """Correlate events from the same device within ``window``.

    Default is ``SAME_DEVICE_CORRELATION_WINDOW`` (10 minutes). That is wider
    than ``PROBE_AGGREGATION_WINDOW`` (10 seconds) on purpose.

    Process matches require boot, PID and start ticks. Exec matches also require
    an observer and generation. Other shared attributes are context.
    Excludes the target event itself. Returns ``[(candidate, matched_dimensions), ...]``.
    """
    target_id = (
        target_event.event_id
        if isinstance(target_event, SecurityEvent)
        else str(target_event.get("event_id") or "")
    )
    target_device, target_time, target_keys = extract_correlation_keys(target_event)
    target_tenant = _correlation_tenant(target_event)
    if not target_device or not target_keys:
        return []

    max_delta = window if window is not None else SAME_DEVICE_CORRELATION_WINDOW
    if target_time is None:
        return []
    t1 = target_time if target_time.tzinfo else target_time.replace(tzinfo=UTC)
    matched: list[tuple[SecurityEvent | dict[str, Any], list[str], timedelta, str]] = []

    for candidate in candidates:
        cand_id = (
            candidate.event_id
            if isinstance(candidate, SecurityEvent)
            else str(candidate.get("event_id") or "")
        )
        if cand_id and cand_id == target_id:
            continue

        cand_device, cand_time, cand_keys = extract_correlation_keys(candidate)
        if cand_device != target_device or not cand_keys:
            continue

        if cand_time is None or target_keys.get("boot_id") != cand_keys.get("boot_id"):
            continue
        if _correlation_tenant(candidate) != target_tenant:
            continue
        t2 = cand_time if cand_time.tzinfo else cand_time.replace(tzinfo=UTC)
        if abs(t1 - t2) > max_delta:
            continue

        dimensions = [
            dim
            for dim in (
                "process_exec",
                "process_instance",
                "comm",
                "exe_path",
                "bundle_name",
                "file_path",
                "remote_ip",
            )
            if dim in target_keys and dim in cand_keys and target_keys[dim] == cand_keys[dim]
        ]
        # 同一 tick 内互指的两条记录不能决定父子方向。
        above = "parent_process" in target_keys and target_keys["parent_process"] == cand_keys.get(
            "process_instance"
        )
        below = "parent_process" in cand_keys and cand_keys["parent_process"] == target_keys.get(
            "process_instance"
        )
        if above != below:
            dimensions.append("parent_process")
        if dimensions:
            matched.append((candidate, dimensions, abs(t1 - t2), cand_id))

    # 先按身份强度，再按与锚点的实际时间差；不能让窗口末尾的突发事件挤掉近邻。
    matched.sort(
        key=lambda item: (
            "process_exec" not in item[1],
            "process_instance" not in item[1],
            "parent_process" not in item[1],
            item[2],
            item[3],
        )
    )
    return [(item[0], item[1]) for item in matched[:max_items]]
