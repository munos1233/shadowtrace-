"""从已验证的探针字段投影研判依据与应用身份。"""

import re
from typing import Any

from app.adapters.ohos_probe.file_writer import CANDIDATES

from .execution_evidence import execution_denial

# 与 OpenHarmony BMS 的 BASE_USER_RANGE 一致。
_UID_USER_RANGE = 200_000
_HAP_CACHE_MS = 300_000
_CANARY_REASONS = {"canary_changed", "inotify_change", "metadata_changed"}


def probe_policy_evidence(
    attrs: dict[str, Any],
    payload: dict[str, Any],
    subject: dict[str, Any],
    timestamp_ms: Any,
) -> dict[str, Any]:
    layer, name = attrs["source_layer"], attrs["source_event_name"]
    observation = attrs.get("subject_observation")
    pid, uid = attrs.get("pid"), subject.get("uid")
    has_clock = bool(attrs.get("boot_id")) and not attrs.get("timestamp_missing")
    # P0-01/P1-01：拒权/失败 exec 只留企图证据，不得作为可操作进程归因。
    # 通用 attemptOnly（模块加载/卸载失败、内存读写失败等）与 success=False 同样视为企图，
    # 不限于 execAttemptOnly，避免失败的持久化/内存操作被当作已完成的可操作事实。
    audit_exec = payload.get("auditExec")
    denial = execution_denial(payload, subject if name == "PROC_EXEC" else None)
    attempt_only = denial == "exec_attempt_only"
    # 缓存可补全展示字段，但不提供第二份证明。独立比对采集锚点、实时样本和原始审计。
    ticks = attrs.get("process_start_ticks")
    exe = subject.get("exePath")
    independent = (
        name == "PROC_EXEC"
        and observation == "kernel_event"
        and payload.get("procObservationSource") == "live_proc"
        and all(
            payload.get(k) is True
            for k in ("kernel_saw_exec", "proc_snapshot_matched", "exe_identity_matched")
        )
        and isinstance(audit_exec, dict)
        and audit_exec.get("success") is True
        and type(uid) is int
        and 0 <= uid < 2**31
        and type(audit_exec.get("uid")) is int
        and type(payload.get("enricherObservedUid")) is int
        and uid == audit_exec["uid"] == payload["enricherObservedUid"]
        and type(ticks) is int
        and ticks > 0
        and all(
            type(payload.get(k)) is int and payload[k] == ticks
            for k in ("collectStartTicks", "enricherObservedStartTicks")
        )
        and isinstance(exe, str)
        and exe.startswith("/")
        and len(exe) <= 512
        and exe == audit_exec.get("exePath") == payload.get("enricherObservedExe")
    )
    identity_conflict = denial == "identity_conflict"
    direct = (
        has_clock
        and observation == "kernel_event"
        and attrs.get("process_identity_timing") != "live_lookup"
        and type(pid) is int
        and 1 <= pid < 2**31
        and bool(attrs.get("process_start_ticks"))
        and not attempt_only
        and not identity_conflict
        and (
            name != "PROC_EXEC"
            or (
                independent
                and bool(attrs.get("process_observer_id") and attrs.get("process_exec_generation"))
            )
        )
    )
    bundle = subject.get("bundleName")
    signature = attrs.get("hap_signature")
    evidence: dict[str, Any] = {
        "attribution": "direct_process" if direct else "weak",
        "complete": False,
        "independent_process": direct and independent,
        "reason": "insufficient_evidence",
    }
    # P0-01：三个独立事实各自落字段，不互相冒充。
    for fact in ("kernel_saw_exec", "proc_snapshot_matched", "exe_identity_matched"):
        if isinstance(payload.get(fact), bool):
            evidence[fact] = payload[fact]
    if attempt_only:
        evidence["reason"] = "exec_attempt_only"
    elif identity_conflict:
        evidence["reason"] = "identity_conflict"
    elif name == "PROC_EXEC" and not independent:
        evidence["reason"] = "weak_attribution"
    if direct and independent:
        evidence["process"] = {
            "pid": pid,
            "uid": uid,
            "exePath": subject["exePath"][:512],
            "startTicks": attrs["process_start_ticks"],
            "bootId": attrs["boot_id"],
            "processObserverId": attrs.get("process_observer_id"),
            "execGen": attrs.get("process_exec_generation"),
        }
    if (
        direct
        and independent
        and type(uid) is int
        and _UID_USER_RANGE <= uid < 2**31
        and isinstance(bundle, str)
        and isinstance(signature, dict)
        and signature.get("bundle_name") == bundle
        and signature.get("certificate_status") in {"digest_confirmed", "fingerprint_only"}
        and type(timestamp_ms) is int
        and abs(signature["sampled_at_ms"] - timestamp_ms) <= _HAP_CACHE_MS
    ):
        if (
            re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_]+)+", bundle)
            and len(bundle) <= 128
        ):
            user = uid // _UID_USER_RANGE
            reported_user = payload.get("userId")
            if reported_user is None or (type(reported_user) is int and reported_user == user):
                evidence["application"] = {
                    "bundle_name": bundle,
                    "user_id": user,
                    "uid": uid,
                    "boot_id": attrs["boot_id"],
                }
                token = subject.get("tokenId")
                if type(token) is int and 0 < token < 2**32:
                    evidence["application"]["token_id"] = token
                if signature.get("app_id"):
                    evidence["application"]["app_id"] = signature["app_id"]

    if name == "PROC_EXEC" and denial:
        return evidence
    if layer == "RANSOMWARE_RULE":
        path = payload.get("filePath")
        reason = payload.get("reason")
        if (
            has_clock
            and name == "RANSOMWARE_CANARY_TAMPERED"
            and attrs["ioc_rule_id"] == "ransomware_canary"
            and isinstance(path, str)
            and path.startswith("/")
            and len(path) <= 4096
            and isinstance(reason, str)
            and reason in _CANARY_REASONS
        ):
            evidence.update(attribution="direct_file", complete=True, reason="canary_observed")
        else:
            evidence["reason"] = "aggregate_without_attribution"
    elif layer == "CES" and attrs["source_domain"] == "CES_PACKAGE":
        evidence["reason"] = "package_lifecycle_only"
    elif attrs["ioc_rule_id"] == "builtin.exec.encoded_argument":
        evidence["reason"] = "encoded_argument_only"
    elif observation in CANDIDATES or attrs.get("process_identity_timing") == "live_lookup":
        evidence["reason"] = "weak_attribution"
    elif direct:
        sha256 = payload.get("sha256")
        hash_match = (
            isinstance(sha256, str)
            and re.fullmatch(r"[0-9a-f]{64}", sha256)
            and attrs["ioc_detail"] == f"Matched sha256={sha256}"
            and isinstance(subject.get("exePath"), str)
            and subject["exePath"].startswith("/")
            and name == "PROC_EXEC"
        )
        if (attrs["ioc_matched"] or attrs.get("rule_matched")) and not hash_match:
            evidence["reason"] = (
                "ioc_without_verified_identity"
                if attrs["ioc_matched"]
                else "rule_without_verified_identity"
            )
        else:
            evidence.update(
                complete=True,
                reason="executable_hash_match" if hash_match else "direct_kernel_observation",
            )
    return evidence
