"""执行事实的否定证据。缺少独立确认不能推导为失败，观察到执行也不授予处置权。"""

import json
from typing import Any

IDENTITY_FLAGS = ("kernel_saw_exec", "proc_snapshot_matched", "exe_identity_matched")
DENIALS = ("exec_attempt_only", "identity_conflict")


def _mapping(value):
    return value if isinstance(value, dict) else {}


def execution_denial(payload: Any, subject: Any = None) -> str:
    data = _mapping(payload)
    raw = data.get("auditExec")
    # 旧版属性投影会将嵌套审计对象存为 JSON 文本。只读短字段，不解析整条事件。
    if isinstance(raw, str) and len(raw) <= 4096:
        try:
            raw = json.loads(raw)
        except (ValueError, RecursionError):
            raw = None
    audit = _mapping(raw)
    if (
        data.get("execAttemptOnly") is True
        or data.get("attemptOnly") is True
        or data.get("success") is False
        or audit.get("success") is False
    ):
        return "exec_attempt_only"
    if data.get("identityConflict") is True or any(data.get(k) is False for k in IDENTITY_FLAGS):
        return "identity_conflict"
    # 仅比较确实存在的样本。缺失或哨兵数值不能作为反证。
    proc = _mapping(subject)
    for values, minimum in (
        ((proc.get("uid"), audit.get("uid"), data.get("enricherObservedUid")), 0),
        (
            (
                proc.get("startTicks"),
                data.get("collectStartTicks"),
                data.get("enricherObservedStartTicks"),
            ),
            1,
        ),
    ):
        if len({v for v in values if type(v) is int and v >= minimum}) > 1:
            return "identity_conflict"
    paths = (proc.get("exePath"), audit.get("exePath"), data.get("enricherObservedExe"))
    if len({v for v in paths if isinstance(v, str) and v.startswith("/")}) > 1:
        return "identity_conflict"
    return ""


def projection_denial(normalized: Any) -> str:
    """旧观察可能仅保留扁平字段、策略结论或快照。正向缓存不能覆盖任何一份反证。"""
    outer = _mapping(normalized)
    for attrs in (outer, _mapping(outer.get("attributes"))):
        frame = _mapping(attrs.get("raw_alert_snapshot"))
        evidence = _mapping(attrs.get("probe_policy_evidence"))
        subject = {
            "uid": attrs.get("uid"),
            "startTicks": attrs.get("process_start_ticks"),
            "exePath": attrs.get("exe_path"),
        }
        reason = (
            execution_denial(frame.get("payload"), frame.get("subject"))
            or execution_denial(attrs, subject)
            or execution_denial(evidence)
        )
        if reason:
            return reason
        if evidence.get("reason") in DENIALS:
            return evidence["reason"]
    return ""
