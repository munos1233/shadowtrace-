"""参数通知的公共读取投影。只重建已知语义，保留数据库中原始证据和原判。"""

from __future__ import annotations

import re
from typing import Any

PARAMETER = "PERSIST_PARAM_MODIFIED"

TITLE = "parameter change"
DESCRIPTION = "系统参数变化通知，实际操作主体未知。"
_DIGEST = re.compile(r"A5:PARAM:[a-f0-9]{64}")
_FIELDS = {
    "paramKey": "parameter_key",
    "paramBatch": "parameter_batch",
    "paramBatchStartMs": "parameter_batch_start_ms",
    "paramSequence": "parameter_sequence",
    "paramCandidatePid": "parameter_candidate_pid",
    "paramObserverPid": "parameter_observer_pid",
    "paramRisk": "parameter_risk",
    "paramPreviousRisk": "previous_parameter_risk",
    "paramTransition": "parameter_transition",
}


def _mapping(value: object) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _marked(row: dict[str, Any]) -> bool:
    return (
        row.get("source_event_name") == PARAMETER
        or _mapping(row.get("source")).get("eventName") == PARAMETER
        or row.get("action") == "parameter_change"
        or any(
            isinstance(row.get(k), str) and row[k].startswith("A5:PARAM:")
            for k in ("agg_key", "aggKey")
        )
    )


def is_parameter(value: object) -> bool:
    """兼容冻结事件、来源、行为观察、工作记忆及旧版仅有聚合键的记录。"""
    if not isinstance(value, dict):
        return False
    raw = _mapping(value.get("raw_alert_snapshot"))
    for row in (value, raw, _mapping(raw.get("normalized")), _mapping(value.get("normalized"))):
        attrs = _mapping(row.get("attributes"))
        if _marked(row) or _marked(attrs) or _marked(_mapping(attrs.get("raw_alert_snapshot"))):
            return True
    return False


def parameter_fields(value: dict[str, Any]) -> dict[str, Any]:
    """不递归复制任意原文。观察者、候选与主体始终分开，旧规则不能授予处置权限。"""
    attrs = _mapping(value.get("attributes"))
    frame = _mapping(attrs.get("raw_alert_snapshot")) or value
    payload = _mapping(frame.get("payload"))
    data = {
        wire: payload.get(wire, attrs.get(wire, value.get(field)))
        for wire, field in _FIELDS.items()
    }
    subject = _mapping(frame.get("subject")) or attrs or value
    _ = subject
    clean = {key: item for key, item in data.items() if item not in (None, "")}
    result = {
        "source_event_name": PARAMETER,
        "action": "parameter_change",
        "category": "persistence",
        "parameter_observer": "SYSPARA_WATCHER",
        "parameter_actor": "unknown",
        "probe_policy_evidence": {
            "complete": False,
            "independent_process": False,
            "reason": "weak_attribution",
        },
    }
    for key in (
        "hostname",
        "device_id",
        "boot_id",
        "process_observer_id",
        "schema_version",
        "source_domain",
        "source_layer",
        "event_type",
        "alert_type",
        "severity",
        "probe_severity",
        "reported_probe_severity",
        "semantic_confidence",
        "ioc_rule_id",
        "chain_rule_id",
    ):
        item = value.get(key, attrs.get(key))
        if isinstance(item, str) and re.fullmatch(r"[\w.:@/-]{1,256}", item):
            result[key] = item
    for key in ("risk_score", "window_agg_count", "reported_match_confidence"):
        if type(value.get(key)) is int:
            result[key] = value[key]
    for key in ("audit_only", "explicit_alert", "ioc_matched", "auto_investigate"):
        if type(value.get(key)) is bool:
            result[key] = value[key]
    agg = value.get("agg_key", value.get("aggKey"))
    if isinstance(agg, str) and _DIGEST.fullmatch(agg):
        result["agg_key"] = agg
    for wire, field in _FIELDS.items():
        if wire in clean:
            result[field] = clean[wire]
    result.setdefault("semantic_confidence", "reported" if clean.get("paramKey") else "unknown")
    if "title" in value:
        result["title"] = TITLE
    if "description" in value:
        result["description"] = DESCRIPTION
    result["attributes"] = {
        **clean,
        "source_event_name": PARAMETER,
        **{
            k: result[k]
            for k in (
                "device_id",
                "boot_id",
                "process_observer_id",
                "source_layer",
                "source_domain",
                "schema_version",
            )
            if k in result
        },
    }
    return result


def safe_fields(value: dict[str, Any]) -> dict[str, Any]:
    return parameter_fields(value) if is_parameter(value) else value


def safe_snapshot(value: dict[str, Any]) -> dict[str, Any]:
    if not is_parameter(value):
        return value
    # 工作记忆可能同时携带旧的顶层 normalized 和冻结副本，二者不能互相绕过。
    result: dict[str, Any] = {
        k: value[k]
        for k in (
            "creation_source_ref",
            "source_reference_snapshots",
            "severity",
            "alert_type",
            "event_type",
        )
        if k in value
    }
    norm = _mapping(value.get("normalized")) or _mapping(
        _mapping(value.get("raw_alert_snapshot")).get("normalized")
    )
    result["normalized"] = parameter_fields(norm or value)
    if "raw_alert_snapshot" in value:
        result["raw_alert_snapshot"] = {"normalized": result["normalized"]}
    if "title" in value:
        result["title"] = TITLE
    if "description" in value:
        result["description"] = DESCRIPTION
    return result


def safe_context(value: dict[str, Any]) -> dict[str, Any]:
    if isinstance(value, dict) and is_parameter(value.get("source_snapshot")):
        result = {**value, "source_snapshot": safe_snapshot(value["source_snapshot"])}
        if isinstance(result.get("event"), dict):
            result["event"] = {**result["event"], "title": TITLE}
        return result
    return value


def safe_derived(value: Any, frozen: Any) -> Any:
    """清除旧报告、解释和工作记忆中的原文副本，不就地改动历史对象。"""
    if not is_parameter(frozen):
        return value
    norm = _mapping(frozen.get("normalized"))
    attrs = _mapping(norm.get("attributes"))
    raw = _mapping(attrs.get("raw_alert_snapshot"))
    literals = set()
    for row in (frozen, norm, attrs, raw, _mapping(raw.get("payload"))):
        for key in ("agg_key", "aggKey"):
            token = row.get(key)
            if isinstance(token, str) and token.startswith("A5:PARAM:") and "=" in token:
                literals.add(token.partition("=")[2])
        for key in ("paramValue", "parameter_value", "param_value"):
            text = row.get(key)
            if isinstance(text, str):
                literals.add(text)
    literals.discard("")

    def project(item: Any, depth: int) -> Any:
        if depth > 24:
            return None
        if isinstance(item, str):
            if (
                "A5:PARAM:" in item
                or "paramValue" in item
                or "param_service" in item
                or "param_watcher" in item
            ):
                return "[已隐藏参数原文]"
            for token in literals:
                if token in item:
                    item = item.replace(token, "[已脱敏]")
            return item
        if isinstance(item, list):
            return [project(child, depth + 1) for child in item]
        if isinstance(item, dict):
            if is_parameter(item):
                return safe_snapshot(item) if "normalized" in item else parameter_fields(item)
            return {
                k: project(v, depth + 1)
                for k, v in item.items()
                if k not in {"paramValue", "param_value", "parameter_value", "aggKey", "agg_key"}
            }
        return item

    return project(value, 0)
