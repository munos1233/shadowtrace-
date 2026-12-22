"""Hard ``event_type`` post-filter for RAG ``attack_kb`` / ``history_case_kb`` (ISSUE-198).

OpenHarmony probe categories:
``A1_PROCESS``, ``A2_FILE``, ``A3_NETWORK``, ``A4_MEM_INJECT``, ``A5_PERSISTENCE``,
``A7_BASELINE``, ``A8_HAP_PERM``, ``A9_SYS_LOG``, ``B1_DSOFTBUS``.
"""

from __future__ import annotations

import re
from typing import Any

from app.models.enums import EventType

_HISTORY_HEADER_RE = re.compile(r"^#\s*历史案例[：:]\s*(.+?)\s*$", re.MULTILINE)
_ATTACK_LINE_RE = re.compile(
    r"^\s*-\s*\*\*适用事件类型\*\*[：:]\s*(.+?)\s*$",
    re.MULTILINE,
)

_HISTORY_THEME_TO_TYPES: dict[str, frozenset[str]] = {
    "进程执行": frozenset({EventType.A1_PROCESS.value}),
    "进程异常": frozenset({EventType.A1_PROCESS.value}),
    "临时目录执行": frozenset({EventType.A1_PROCESS.value, EventType.A2_FILE.value}),
    "落地再执行": frozenset({EventType.A1_PROCESS.value, EventType.A2_FILE.value}),
    "执行后外联": frozenset({EventType.A1_PROCESS.value, EventType.A3_NETWORK.value}),
    "文件写入": frozenset({EventType.A2_FILE.value}),
    "恶意进程": frozenset({EventType.A1_PROCESS.value}),
    "文件篡改": frozenset({EventType.A2_FILE.value}),
    "敏感文件": frozenset({EventType.A2_FILE.value}),
    "异常外联": frozenset({EventType.A3_NETWORK.value}),
    "网络外联": frozenset({EventType.A3_NETWORK.value}),
    "内存注入": frozenset({EventType.A4_MEM_INJECT.value}),
    "持久化": frozenset({EventType.A5_PERSISTENCE.value}),
    "应用安装": frozenset({EventType.A5_PERSISTENCE.value}),
    "安全基线": frozenset({EventType.A7_BASELINE.value}),
    "基线检查": frozenset({EventType.A7_BASELINE.value}),
    "敏感权限": frozenset({EventType.A8_HAP_PERM.value}),
    "相机麦克风": frozenset({EventType.A8_HAP_PERM.value}),
    "系统日志": frozenset({EventType.A9_SYS_LOG.value}),
    "软总线": frozenset({EventType.B1_DSOFTBUS.value}),
    "分布式软总线": frozenset({EventType.B1_DSOFTBUS.value}),
    # Legacy Chinese headings mapped cleanly to probe categories
    "数据外泄": frozenset({EventType.A3_NETWORK.value, EventType.A2_FILE.value}),
    "账号异常": frozenset({EventType.A9_SYS_LOG.value}),
    "主机失陷": frozenset({EventType.A1_PROCESS.value, EventType.A4_MEM_INJECT.value}),
    "内部威胁": frozenset({EventType.A2_FILE.value, EventType.A8_HAP_PERM.value}),
    "可疑域名": frozenset({EventType.A3_NETWORK.value}),
    "横向移动": frozenset({EventType.B1_DSOFTBUS.value, EventType.A3_NETWORK.value}),
}

_KNOWN_TYPE_VALUES: frozenset[str] = frozenset(item.value for item in EventType)

# Probe event and chain names are not categories. Retrieval still has to land on one.
_EVENT_NAME_TO_TYPES: dict[str, frozenset[str]] = {
    "PROC_EXEC": frozenset({EventType.A1_PROCESS.value}),
    "FILE_CREATE": frozenset({EventType.A2_FILE.value}),
    "FILE_WRITE": frozenset({EventType.A2_FILE.value}),
    "FILE_CLOSE_WRITE": frozenset({EventType.A2_FILE.value}),
    "CHAIN_TMP_EXEC": frozenset({EventType.A1_PROCESS.value, EventType.A2_FILE.value}),
    "CHAIN_EXEC_CONNECT": frozenset({EventType.A1_PROCESS.value, EventType.A3_NETWORK.value}),
}

_TYPED_KNOWLEDGE_BASES: frozenset[str] = frozenset(
    {"attack_kb", "history_case_kb", "fp_case_kb", "playbook_kb"}
)

_LEGACY_TO_PROBE_TYPES: dict[str, frozenset[str]] = {
    "malicious_process": frozenset({EventType.A1_PROCESS.value}),
    "host_compromise": frozenset({EventType.A1_PROCESS.value, EventType.A4_MEM_INJECT.value}),
    "data_exfiltration": frozenset({EventType.A3_NETWORK.value, EventType.A2_FILE.value}),
    "suspicious_domain": frozenset({EventType.A3_NETWORK.value}),
    "insider_threat": frozenset({EventType.A2_FILE.value, EventType.A8_HAP_PERM.value}),
    "account_anomaly": frozenset({EventType.A9_SYS_LOG.value}),
    "lateral_movement": frozenset({EventType.B1_DSOFTBUS.value}),
    "other": _KNOWN_TYPE_VALUES,
}


def normalize_event_type_value(event_type: EventType | str | None) -> str | None:
    """Return canonical probe category string, or ``None`` if unknown."""
    if event_type is None:
        return None
    if isinstance(event_type, EventType):
        return event_type.value
    raw = str(event_type).strip()
    if not raw:
        return None
    upper = raw.upper()
    if upper in _KNOWN_TYPE_VALUES:
        return upper
    named = _EVENT_NAME_TO_TYPES.get(upper)
    if named is not None and len(named) == 1:
        return next(iter(named))
    lower = raw.lower()
    mapped = _LEGACY_TO_PROBE_TYPES.get(lower)
    if mapped and len(mapped) == 1:
        return next(iter(mapped))
    return None


def _types_from_metadata_field(raw: Any) -> frozenset[str]:
    if isinstance(raw, str):
        items = [part.strip() for part in re.split(r"[,，/、\s]+", raw) if part.strip()]
    elif isinstance(raw, (list, tuple, set, frozenset)):
        items = [str(part).strip() for part in raw if str(part).strip()]
    else:
        return frozenset()
    resolved: set[str] = set()
    for item in items:
        resolved.update(_resolve_type_token(item))
    return frozenset(resolved)


def _resolve_type_token(token: str) -> frozenset[str]:
    upper = token.upper()
    if upper in _KNOWN_TYPE_VALUES:
        return frozenset({upper})
    named = _EVENT_NAME_TO_TYPES.get(upper)
    if named is not None:
        return named
    legacy = _LEGACY_TO_PROBE_TYPES.get(token.lower())
    if legacy is not None:
        return legacy
    return frozenset()


def infer_history_case_event_types(
    content: str,
    metadata: dict[str, Any] | None = None,
) -> frozenset[str]:
    """Extract canonical ``event_type`` value(s) for a ``history_case_kb`` document."""
    meta = metadata or {}
    from_meta = _types_from_metadata_field(
        meta.get("event_types") or meta.get("applicable_event_types") or meta.get("event_type")
    )
    if from_meta:
        return from_meta

    match = _HISTORY_HEADER_RE.search(content or "")
    if not match:
        return frozenset()
    header = match.group(1)
    theme = re.split(r"\s*[—\-–]\s*", header, maxsplit=1)[0].strip()
    if theme.upper() in _KNOWN_TYPE_VALUES:
        return frozenset({theme.upper()})
    named = _EVENT_NAME_TO_TYPES.get(theme.upper())
    if named is not None:
        return named
    if theme in _HISTORY_THEME_TO_TYPES:
        return _HISTORY_THEME_TO_TYPES[theme]
    for prefix, types in _HISTORY_THEME_TO_TYPES.items():
        if theme.startswith(prefix):
            return types
    return frozenset()


def infer_attack_kb_event_types(
    content: str,
    metadata: dict[str, Any] | None = None,
) -> frozenset[str]:
    """Extract applicable ``event_type`` set for an ``attack_kb`` document."""
    meta = metadata or {}
    from_meta = _types_from_metadata_field(
        meta.get("applicable_event_types") or meta.get("event_types") or meta.get("event_type")
    )
    if from_meta:
        return from_meta

    match = _ATTACK_LINE_RE.search(content or "")
    if not match:
        return frozenset()
    raw_list = match.group(1).replace("`", " ")
    tokens = [tok.strip() for tok in re.split(r"[,，/、\s]+", raw_list) if tok.strip()]
    resolved: set[str] = set()
    for tok in tokens:
        resolved.update(_resolve_type_token(tok))
    return frozenset(resolved)


def document_matches_event_type(
    *,
    kb_name: str,
    content: str,
    metadata: dict[str, Any] | None,
    target_event_type: EventType | str | None,
) -> bool:
    """Return ``True`` when the document is eligible for *target_event_type*."""
    target = normalize_event_type_value(target_event_type)
    if not target:
        return True

    if kb_name == "history_case_kb":
        doc_types = infer_history_case_event_types(content, metadata)
        return target in doc_types
    if kb_name == "attack_kb":
        doc_types = infer_attack_kb_event_types(content, metadata)
        return target in doc_types
    return True


def storage_event_type_equals(kb_name: str, event_type: EventType | str | None) -> str | None:
    """Category stored on knowledge metadata. Event names collapse to that category.

    Untyped knowledge bases are not filtered, so organization context stays searchable.
    """
    if kb_name not in _TYPED_KNOWLEDGE_BASES:
        return None
    return normalize_event_type_value(event_type)


__all__ = [
    "document_matches_event_type",
    "infer_attack_kb_event_types",
    "infer_history_case_event_types",
    "normalize_event_type_value",
    "storage_event_type_equals",
]
