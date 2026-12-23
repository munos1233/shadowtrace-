"""Playbook + gated history EventType storage filter (口径 E / G / K).

Not a KnowledgeFilterKind. HybridRetriever / KnowledgeStore apply
``metadata->>'event_type' = :event_type_equals`` as an internal bypass, ANDed
with release / embedding pin. fp / attack / org never inject. ``other`` never
injects on any kb. History injects only for types in
``HISTORY_EVENT_TYPE_FILTER_OPENED`` after §2.2 gates.
"""

from __future__ import annotations

import re
from typing import Any

from app.models.enums import EventType
from app.rag.context import RetrievalContext

PLAYBOOK_KB_NAME = "playbook_kb"
HISTORY_KB_NAME = "history_case_kb"
PLAYBOOK_RELEASE_PIN_EMPTY = "playbook_release_pin_empty"
EVENT_TYPE_FILTER_EMPTY = "event_type_filter_empty"

# §2.2 gate-2/3 smoke (2026-08-29, loaded history_case_kb n=25, no LLM,
# Hybrid + §1.1 rewrite + §1.3 dedupe, type filter OFF, top_k=5 fetch_k=10).
# Pool = union of vector+keyword lists. other recorded but never opened.
HISTORY_TYPE_FILTER_SMOKE: tuple[tuple[str, str, int], ...] = (
    ("account_anomaly_fp", "account_anomaly", 2),
    ("suspicious_domain_access", "suspicious_domain", 2),
    ("insider_data_exfiltration", "data_exfiltration", 1),
    ("host_compromise", "host_compromise", 3),
    ("insider_privilege_abuse", "insider_threat", 3),
    ("malicious_process", "malicious_process", 2),
    ("lateral_movement", "lateral_movement", 2),
    ("other_unclassified", "other", 3),
)

# P0 default: open none. §2.2 smoke numbers below are recorded for later;
# do not add a type here until a Hybrid fetch_k test (loaded KB, no LLM) exists.
HISTORY_EVENT_TYPE_FILTER_OPENED: frozenset[str] = frozenset()

_HISTORY_HEADER_RE = re.compile(r"^#\s*历史案例[：:]\s*(.+?)\s*$", re.MULTILINE)
_ATTACK_LINE_RE = re.compile(
    r"^\s*-\s*\*\*适用事件类型\*\*[：:]\s*(.+?)\s*$",
    re.MULTILINE,
)
_KNOWN_TYPE_VALUES: frozenset[str] = frozenset(item.value for item in EventType)
_HISTORY_THEME_TO_TYPES: dict[str, frozenset[str]] = {
    "账号异常": frozenset({EventType.ACCOUNT_ANOMALY.value}),
    "主机入侵": frozenset({EventType.HOST_COMPROMISE.value}),
    "主机失陷": frozenset({EventType.HOST_COMPROMISE.value}),
    "数据外泄": frozenset({EventType.DATA_EXFILTRATION.value}),
    "内部威胁": frozenset({EventType.INSIDER_THREAT.value}),
    "恶意进程": frozenset({EventType.MALICIOUS_PROCESS.value}),
    "进程执行": frozenset({EventType.MALICIOUS_PROCESS.value}),
    "可疑域名": frozenset({EventType.SUSPICIOUS_DOMAIN.value}),
    "横向移动": frozenset({EventType.LATERAL_MOVEMENT.value}),
}


def normalize_event_type_value(event_type: EventType | str | None) -> str | None:
    """Return canonical generic EventType string, or ``None`` if unknown."""
    if event_type is None:
        return None
    if isinstance(event_type, EventType):
        return event_type.value
    raw = str(event_type).strip()
    if not raw:
        return None
    lower = raw.lower()
    if lower in _KNOWN_TYPE_VALUES:
        return lower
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
        mapped = normalize_event_type_value(item)
        if mapped:
            resolved.add(mapped)
        elif item in _HISTORY_THEME_TO_TYPES:
            resolved.update(_HISTORY_THEME_TO_TYPES[item])
    return frozenset(resolved)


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
    mapped = normalize_event_type_value(theme)
    if mapped:
        return frozenset({mapped})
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
        mapped = normalize_event_type_value(tok)
        if mapped:
            resolved.add(mapped)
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
        return not doc_types or target in doc_types
    if kb_name == "attack_kb":
        doc_types = infer_attack_kb_event_types(content, metadata)
        return not doc_types or target in doc_types
    return True


def storage_event_type_equals(
    kb_name: str,
    event_type: EventType | str | None,
) -> str | None:
    """Value to inject, or None (other / unknown / None / kb not in scope)."""
    value = normalize_event_type_value(event_type)
    if value is None or value == EventType.OTHER.value:
        injected = None
    elif kb_name == PLAYBOOK_KB_NAME:
        injected = value
    elif kb_name == HISTORY_KB_NAME and value in HISTORY_EVENT_TYPE_FILTER_OPENED:
        injected = value
    else:
        injected = None
    return injected


async def playbook_empty_degraded_steps(
    store: Any,
    context: RetrievalContext,
) -> tuple[str, ...]:
    """Tag empty playbook retrieval: pin empty vs type-filter empty (口径 G).

    Does not re-query without the type filter (no full-kb fallback).
    """
    pin_id = None
    if context.query_plan is not None and context.query_plan.kb_name == PLAYBOOK_KB_NAME:
        pin_id = (context.query_plan.embedding_release_id or "").strip() or None
    if pin_id and hasattr(store, "count_chunks"):
        pinned = await store.count_chunks(
            kb_name=PLAYBOOK_KB_NAME,
            tenant_id=context.tenant_id,
            embedding_release_id=pin_id,
        )
        if int(pinned) <= 0:
            return (PLAYBOOK_RELEASE_PIN_EMPTY,)
    if storage_event_type_equals(PLAYBOOK_KB_NAME, context.event_type) is not None:
        return (EVENT_TYPE_FILTER_EMPTY,)
    return ()


__all__ = [
    "EVENT_TYPE_FILTER_EMPTY",
    "HISTORY_EVENT_TYPE_FILTER_OPENED",
    "HISTORY_KB_NAME",
    "HISTORY_TYPE_FILTER_SMOKE",
    "PLAYBOOK_KB_NAME",
    "PLAYBOOK_RELEASE_PIN_EMPTY",
    "document_matches_event_type",
    "infer_attack_kb_event_types",
    "infer_history_case_event_types",
    "normalize_event_type_value",
    "playbook_empty_degraded_steps",
    "storage_event_type_equals",
]
