"""有界的文件活动案件投影。

文件活动案件不要求先有可信进程身份。对象链、勒索窗口和写者证据分别保存，
这样目录活动可以进入调查工作台，进程处置仍由独立的身份门禁决定。
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.core.probe_access import PROBE_PRODUCTS
from app.db import models as orm

WINDOW_SECONDS = 10
MAX_OBSERVATIONS = 128
MAX_OBJECTS = 64
MAX_WRITERS = 8
MAX_PATH_BYTES = 512
ALGORITHM_VERSION = "file-activity-2"
BACKFILL_BATCH = 500
FILE_EVENT_NAMES = frozenset(
    {
        "FILE_CREATE",
        "FILE_MODIFY",
        "FILE_CLOSE_WRITE",
        "FILE_WRITER_EVIDENCE",
        "FILE_MOVED_FROM",
        "FILE_MOVED_TO",
        "FILE_RENAME",
        "FILE_DELETE",
        "FILE_ATTRIB",
        "RANSOMWARE_ACTIVITY",
        "RANSOMWARE_CANARY_SIGNAL",
        "RANSOMWARE_CANARY_TAMPERED",
    }
)
FILE_ACTIONS = frozenset(
    {
        "create",
        "modify",
        "close_write",
        "rename",
        "remove",
        "delete",
        "attribute_change",
        "writer_evidence",
        "file",
    }
)
SIGNAL_ACTIONS = frozenset({"ransomware_signal", "canary_signal", "canary_tampered"})
_BENIGN_CONTEXTS = frozenset(
    {
        "archive_workflow",
        "same_extension",
        "entropy_only",
        "expected_format",
        "temporary_rename",
        "new_files_only",
        "approved_upgrade",
        "approved_backup",
    }
)
_WRITER_CONFLICTS = frozenset(
    {"multiple_candidates", "generation_conflict", "identity_conflict", "version_mismatch"}
)
_WRITER_CANDIDATE = frozenset(
    {
        "fd_candidate",
        "audit_open_candidate",
        "audit_open_fd_candidate",
        "writable_fd_version",
        "open_candidate",
    }
)
_WRITER_CONFIRMED = frozenset({"direct_process", "kernel_event"})
_REASON_ALIASES = {
    "ransomware_combined": "combined",
    "ransomware_bulk_rename": "bulk_rename",
    "ransomware_high_entropy_writes": "high_entropy_writes",
    "canary_tamper": "canary_tamper",
    "canary": "canary",
}
_REASON_RANK = {
    "canary_tamper": 50,
    "canary": 50,
    "combined": 40,
    "high_entropy_writes": 30,
    "entropy": 30,
    "bulk_rename": 20,
    "rename": 20,
}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
_PROBE_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
}
_MISSING = object()
_CANONICAL_KEYS = (
    "reason",
    "ransomware_reason",
    "riskBasis",
    "risk_basis",
    "supportedObjects",
    "overlapObjects",
    "sampleMissed",
    "samplePending",
    "missingIdentity",
    "evidenceTruncated",
    "probe_severity",
    "reported_probe_severity",
    "firstMs",
    "lastMs",
    "groupMs",
    "agg_key",
    "archiveHeaders",
    "archiveMoves",
    "expectedFormats",
    "temporaryRenames",
    "newFilesOnly",
    "canary_tampered",
    "directory",
    "representativeIds",
    "highEntropyIds",
    "objectPairs",
    "boot_id",
    "file_path",
    "filePath",
    "fileObjectId",
    "source_event_name",
    "pid",
    "process_start_ticks",
    "process_exec_generation",
    "process_observer_id",
    "writer_attribution",
    "writer_audit_state",
    "subject_observation",
    "from_path",
    "fromPath",
)


def _nested_map(attrs: dict[str, Any]) -> dict[str, Any]:
    child = attrs.get("attributes")
    return child if isinstance(child, dict) else {}


def field_state(attrs: dict[str, Any], key: str) -> tuple[Any, bool]:
    """读取顶层或嵌套字段。返回 (值, 是否冲突)。缺键、空值、0 和 false 分开。"""
    if not isinstance(attrs, dict):
        return None, False
    nested = _nested_map(attrs)
    top_has = key in attrs
    nest_has = key in nested
    top = attrs[key] if top_has else _MISSING
    nest = nested[key] if nest_has else _MISSING
    if top_has and nest_has and top is not None and nest is not None and top != nest:
        return top, True
    if top_has and top is not None:
        return top, False
    if nest_has:
        return nest, False
    if top_has:
        return top, False
    return None, False


def _nested(attrs: dict[str, Any], key: str, default: Any = None) -> Any:
    if not isinstance(attrs, dict):
        return default
    value, conflict = field_state(attrs, key)
    if conflict:
        return default
    nested = _nested_map(attrs)
    if key not in attrs and key not in nested:
        return default
    return value


def canonical_attributes(attrs: dict[str, Any]) -> dict[str, Any]:
    """把嵌套观察整理成一次可读视图，冲突键单独列出，不挑选更高风险值。"""
    if not isinstance(attrs, dict):
        return {"_field_conflicts": ["attributes"]}
    nested = _nested_map(attrs)
    merged: dict[str, Any] = {}
    conflicts: list[str] = []
    keys = {key for key in attrs if key != "attributes"} | set(nested)
    for key in keys:
        value, conflict = field_state(attrs, key)
        if conflict:
            conflicts.append(key)
        if value is not None or key in attrs or key in nested:
            merged[key] = value
    merged["_field_conflicts"] = sorted(conflicts)
    return merged


def _text(value: Any, limit: int = 256) -> str:
    return (
        value if isinstance(value, str) and 0 < len(value) <= limit and "\x00" not in value else ""
    )


def normalize_path(value: Any) -> str:
    path = _text(value, MAX_PATH_BYTES)
    if not path.startswith("/") or any(part in ("", ".", "..") for part in path.split("/")[1:]):
        return ""
    return path


def _event_name(attrs: dict[str, Any]) -> str:
    value, _conflict = field_state(attrs, "source_event_name")
    return str(value or "")


def event_kind(attrs: dict[str, Any]) -> str | None:
    name = _event_name(attrs)
    action = str(attrs.get("action") or "")
    if name in FILE_EVENT_NAMES:
        return {
            "FILE_MOVED_TO": "rename",
            "FILE_MOVED_FROM": "rename",
            "FILE_RENAME": "rename",
            "FILE_DELETE": "remove",
            "FILE_ATTRIB": "attribute",
            "RANSOMWARE_ACTIVITY": "ransomware",
            "RANSOMWARE_CANARY_SIGNAL": "canary",
            "RANSOMWARE_CANARY_TAMPERED": "canary",
        }.get(name, "write")
    if action in FILE_ACTIONS:
        return "rename" if action == "rename" else "remove" if action == "remove" else "write"
    return None


def _path(attrs: dict[str, Any], kind: str) -> str:
    value = _nested(attrs, "file_path") or _nested(attrs, "filePath")
    if kind == "rename":
        value = value or _nested(attrs, "from_path") or _nested(attrs, "fromPath")
    return normalize_path(value)


def _directory(path: str, attrs: dict[str, Any]) -> str:
    supplied = normalize_path(_nested(attrs, "directory"))
    if supplied:
        return supplied
    if "/" not in path.rstrip("/"):
        return "/"
    return path.rsplit("/", 1)[0] or "/"


def _int(value: Any, minimum: int = 1, maximum: int = 2**63 - 1) -> int | None:
    return value if type(value) is int and minimum <= value <= maximum else None


def boot_token(boot: str, observation_id: str) -> str:
    return boot if boot else "unknown:" + observation_id


def bucket_of(observed: datetime) -> int:
    return int(observed.timestamp()) // WINDOW_SECONDS


def bucket_range(bucket: int) -> tuple[datetime, datetime]:
    start = datetime.fromtimestamp(bucket * WINDOW_SECONDS, tz=UTC)
    return start, start + timedelta(seconds=WINDOW_SECONDS)


def identity_parts(
    tenant: str, device: str, boot: str, observation_id: str, directory: str, bucket: int
) -> tuple[str, str, str, str, str]:
    return tenant, device, boot_token(boot, observation_id), directory, str(bucket)


def identity_digest(parts: tuple[str, ...]) -> str:
    # 有启动实例时保持旧拼接，避免已落盘案件无故换号。缺启动实例改用观察身份隔离。
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


def activity_id_for(parts: tuple[str, ...]) -> str:
    return "fact-" + identity_digest(parts)[:24]


def _normalize_reason(value: Any) -> str:
    text = str(value or "")
    return _REASON_ALIASES.get(text, text)


def _probe_level(attrs: dict[str, Any]) -> str:
    for key in ("probe_severity", "reported_probe_severity"):
        value, conflict = field_state(attrs, key)
        if conflict:
            return ""
        level = _PROBE_SEVERITY.get(str(value or "").lower())
        if level:
            return level
    return ""


def _rule_window_ms(attrs: dict[str, Any]) -> tuple[int, int] | None:
    first, first_conflict = field_state(attrs, "firstMs")
    last, last_conflict = field_state(attrs, "lastMs")
    if first_conflict or last_conflict:
        return None
    start = _int(first, 1)
    end = _int(last, 1)
    if start and end and start <= end:
        return start, end
    return None


def _observed_ms(observed: datetime) -> int:
    return int(observed.timestamp() * 1000)


def _in_window(observed: datetime, window: tuple[int, int] | None) -> bool:
    if window is None:
        return False
    stamp = _observed_ms(observed)
    return window[0] <= stamp <= window[1]


def _write_evidence(record: dict[str, Any], attrs: dict[str, Any]) -> bool:
    if record.get("kind") != "write":
        return False
    if not record.get("object_id"):
        return False
    writer = str(_nested(attrs, "writer_attribution", "") or "")
    state = str(_nested(attrs, "writer_audit_state", "") or "")
    return writer in _WRITER_CONFIRMED


def _process_candidate(
    attrs: dict[str, Any], boot: str, record: dict[str, Any]
) -> dict[str, Any] | None:
    pid = _int(_nested(attrs, "pid"), 1, 2**31 - 1)
    ticks = _int(_nested(attrs, "process_start_ticks"), 1)
    generation = _int(_nested(attrs, "process_exec_generation"), 1)
    observer = _text(_nested(attrs, "process_observer_id"), 128)
    if not boot or not (pid and ticks and generation and observer):
        return None
    writer = str(_nested(attrs, "writer_attribution", "") or "")
    state = str(_nested(attrs, "writer_audit_state", "") or "")
    subject = str(_nested(attrs, "subject_observation", "") or "")
    if state in _WRITER_CONFLICTS or writer in _WRITER_CONFLICTS:
        strength = "conflict"
    elif _write_evidence(record, attrs):
        strength = "confirmed"
    elif (
        state in _WRITER_CANDIDATE
        or writer in _WRITER_CANDIDATE
        or state == "fd_corroborated"
        or writer == "audit_open_fd_candidate"
        or subject in {
            "fd_candidate",
            "proc_snapshot",
            "kernel_event",
            "audit_open_candidate",
        }
    ):
        strength = "candidate"
    else:
        strength = "candidate"
    key = "|".join((boot, observer, str(pid), str(ticks), str(generation)))
    return {
        "key": hashlib.sha256(key.encode()).hexdigest(),
        "boot_id": boot,
        "observer_id": observer,
        "pid": pid,
        "start_ticks": ticks,
        "exec_gen": generation,
        "strength": strength,
        "object_id": record.get("object_id") or "",
        "source": writer or state or subject or "process_identity",
    }


def _writer_for_rows(records: Iterable[dict[str, Any]], *, preview: bool = True) -> dict[str, Any]:
    candidates: dict[str, dict[str, Any]] = {}
    pid_only = 0
    conflicts = 0
    for record in records:
        attrs = record.get("attrs", record) if isinstance(record, dict) else {}
        boot = _text(record.get("boot_id"), 128) if isinstance(record, dict) else ""
        item = _process_candidate(attrs, boot, record if isinstance(record, dict) else {})
        if item is None:
            pid = _int(_nested(attrs, "pid"), 1, 2**31 - 1)
            if pid:
                pid_only += 1
            continue
        old = candidates.get(item["key"])
        rank = {"conflict": 3, "confirmed": 2, "candidate": 1}
        if old is None or rank[item["strength"]] > rank[old["strength"]]:
            candidates[item["key"]] = item
        if item["strength"] == "conflict":
            conflicts += 1
    items = sorted(candidates.values(), key=lambda item: item["key"])
    if conflicts or len(items) > 1:
        strength = "conflict"
    elif not items:
        strength = "pid_only" if pid_only else "unknown"
    else:
        strength = items[0]["strength"]
    return {
        "strength": strength,
        "candidates": items[:MAX_WRITERS] if preview else items,
        "candidate_count": len(items),
        "pid_only_count": pid_only,
        "truncated": len(items) > MAX_WRITERS,
    }


def _content_version(attrs: dict[str, Any]) -> str:
    return (
        _text(_nested(attrs, "fileContentStamp"), 128)
        or _text(_nested(attrs, "file_content_stamp"), 128)
        or _text(_nested(attrs, "contentHash"), 128)
        or _text(_nested(attrs, "fileVersion"), 64)
    )


def writer_attribution(
    records: Iterable[dict[str, Any]], *, preview: bool = True
) -> dict[str, Any]:
    """按对象和内容版本分别计算写者。同目录或同对象其他版本的确认不能延伸过来。"""
    rows = [record for record in records if isinstance(record, dict)]
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    slot_object: dict[str, str] = {}
    for record in rows:
        object_id = record.get("object_id") or ""
        attrs = record.get("attrs", record) if isinstance(record, dict) else {}
        version = _content_version(attrs) if isinstance(attrs, dict) else ""
        if object_id:
            slot = f"{object_id}@{version}" if version else object_id
            slot_object[slot] = object_id
        else:
            slot = "path:" + str(record.get("path") or record.get("observation_id"))
            slot_object[slot] = slot
        grouped[slot].append(record)
    object_views = []
    confirmed_keys: set[str] = set()
    strengths = []
    merged: dict[str, dict[str, Any]] = {}
    pid_only = 0
    for slot, items in grouped.items():
        view = _writer_for_rows(items, preview=preview)
        pid_only += view["pid_only_count"]
        strengths.append(view["strength"])
        object_views.append(
            {
                "object_id": slot_object[slot],
                "content_version": slot.split("@", 1)[1] if "@" in slot else None,
                "strength": view["strength"],
                "candidate_count": view["candidate_count"],
            }
        )
        for candidate in view["candidates"]:
            old = merged.get(candidate["key"])
            rank = {"conflict": 3, "confirmed": 2, "candidate": 1}
            if old is None or rank[candidate["strength"]] > rank[old["strength"]]:
                merged[candidate["key"]] = candidate
            if candidate["strength"] == "confirmed":
                confirmed_keys.add(candidate["key"])
    items = sorted(merged.values(), key=lambda item: item["key"])
    identified = [
        item
        for item in object_views
        if item["object_id"] and not item["object_id"].startswith("path:")
    ]
    if "conflict" in strengths or len(items) > 1:
        strength = "conflict"
    elif (
        identified
        and all(item["strength"] == "confirmed" for item in identified)
        and len(confirmed_keys) == 1
        and items
        and items[0]["strength"] == "confirmed"
    ):
        strength = "confirmed"
    elif any(item["strength"] in {"confirmed", "candidate"} for item in object_views):
        strength = "candidate"
    elif pid_only:
        strength = "pid_only"
    else:
        strength = "unknown"
    distinct_objects = len({item["object_id"] for item in object_views})
    return {
        "strength": strength,
        "candidates": items[:MAX_WRITERS] if preview else items,
        "candidate_count": len(items),
        "pid_only_count": pid_only,
        "truncated": len(items) > MAX_WRITERS or len(object_views) > MAX_OBJECTS,
        "object_count": distinct_objects,
        "objects": object_views[:MAX_OBJECTS] if preview else object_views,
    }


def _number(attrs: dict[str, Any], key: str) -> int:
    value = _nested(attrs, key)
    return _int(value, 0, 2**32 - 1) or 0


def _as_list(value: Any) -> list[Any]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value.startswith("["):
        try:
            parsed = json.loads(value)
        except json.JSONDecodeError:
            return []
        return parsed if isinstance(parsed, list) else []
    return []


def _id_list(attrs: dict[str, Any], key: str) -> list[str]:
    value, conflict = field_state(attrs, key)
    if conflict:
        return []
    return [item for item in _as_list(value) if isinstance(item, str) and item]


def ransomware_assessment(
    signal: dict[str, Any], *, writer: dict[str, Any] | None = None
) -> dict[str, Any]:
    """把检测等级与误报上下文分开，勒索告警不会因为上下文变弱而消失。"""
    needs_canonical = "attributes" in signal or "_field_conflicts" not in signal
    canonical = canonical_attributes(signal) if needs_canonical else signal
    conflicts = list(canonical.get("_field_conflicts") or [])
    reason = _normalize_reason(canonical.get("reason") or canonical.get("ransomware_reason") or "")
    canary = (
        reason in {"canary", "canary_tamper"} or canonical.get("canary_tampered") is True
    )
    contexts = set()
    for key in ("risk_basis", "riskBasis"):
        value = canonical.get(key)
        if isinstance(value, str) and value in _BENIGN_CONTEXTS:
            contexts.add(value)
    if canonical.get("archiveHeaders", 0) and canonical.get("archiveMoves", 0):
        contexts.add("archive_workflow")
    if canonical.get("expectedFormats", 0):
        contexts.add("expected_format")
    if canonical.get("temporaryRenames", 0):
        contexts.add("temporary_rename")
    if canonical.get("newFilesOnly") is True:
        contexts.add("new_files_only")
    missing = any(
        _number(canonical, key) for key in ("missingIdentity", "sampleMissed", "samplePending")
    )
    truncated = canonical.get("evidenceTruncated") is True
    supported = _number(canonical, "supportedObjects")
    overlap = _number(canonical, "overlapObjects")
    verified = canonical.get("verifiedObjects")
    verified_count = verified if type(verified) is int else None
    if conflicts:
        level, basis = "medium", "field_conflict"
    elif canary:
        level, basis = "critical", "canary_tamper"
    elif reason == "combined" and supported >= 3 and overlap >= supported:
        level, basis = "critical", "same_object_combination"
    elif reason in {"bulk_rename", "high_entropy_writes", "rename", "entropy"}:
        level, basis = "high", "single_signal"
    else:
        level, basis = "medium", "insufficient_combination"
    probe_level = _probe_level(canonical)
    if probe_level and not conflicts:
        # 原始检测等级以探针已校验结果为准，文件案不得把紧急组合降成中级。
        if _SEVERITY_RANK[probe_level] >= _SEVERITY_RANK.get(level, 0) or probe_level == "medium":
            level = probe_level
    if contexts or missing or truncated:
        confidence = "partial" if (missing or truncated) else "review"
    else:
        confidence = "strong" if level == "critical" else "review"
    pending = bool(
        missing
        or truncated
        or conflicts
        or (reason == "combined" and verified_count is not None and verified_count < 3)
        or (reason == "combined" and supported >= 3 and verified_count is None)
    )
    return {
        "detected_level": level,
        "original_level": probe_level or level,
        "risk_basis": basis,
        "reason": reason,
        "supported_objects": supported,
        "overlap_objects": overlap,
        "verified_objects": verified_count,
        "false_positive_contexts": sorted(contexts),
        "evidence_completeness": "partial" if missing or truncated or pending else "complete",
        "confidence": confidence,
        "writer_required_for_action": not canary,
        # 迁移期保持保守值。文件投影不再暗示可以自动处置。
        "automatic_action_allowed": False,
        "review_required": True,
        "pending_verification": pending,
        "field_conflicts": conflicts,
        "algorithm_version": ALGORITHM_VERSION,
        "writer_strength": (writer or {}).get("strength"),
    }


def _record(row: Any) -> dict[str, Any] | None:
    attrs = row.normalized_attributes if isinstance(row.normalized_attributes, dict) else {}
    kind = event_kind(attrs)
    path = _path(attrs, kind) if kind else ""
    if not kind or (not path and kind not in {"ransomware", "canary"}):
        return None
    boot = _text(_nested(attrs, "boot_id"), 128)
    directory = _directory(path, attrs) if path else normalize_path(_nested(attrs, "directory"))
    if not directory:
        return None
    observed = row.observed_at
    bucket = bucket_of(observed)
    object_id = _text(_nested(attrs, "fileObjectId"), 96)
    provenance = row.provenance if isinstance(getattr(row, "provenance", None), dict) else {}
    return {
        "observation_id": row.observation_id,
        "source_object_id": row.source_object_id,
        "source_record_id": provenance.get("source_record_id"),
        "source_product": getattr(row, "source_product", None),
        "source_kind": getattr(row, "source_kind", None),
        "tenant": row.source_tenant_id,
        "device": row.connector_id,
        "boot_id": boot,
        "kind": kind,
        "path": path,
        "directory": directory,
        "bucket": bucket,
        "observed_at": observed,
        "object_id": object_id,
        "attrs": attrs,
        "rule_window": _rule_window_ms(attrs) if kind in {"ransomware", "canary"} else None,
    }


def _group_key(item: dict[str, Any]) -> tuple[Any, ...]:
    return identity_parts(
        item["tenant"],
        item["device"],
        item["boot_id"],
        item["observation_id"],
        item["directory"],
        item["bucket"],
    )


def _select_signal(rows: list[dict[str, Any]]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    ranked = []
    originals = []
    for item in rows:
        if item["kind"] not in {"ransomware", "canary"}:
            continue
        canonical = canonical_attributes(item["attrs"])
        reason = _normalize_reason(
            canonical.get("reason") or canonical.get("ransomware_reason") or ""
        )
        originals.append(
            {
                "observation_id": item["observation_id"],
                "reason": reason,
                "original_level": _probe_level(canonical) or None,
                "supported_objects": _number(canonical, "supportedObjects"),
                "overlap_objects": _number(canonical, "overlapObjects"),
                "risk_basis": canonical.get("riskBasis") or canonical.get("risk_basis"),
                "field_conflicts": canonical.get("_field_conflicts") or [],
            }
        )
        ranked.append(
            (
                _REASON_RANK.get(reason, 10 if item["kind"] == "canary" else 0),
                _number(canonical, "supportedObjects"),
                item["observed_at"],
                item["observation_id"],
                canonical,
                item,
            )
        )
    if not ranked:
        return {}, originals
    ranked.sort()
    chosen = ranked[-1]
    canonical = dict(chosen[4])
    return canonical, originals


def _verified_objects(signal: dict[str, Any], rows: list[dict[str, Any]]) -> int | None:
    claimed = set(_id_list(signal, "highEntropyIds") or _id_list(signal, "representativeIds"))
    if not claimed:
        return None
    present = {item["source_object_id"] for item in rows if item.get("source_object_id")}
    pairs = _as_list(signal.get("objectPairs"))
    if pairs:
        from app.adapters.contracts import get_telemetry_evidence_port

        _path_scope = get_telemetry_evidence_port().ransomware_path_scope

        matched = 0
        seen_objects: set[str] = set()
        sources = {item["source_object_id"]: item for item in rows if item.get("source_object_id")}
        for pair in pairs:
            if not isinstance(pair, dict):
                continue
            write = sources.get(pair.get("writeId"))
            move = sources.get(pair.get("moveId"))
            if not write or not move or not write.get("object_id"):
                continue
            if write.get("object_id") != move.get("object_id"):
                continue
            if write.get("kind") != "write" or move.get("kind") != "rename":
                continue
            write_attrs = write.get("attrs") or {}
            move_attrs = move.get("attrs") or {}
            write_name = _text(_nested(write_attrs, "source_event_name"), 64)
            move_name = _text(_nested(move_attrs, "source_event_name"), 64)
            if write_name and write_name not in {"FILE_CLOSE_WRITE", "FILE_WRITER_EVIDENCE"}:
                continue
            if move_name and move_name != "FILE_MOVED_TO":
                continue
            object_id = str(write["object_id"])
            if object_id in seen_objects:
                continue
            write_ver = _content_version(write_attrs)
            move_ver = _content_version(move_attrs)
            if (write_ver or move_ver) and write_ver != move_ver:
                continue
            write_path = normalize_path(write.get("path") or "")
            move_path = normalize_path(move.get("path") or "")
            from_path = normalize_path(
                _nested(move_attrs, "fromPath") or _nested(move_attrs, "from_path") or ""
            )
            if not write_path or not move_path or not from_path or from_path == move_path:
                continue
            if _path_scope(from_path) != _path_scope(move_path):
                continue
            after = pair.get("writeAfterMove")
            write_at = write.get("observed_at")
            move_at = move.get("observed_at")
            if after is not True:
                if write_path != from_path:
                    continue
                if write_at and move_at and write_at > move_at:
                    continue
            else:
                if write_path != move_path:
                    continue
                if write_at and move_at and write_at < move_at:
                    continue
            seen_objects.add(object_id)
            matched += 1
        return matched
    return len(claimed & present)


def build_case(
    records: Iterable[dict[str, Any]], identity: tuple[Any, ...] | None = None
) -> dict[str, Any] | None:
    rows = sorted(records, key=lambda item: (item["observed_at"], item["observation_id"]))
    if not rows:
        return None
    first = rows[0]
    parts = tuple(identity) if identity is not None else _group_key(first)
    activity_id = activity_id_for(parts)
    objects = sorted({item["object_id"] for item in rows if item["object_id"]})
    writer = writer_attribution(rows)
    signal, originals = _select_signal(rows)
    if signal:
        signal = dict(signal)
        verified = _verified_objects(signal, rows)
        if verified is not None:
            signal["verifiedObjects"] = verified
        assessment = ransomware_assessment(signal, writer=writer)
        assessment["signals"] = originals
        window = _rule_window_ms(signal)
        if window:
            assessment["window_first_ms"] = window[0]
            assessment["window_last_ms"] = window[1]
        assessment["group_ms"] = signal.get("groupMs")
        assessment["rule_batch"] = signal.get("agg_key") or signal.get("groupMs")
    else:
        assessment = {
            "detected_level": "low",
            "original_level": "low",
            "risk_basis": "file_activity_only",
            "false_positive_contexts": [],
            "evidence_completeness": "complete",
            "confidence": "review",
            "writer_required_for_action": True,
            "automatic_action_allowed": False,
            "review_required": True,
            "pending_verification": False,
            "algorithm_version": ALGORITHM_VERSION,
        }
    if any(item["kind"] == "canary" for item in rows):
        assessment = ransomware_assessment(
            {"reason": "canary_tamper", "canary_tampered": True}, writer=writer
        )
        assessment["signals"] = originals
    source_ids = sorted({item["source_object_id"] for item in rows if item["source_object_id"]})
    observation_ids = [item["observation_id"] for item in rows]
    truncated = (
        len(rows) > MAX_OBSERVATIONS
        or len(objects) > MAX_OBJECTS
        or len(source_ids) > MAX_OBJECTS
        or bool(writer.get("truncated"))
    )
    return {
        "activity_id": activity_id,
        "identity_key": identity_digest(parts),
        "tenant": first["tenant"],
        "device": first["device"],
        "boot_id": first["boot_id"] or None,
        "directory": parts[3],
        "first_seen": min(item["observed_at"] for item in rows),
        "last_seen": max(item["observed_at"] for item in rows),
        "observation_ids": observation_ids,
        "source_object_ids": source_ids,
        "observation_count": len(rows),
        "object_count": len(objects),
        "object_ids": objects,
        "source_object_count": len(source_ids),
        "writer": writer,
        "assessment": assessment,
        "evidence_truncated": truncated,
        "identity_parts": parts,
    }


def _active():
    newer = aliased(orm.BehaviorObservation)
    return (
        ~select(newer.observation_id)
        .where(newer.supersedes_observation_id == orm.BehaviorObservation.observation_id)
        .exists()
    )


def _case_values(case: dict[str, Any]) -> dict[str, Any]:
    return dict(
        identity_key=case["identity_key"],
        source_tenant_id=case["tenant"],
        device_id=case["device"],
        boot_id=case["boot_id"],
        directory=case["directory"],
        first_seen=case["first_seen"],
        last_seen=case["last_seen"],
        observation_ids=case["observation_ids"],
        source_object_ids=case["source_object_ids"],
        observation_count=case["observation_count"],
        object_count=case["object_count"],
        object_ids=case["object_ids"],
        source_object_count=case["source_object_count"],
        writer=case["writer"],
        assessment=case["assessment"],
        evidence_truncated=case["evidence_truncated"],
        state="active",
        withdrawal_reason=None,
        updated_at=datetime.now(UTC),
    )


def _update_case(
    current: orm.ProbeFileActivityCase | None,
    case: dict[str, Any],
    values: dict[str, Any],
    session: AsyncSession,
) -> bool:
    """保持同一证据内容幂等，内容变化时递增公开版本。"""
    if current is None:
        session.add(orm.ProbeFileActivityCase(activity_id=case["activity_id"], **values))
        return True
    changed = any(
        getattr(current, name) != value for name, value in values.items() if name != "updated_at"
    )
    if not changed:
        return False
    current.publication_version += 1
    for name, value in values.items():
        setattr(current, name, value)
    return True


def _merge_ranges(
    ranges: Iterable[tuple[datetime, datetime]],
) -> list[tuple[datetime, datetime]]:
    ordered = sorted(ranges)
    merged: list[tuple[datetime, datetime]] = []
    for start, end in ordered:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


async def _load_range(
    session: AsyncSession,
    tenants: set[str],
    devices: set[str],
    start: datetime,
    end: datetime,
    *,
    inclusive_end: bool = False,
) -> list[dict[str, Any]]:
    return await _load_ranges(
        session, tenants, devices, [(start, end)], inclusive_end=inclusive_end
    )


async def _load_ranges(
    session: AsyncSession,
    tenants: set[str],
    devices: set[str],
    ranges: Iterable[tuple[datetime, datetime]],
    *,
    inclusive_end: bool = False,
) -> list[dict[str, Any]]:
    merged = _merge_ranges(ranges)
    if not merged or not tenants or not devices:
        return []
    loaded: list[dict[str, Any]] = []
    seen: set[str] = set()
    for offset in range(0, len(merged), 64):
        chunk = merged[offset : offset + 64]
        clauses = []
        for start, end in chunk:
            if inclusive_end:
                clauses.append(orm.BehaviorObservation.observed_at.between(start, end))
            else:
                clauses.append(
                    and_(
                        orm.BehaviorObservation.observed_at >= start,
                        orm.BehaviorObservation.observed_at < end,
                    )
                )
        rows = await session.scalars(
            select(orm.BehaviorObservation).where(
                orm.BehaviorObservation.source_tenant_id.in_(tenants),
                orm.BehaviorObservation.source_product.in_(PROBE_PRODUCTS),
                orm.BehaviorObservation.connector_id.in_(devices),
                or_(*clauses),
                orm.BehaviorObservation.action.in_(FILE_ACTIONS | SIGNAL_ACTIONS),
                _active(),
            )
        )
        for row in rows:
            record = _record(row)
            if record and record["observation_id"] not in seen:
                seen.add(record["observation_id"])
                loaded.append(record)
    return loaded


def _expand_rule_window(
    bucket_rows: list[dict[str, Any]], pool: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    signals = [item for item in bucket_rows if item["kind"] in {"ransomware", "canary"}]
    if not signals:
        return bucket_rows
    chosen = bucket_rows[0]
    windows = [item["rule_window"] for item in signals if item.get("rule_window")]
    if not windows:
        return bucket_rows
    start = min(window[0] for window in windows)
    end = max(window[1] for window in windows)
    seen = {item["observation_id"] for item in bucket_rows}
    extra = []
    for item in pool:
        if item["observation_id"] in seen:
            continue
        if (
            item["tenant"] == chosen["tenant"]
            and item["device"] == chosen["device"]
            and boot_token(item["boot_id"], item["observation_id"])
            == boot_token(chosen["boot_id"], chosen["observation_id"])
            and item["directory"] == chosen["directory"]
            and start <= _observed_ms(item["observed_at"]) <= end
        ):
            extra.append(item)
            seen.add(item["observation_id"])
    return bucket_rows + extra


def _matching_signal_keys(
    record: dict[str, Any], pool: list[dict[str, Any]]
) -> set[tuple[Any, ...]]:
    keys = set()
    stamp = _observed_ms(record["observed_at"])
    for item in pool:
        window = item.get("rule_window")
        if (
            item["kind"] in {"ransomware", "canary"}
            and item["directory"] == record["directory"]
            and boot_token(item["boot_id"], item["observation_id"])
            == boot_token(record["boot_id"], record["observation_id"])
            and window
            and window[0] <= stamp <= window[1]
        ):
            keys.add(_group_key(item))
    return keys


async def _signal_keys_for_records(
    session: AsyncSession, records: list[dict[str, Any]]
) -> set[tuple[Any, ...]]:
    keys: set[tuple[Any, ...]] = set()
    by_scope: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_scope[record["tenant"], record["device"]].append(record)
    for (tenant, device), items in by_scope.items():
        ranges = [
            (
                item["observed_at"] - timedelta(seconds=20),
                item["observed_at"] + timedelta(seconds=20),
            )
            for item in items
        ]
        pool = await _load_ranges(
            session, {tenant}, {device}, ranges, inclusive_end=True
        )
        for record in items:
            keys.update(_matching_signal_keys(record, pool))
            window = record.get("rule_window")
            if not window:
                continue
            start = datetime.fromtimestamp(window[0] / 1000, tz=UTC)
            end = datetime.fromtimestamp(window[1] / 1000, tz=UTC)
            wide = await _load_range(
                session, {tenant}, {device}, start, end, inclusive_end=True
            )
            for item in wide:
                if (
                    item["directory"] == record["directory"]
                    and boot_token(item["boot_id"], item["observation_id"])
                    == boot_token(record["boot_id"], record["observation_id"])
                ):
                    keys.add(_group_key(item))
    return keys


async def _persist_groups(
    session: AsyncSession, grouped: dict[tuple[Any, ...], list[dict[str, Any]]]
) -> tuple[int, set[str]]:
    generated: set[str] = set()
    changed_cases = 0
    built = []
    for key, items in grouped.items():
        case = build_case(items, identity=key)
        if case is None:
            continue
        generated.add(case["activity_id"])
        built.append(case)
    existing = {}
    if generated:
        existing = {
            row.activity_id: row
            for row in await session.scalars(
                select(orm.ProbeFileActivityCase).where(
                    orm.ProbeFileActivityCase.activity_id.in_(generated)
                )
            )
        }
    for case in built:
        _update_case(
            existing.get(case["activity_id"]), case, _case_values(case), session
        )
        changed_cases += 1
    await session.flush()
    return changed_cases, generated


async def _withdraw_missing(
    session: AsyncSession, keys: Iterable[tuple[Any, ...]], generated: set[str]
) -> None:
    missing = [
        activity_id_for(tuple(parts))
        for parts in keys
        if activity_id_for(tuple(parts)) not in generated
    ]
    if not missing:
        return
    for row in await session.scalars(
        select(orm.ProbeFileActivityCase).where(
            orm.ProbeFileActivityCase.activity_id.in_(missing),
            orm.ProbeFileActivityCase.state == "active",
        )
    ):
        row.state = "withdrawn"
        row.withdrawal_reason = "evidence_superseded"
        row.publication_version += 1
        row.updated_at = datetime.now(UTC)


async def sync(session: AsyncSession, changed: Iterable[Any]) -> int:
    """按完整窗口键重算受影响案件。相邻桶和未涉及目录保持原版本。"""
    source_rows = []
    for row in changed:
        record = _record(row)
        if record:
            source_rows.append(record)
        elif getattr(row, "supersedes_observation_id", None):
            previous = await session.get(orm.BehaviorObservation, row.supersedes_observation_id)
            prior = _record(previous) if previous is not None else None
            if prior:
                source_rows.append(prior)
    if not source_rows:
        return 0
    keys: set[tuple[Any, ...]] = {_group_key(record) for record in source_rows}
    keys.update(await _signal_keys_for_records(session, source_rows))
    grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    ranges_by_scope: dict[tuple[str, str], list[tuple[datetime, datetime]]] = defaultdict(list)
    for tenant, device, _token, _directory, bucket_text in keys:
        ranges_by_scope[tenant, device].append(bucket_range(int(bucket_text)))
    loaded_by_scope = {
        scope: await _load_ranges(session, {scope[0]}, {scope[1]}, ranges)
        for scope, ranges in ranges_by_scope.items()
    }
    wide_needed: dict[tuple[str, str], list[tuple[datetime, datetime]]] = defaultdict(list)
    pending: list[tuple[tuple[Any, ...], list[dict[str, Any]]]] = []
    for parts in keys:
        tenant, device, token, directory, bucket_text = parts
        start, end = bucket_range(int(bucket_text))
        loaded = loaded_by_scope.get((tenant, device), [])
        bucket_rows = [
            item
            for item in loaded
            if start <= item["observed_at"] < end
            and item["directory"] == directory
            and boot_token(item["boot_id"], item["observation_id"]) == token
        ]
        if not bucket_rows:
            continue
        windows = [item["rule_window"] for item in bucket_rows if item.get("rule_window")]
        if windows:
            wide_needed[tenant, device].append(
                (
                    datetime.fromtimestamp(min(item[0] for item in windows) / 1000, tz=UTC),
                    datetime.fromtimestamp(max(item[1] for item in windows) / 1000, tz=UTC)
                    + timedelta(milliseconds=1),
                )
            )
        pending.append((parts, bucket_rows))
    wide_by_scope = {
        scope: await _load_ranges(
            session, {scope[0]}, {scope[1]}, ranges, inclusive_end=True
        )
        for scope, ranges in wide_needed.items()
    }
    for parts, bucket_rows in pending:
        tenant, device, _token, _directory, _bucket = parts
        windows = [item["rule_window"] for item in bucket_rows if item.get("rule_window")]
        pool = wide_by_scope.get((tenant, device), bucket_rows) if windows else bucket_rows
        grouped[parts] = _expand_rule_window(bucket_rows, pool)
    changed_cases, generated = await _persist_groups(session, grouped)
    await _withdraw_missing(session, keys, generated)
    return changed_cases


async def rebuild(session: AsyncSession) -> int:
    """完整重建入口，用于迁移、重启或显式历史校验。"""
    rows = await session.scalars(
        select(orm.BehaviorObservation).where(
            orm.BehaviorObservation.source_product.in_(PROBE_PRODUCTS),
            orm.BehaviorObservation.action.in_(FILE_ACTIONS | SIGNAL_ACTIONS),
            _active(),
        )
    )
    all_rows = [record for record in (_record(row) for row in rows) if record]
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for row in all_rows:
        groups[_group_key(row)].append(row)
    expanded = {
        key: _expand_rule_window(items, all_rows) for key, items in groups.items()
    }
    _changed, generated = await _persist_groups(session, expanded)
    for row in await session.scalars(
        select(orm.ProbeFileActivityCase).where(orm.ProbeFileActivityCase.state == "active")
    ):
        if row.activity_id not in generated:
            row.state = "withdrawn"
            row.withdrawal_reason = "evidence_superseded"
            row.publication_version += 1
            row.updated_at = datetime.now(UTC)
    return len(generated)


async def backfill_batch(
    session: AsyncSession,
    *,
    tenant_id: str,
    device_id: str,
    limit: int = BACKFILL_BATCH,
) -> dict[str, Any]:
    """按设备续跑历史补算。重复执行不改版，中断后从游标继续。"""
    progress = await session.get(
        orm.ProbeFileActivityBackfill, (tenant_id, device_id, ALGORITHM_VERSION)
    )
    if progress is None:
        progress = orm.ProbeFileActivityBackfill(
            source_tenant_id=tenant_id,
            device_id=device_id,
            algorithm_version=ALGORITHM_VERSION,
            processed_count=0,
            state="running",
        )
        session.add(progress)
        await session.flush()
    query = (
        select(orm.BehaviorObservation)
        .where(
            orm.BehaviorObservation.source_tenant_id == tenant_id,
            orm.BehaviorObservation.connector_id == device_id,
            orm.BehaviorObservation.source_product.in_(PROBE_PRODUCTS),
            orm.BehaviorObservation.action.in_(FILE_ACTIONS | SIGNAL_ACTIONS),
            _active(),
        )
        .order_by(orm.BehaviorObservation.observed_at, orm.BehaviorObservation.observation_id)
        .limit(limit)
    )
    if progress.cursor_observed_at is not None and progress.cursor_observation_id:
        query = query.where(
            (orm.BehaviorObservation.observed_at > progress.cursor_observed_at)
            | (
                (orm.BehaviorObservation.observed_at == progress.cursor_observed_at)
                & (orm.BehaviorObservation.observation_id > progress.cursor_observation_id)
            )
        )
    rows = list(await session.scalars(query))
    if not rows:
        progress.state = "done"
        progress.updated_at = datetime.now(UTC)
        return {
            "processed": 0,
            "changed": 0,
            "done": True,
            "cursor_observation_id": progress.cursor_observation_id,
        }
    changed = await sync(session, rows)
    last = rows[-1]
    progress.cursor_observed_at = last.observed_at
    progress.cursor_observation_id = last.observation_id
    progress.processed_count += len(rows)
    progress.state = "done" if len(rows) < limit else "running"
    progress.updated_at = datetime.now(UTC)
    return {
        "processed": len(rows),
        "changed": changed,
        "done": progress.state == "done",
        "cursor_observation_id": last.observation_id,
    }


def _stored_complete(case: orm.ProbeFileActivityCase) -> bool:
    source_total = getattr(case, "source_object_count", None)
    if source_total is None:
        source_total = len(case.source_object_ids or [])
    return (
        len(case.observation_ids or []) == case.observation_count
        and len(case.source_object_ids or []) == source_total
        and len(case.object_ids or []) == case.object_count
    )


def _member_sort(item: dict[str, Any]) -> tuple[Any, ...]:
    return item["observed_at"], item["observation_id"]


async def _members_from_stored_ids(
    session: AsyncSession, case: orm.ProbeFileActivityCase
) -> list[dict[str, Any]]:
    ids = [str(item) for item in (case.observation_ids or []) if item]
    if not ids:
        return []
    rows = await session.scalars(
        select(orm.BehaviorObservation).where(
            orm.BehaviorObservation.observation_id.in_(ids),
            orm.BehaviorObservation.source_tenant_id == case.source_tenant_id,
            orm.BehaviorObservation.connector_id == case.device_id,
        )
    )
    found = {}
    for row in rows:
        record = _record(row)
        if record:
            found[record["observation_id"]] = record
    return [found[item] for item in ids if item in found]


async def reconstruct_case_members(
    session: AsyncSession, case: orm.ProbeFileActivityCase
) -> list[dict[str, Any]]:
    """按生成案件时的桶成员和规则窗口还原同版成员，不改用另一套时间范围。"""
    start = case.first_seen
    end = case.last_seen
    assessment = case.assessment or {}
    window_first = assessment.get("window_first_ms")
    window_last = assessment.get("window_last_ms")
    if type(window_first) is int and type(window_last) is int:
        start = min(start, datetime.fromtimestamp(window_first / 1000, tz=UTC))
        end = max(end, datetime.fromtimestamp(window_last / 1000, tz=UTC))
    pad = timedelta(seconds=WINDOW_SECONDS)
    pool = await _load_range(
        session,
        {case.source_tenant_id},
        {case.device_id},
        start - pad,
        end + pad + timedelta(milliseconds=1),
        inclusive_end=True,
    )
    seed = str((case.observation_ids or ["missing"])[0])
    token = boot_token(case.boot_id or "", seed)
    scoped = [
        item
        for item in pool
        if item["tenant"] == case.source_tenant_id
        and item["device"] == case.device_id
        and item["directory"] == case.directory
        and boot_token(item["boot_id"], item["observation_id"]) == token
    ]
    for bucket in sorted({item["bucket"] for item in scoped}):
        parts = identity_parts(
            case.source_tenant_id,
            case.device_id,
            case.boot_id or "",
            seed,
            case.directory,
            bucket,
        )
        if activity_id_for(parts) != case.activity_id:
            continue
        bucket_start, bucket_end = bucket_range(bucket)
        bucket_rows = [
            item for item in scoped if bucket_start <= item["observed_at"] < bucket_end
        ]
        if not bucket_rows:
            continue
        windows = [item["rule_window"] for item in bucket_rows if item.get("rule_window")]
        wide = scoped
        if windows:
            wide_start = datetime.fromtimestamp(min(item[0] for item in windows) / 1000, tz=UTC)
            wide_end = datetime.fromtimestamp(
                max(item[1] for item in windows) / 1000, tz=UTC
            ) + timedelta(milliseconds=1)
            wide_pool = await _load_range(
                session,
                {case.source_tenant_id},
                {case.device_id},
                wide_start,
                wide_end,
                inclusive_end=True,
            )
            wide = [
                item
                for item in wide_pool
                if item["directory"] == case.directory
                and boot_token(item["boot_id"], item["observation_id"]) == token
            ]
        return sorted(_expand_rule_window(bucket_rows, wide), key=_member_sort)
    return []


def _published_counts_match(case: orm.ProbeFileActivityCase, members: list[dict[str, Any]]) -> bool:
    source_total = getattr(case, "source_object_count", None)
    if source_total is None:
        source_total = len(case.source_object_ids or [])
    observation_ids = {item["observation_id"] for item in members}
    sources = {item["source_object_id"] for item in members if item.get("source_object_id")}
    objects = {item["object_id"] for item in members if item.get("object_id")}
    return (
        len(members) == case.observation_count
        and len(sources) == source_total
        and len(objects) == case.object_count
        and set(case.observation_ids or []).issubset(observation_ids)
        and set(case.source_object_ids or []).issubset(sources)
        and set(case.object_ids or []).issubset(objects)
    )


def _freeze_members(case: orm.ProbeFileActivityCase, members: list[dict[str, Any]]) -> None:
    case.observation_ids = [item["observation_id"] for item in members]
    case.source_object_ids = sorted(
        {item["source_object_id"] for item in members if item.get("source_object_id")}
    )
    case.object_ids = sorted({item["object_id"] for item in members if item.get("object_id")})


async def case_members(
    session: AsyncSession, case: orm.ProbeFileActivityCase
) -> list[dict[str, Any]]:
    members, _complete = await published_case_members(session, case)
    return members


async def published_case_members(
    session: AsyncSession, case: orm.ProbeFileActivityCase
) -> tuple[list[dict[str, Any]], bool]:
    """Return the published member set. Incomplete historical cases stay explicit."""
    if _stored_complete(case):
        stored = await _members_from_stored_ids(session, case)
        return stored, len(stored) == case.observation_count
    reconstructed = await reconstruct_case_members(session, case)
    if _published_counts_match(case, reconstructed):
        _freeze_members(case, reconstructed)
        await session.flush()
        return reconstructed, True
    stored = await _members_from_stored_ids(session, case)
    return stored, False


def _evidence_records(kind: str, members: list[dict[str, Any]]) -> tuple[list[Any], list[dict[str, Any]]]:
    if kind == "observations":
        values = [item["observation_id"] for item in members]
        records = [
            {
                "id": item["observation_id"],
                "observation_id": item["observation_id"],
                "source_object_id": item["source_object_id"],
                "source_record_id": item.get("source_record_id") or None,
                "observed_at": item["observed_at"].isoformat(),
                "kind": item["kind"],
            }
            for item in members
        ]
        return values, records
    if kind == "sources":
        values = sorted({item["source_object_id"] for item in members if item["source_object_id"]})
        first = {}
        for item in members:
            source_id = item["source_object_id"]
            if source_id and source_id not in first:
                first[source_id] = item
        records = [
            {
                "id": source_id,
                "source_object_id": source_id,
                "source_record_id": first[source_id].get("source_record_id") or None,
                "observation_id": first[source_id]["observation_id"],
                "observed_at": first[source_id]["observed_at"].isoformat(),
            }
            for source_id in values
        ]
        return values, records
    if kind == "objects":
        values = sorted({item["object_id"] for item in members if item["object_id"]})
        records = [{"id": object_id, "object_id": object_id} for object_id in values]
        return values, records
    if kind == "writers":
        values = writer_attribution(members, preview=False).get("candidates") or []
        records = [dict(item) if isinstance(item, dict) else {"id": item} for item in values]
        return values, records
    raise ValueError("unsupported evidence kind")


async def _fill_source_record_ids(
    session: AsyncSession,
    case: orm.ProbeFileActivityCase,
    members: list[dict[str, Any]],
) -> None:
    missing = [
        item
        for item in members
        if item.get("source_object_id") and not item.get("source_record_id")
    ]
    if not missing:
        return
    source_ids = sorted({str(item["source_object_id"]) for item in missing})
    rows = (
        await session.execute(
            select(
                orm.SourceObject.source_object_id,
                orm.SourceObject.source_record_id,
            ).where(
                orm.SourceObject.source_tenant_id == case.source_tenant_id,
                orm.SourceObject.connector_id == case.device_id,
                orm.SourceObject.source_product.in_(PROBE_PRODUCTS),
                orm.SourceObject.source_object_id.in_(source_ids),
            )
        )
    ).all()
    found = {str(source_id): str(record_id) for source_id, record_id in rows}
    for item in missing:
        record_id = found.get(str(item["source_object_id"]))
        if record_id:
            item["source_record_id"] = record_id


async def evidence_page(
    session: AsyncSession,
    case: orm.ProbeFileActivityCase,
    kind: str,
    *,
    page: int = 1,
    page_size: int = 50,
) -> dict[str, Any]:
    """按当前发布版本的冻结成员续查来源、观察、对象或写者。"""
    members, complete = await published_case_members(session, case)
    await _fill_source_record_ids(session, case, members)
    values, records = _evidence_records(kind, members)
    total = len(values)
    start_at = max(page - 1, 0) * page_size
    items = values[start_at : start_at + page_size]
    page_records = records[start_at : start_at + page_size]
    return {
        "activity_id": case.activity_id,
        "publication_version": case.publication_version,
        "device_id": case.device_id,
        "kind": kind,
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": items,
        "records": page_records,
        "truncated": start_at + len(items) < total,
        "has_more": start_at + len(items) < total,
        "incomplete": not complete,
    }


def case_view(row: orm.ProbeFileActivityCase) -> dict[str, Any]:
    observation_ids = list(row.observation_ids or [])[:MAX_OBSERVATIONS]
    source_ids = list(row.source_object_ids or [])[:MAX_OBJECTS]
    object_ids = list(row.object_ids or [])[:MAX_OBJECTS]
    writer = dict(row.writer or {})
    source_total = getattr(row, "source_object_count", None)
    if source_total is None:
        source_total = len(row.source_object_ids or [])
    return {
        "activity_id": row.activity_id,
        "publication_version": row.publication_version,
        "device_id": row.device_id,
        "boot_id": row.boot_id,
        "directory": row.directory,
        "first_seen": row.first_seen.isoformat(),
        "last_seen": row.last_seen.isoformat(),
        "observation_count": row.observation_count,
        "object_count": row.object_count,
        "object_ids": object_ids,
        "source_object_count": source_total,
        "writer": writer,
        "assessment": dict(row.assessment or {}),
        "evidence_truncated": row.evidence_truncated,
        "state": row.state,
        "withdrawal_reason": row.withdrawal_reason,
        "observation_ids": observation_ids,
        "source_object_ids": source_ids,
        "truncation": {
            "observations": {
                "total": row.observation_count,
                "returned": len(observation_ids),
                "truncated": row.observation_count > len(observation_ids),
            },
            "objects": {
                "total": row.object_count,
                "returned": len(object_ids),
                "truncated": row.object_count > len(object_ids),
            },
            "sources": {
                "total": source_total,
                "returned": len(source_ids),
                "truncated": source_total > len(source_ids),
            },
            "writers": {
                "total": writer.get("candidate_count") or 0,
                "returned": len(writer.get("candidates") or []),
                "truncated": bool(writer.get("truncated")),
            },
        },
        "continuation": {
            "observations": (
                f"/api/v1/incidents/file-activity/{row.activity_id}/evidence?kind=observations"
            ),
            "sources": f"/api/v1/incidents/file-activity/{row.activity_id}/evidence?kind=sources",
            "objects": f"/api/v1/incidents/file-activity/{row.activity_id}/evidence?kind=objects",
            "writers": f"/api/v1/incidents/file-activity/{row.activity_id}/evidence?kind=writers",
        },
    }
