"""有界的文件活动案件投影。

文件活动案件不要求先有可信进程身份。对象链、勒索窗口和写者证据分别保存，
这样目录活动可以进入调查工作台，进程处置仍由独立的身份门禁决定。
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.core.probe_access import PROBE_PRODUCTS
from app.db import models as orm

WINDOW_SECONDS = 10
MAX_OBSERVATIONS = 128
MAX_OBJECTS = 64
MAX_WRITERS = 8
MAX_PATH_BYTES = 512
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
_WRITER_CONFIRMED = frozenset({"direct_process", "kernel_event", "fd_corroborated"})


def _nested(attrs: dict[str, Any], key: str, default: Any = None) -> Any:
    value = attrs.get(key, default)
    if value is not None:
        return value
    child = attrs.get("attributes")
    return child.get(key, default) if isinstance(child, dict) else default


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
    return str(_nested(attrs, "source_event_name", "") or "")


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


def _process_candidate(attrs: dict[str, Any], boot: str) -> dict[str, Any] | None:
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
    elif state in _WRITER_CONFIRMED or writer in _WRITER_CONFIRMED:
        strength = "confirmed"
    elif subject in {"kernel_event", "proc_snapshot"} and writer not in _WRITER_CANDIDATE:
        strength = "confirmed"
    elif state in _WRITER_CANDIDATE or writer in _WRITER_CANDIDATE or subject == "fd_candidate":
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
        "source": writer or state or subject or "process_identity",
    }


def writer_attribution(records: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """按完整进程代次归因，绝不把同 PID 的两个启动实例合并。"""
    candidates: dict[str, dict[str, Any]] = {}
    pid_only = 0
    conflicts = 0
    for record in records:
        attrs = record.get("attrs", record) if isinstance(record, dict) else {}
        boot = _text(record.get("boot_id"), 128) if isinstance(record, dict) else ""
        item = _process_candidate(attrs, boot)
        if item is None:
            pid = _int(_nested(attrs, "pid"), 1, 2**31 - 1)
            if pid:
                pid_only += 1
            continue
        old = candidates.get(item["key"])
        if old is None or (old["strength"] == "candidate" and item["strength"] == "confirmed"):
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
        "candidates": items[:MAX_WRITERS],
        "candidate_count": len(items),
        "pid_only_count": pid_only,
        "truncated": len(items) > MAX_WRITERS,
    }


def _number(attrs: dict[str, Any], key: str) -> int:
    value = _nested(attrs, key)
    return _int(value, 0, 2**32 - 1) or 0


def ransomware_assessment(
    signal: dict[str, Any], *, writer: dict[str, Any] | None = None
) -> dict[str, Any]:
    """把检测等级与误报上下文分开，勒索告警不会因为上下文变弱而消失。"""
    reason = str(signal.get("reason") or signal.get("ransomware_reason") or "")
    canary = (
        reason == "canary" or reason == "canary_tamper" or signal.get("canary_tampered") is True
    )
    contexts = set()
    for key in ("risk_basis", "riskBasis"):
        value = signal.get(key)
        if isinstance(value, str) and value in _BENIGN_CONTEXTS:
            contexts.add(value)
    if signal.get("archiveHeaders", 0) and signal.get("archiveMoves", 0):
        contexts.add("archive_workflow")
    if signal.get("expectedFormats", 0):
        contexts.add("expected_format")
    if signal.get("temporaryRenames", 0):
        contexts.add("temporary_rename")
    if signal.get("newFilesOnly") is True:
        contexts.add("new_files_only")
    missing = any(
        _number(signal, key) for key in ("missingIdentity", "sampleMissed", "samplePending")
    )
    truncated = signal.get("evidenceTruncated") is True
    supported = _number(signal, "supportedObjects")
    overlap = _number(signal, "overlapObjects")
    if canary:
        level, basis = "critical", "canary_tamper"
    elif reason == "combined" and supported >= 3 and overlap >= supported:
        level, basis = "critical", "same_object_combination"
    elif reason in {"bulk_rename", "high_entropy_writes", "rename", "entropy"}:
        level, basis = "high", "single_signal"
    else:
        level, basis = "medium", "insufficient_combination"
    if contexts or missing or truncated:
        confidence = "partial" if (missing or truncated) else "review"
    else:
        confidence = "strong" if level == "critical" else "review"
    # 原始告警等级由探针保留。此标志只控制案件能否自动处置。
    auto_action = (
        not canary
        and level == "critical"
        and confidence == "strong"
        and writer
        and writer.get("strength") == "confirmed"
    )
    return {
        "detected_level": level,
        "risk_basis": basis,
        "false_positive_contexts": sorted(contexts),
        "evidence_completeness": "partial" if missing or truncated else "complete",
        "confidence": confidence,
        "writer_required_for_action": not canary,
        "automatic_action_allowed": bool(auto_action),
        "review_required": True,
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
    bucket = int(observed.timestamp()) // WINDOW_SECONDS
    object_id = _text(_nested(attrs, "fileObjectId"), 96)
    return {
        "observation_id": row.observation_id,
        "source_object_id": row.source_object_id,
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
    }


def build_case(records: Iterable[dict[str, Any]]) -> dict[str, Any] | None:
    rows = sorted(records, key=lambda item: (item["observed_at"], item["observation_id"]))
    if not rows:
        return None
    first = rows[0]
    identity = "|".join(
        (
            first["tenant"],
            first["device"],
            first["boot_id"] or "unknown",
            first["directory"],
            str(first["bucket"]),
        )
    )
    activity_id = "fact-" + hashlib.sha256(identity.encode()).hexdigest()[:24]
    objects = sorted({item["object_id"] for item in rows if item["object_id"]})
    writer = writer_attribution(rows)
    signals = [item for item in rows if item["kind"] in {"ransomware", "canary"}]
    signal = {}
    if signals:
        signal = dict(signals[-1]["attrs"])
        signal["reason"] = _nested(signal, "reason", "")
    assessment = (
        ransomware_assessment(signal, writer=writer)
        if signal
        else {
            "detected_level": "low",
            "risk_basis": "file_activity_only",
            "false_positive_contexts": [],
            "evidence_completeness": "complete",
            "confidence": "review",
            "writer_required_for_action": True,
            "automatic_action_allowed": False,
            "review_required": True,
        }
    )
    if any(item["kind"] == "canary" for item in rows):
        assessment = ransomware_assessment(
            {"reason": "canary_tamper", "canary_tampered": True}, writer=writer
        )
    return {
        "activity_id": activity_id,
        "identity_key": hashlib.sha256(identity.encode()).hexdigest(),
        "tenant": first["tenant"],
        "device": first["device"],
        "boot_id": first["boot_id"] or None,
        "directory": first["directory"],
        "first_seen": min(item["observed_at"] for item in rows),
        "last_seen": max(item["observed_at"] for item in rows),
        "observation_ids": [item["observation_id"] for item in rows[:MAX_OBSERVATIONS]],
        "source_object_ids": sorted(
            {item["source_object_id"] for item in rows if item["source_object_id"]}
        )[:MAX_OBJECTS],
        "observation_count": len(rows),
        "object_count": len(objects),
        "object_ids": objects[:MAX_OBJECTS],
        "writer": writer,
        "assessment": assessment,
        "evidence_truncated": len(rows) > MAX_OBSERVATIONS or len(objects) > MAX_OBJECTS,
    }


def _group_key(item: dict[str, Any]) -> tuple[Any, ...]:
    # 缺启动实例时逐条隔离，防止不同重启的同名目录合并。
    boot = item["boot_id"] or "unknown:" + item["observation_id"]
    return item["tenant"], item["device"], boot, item["directory"], item["bucket"]


def _active():
    newer = aliased(orm.BehaviorObservation)
    return (
        ~select(newer.observation_id)
        .where(newer.supersedes_observation_id == orm.BehaviorObservation.observation_id)
        .exists()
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


async def sync(session: AsyncSession, changed: Iterable[Any]) -> int:
    """在同一关联事务中更新文件活动案件，返回受影响案件数。"""
    source_rows = [_record(row) for row in changed]
    source_rows = [row for row in source_rows if row]
    if not source_rows:
        return 0
    tenants = {row["tenant"] for row in source_rows}
    devices = {row["device"] for row in source_rows}
    start = min(row["observed_at"] for row in source_rows) - timedelta(seconds=WINDOW_SECONDS)
    end = max(row["observed_at"] for row in source_rows) + timedelta(seconds=WINDOW_SECONDS)
    rows = await session.scalars(
        select(orm.BehaviorObservation).where(
            orm.BehaviorObservation.source_tenant_id.in_(tenants),
            orm.BehaviorObservation.source_product.in_(PROBE_PRODUCTS),
            orm.BehaviorObservation.connector_id.in_(devices),
            orm.BehaviorObservation.observed_at.between(start, end),
            orm.BehaviorObservation.action.in_(
                FILE_ACTIONS | {"ransomware_signal", "canary_signal", "canary_tampered"}
            ),
            _active(),
        )
    )
    all_rows = [_record(row) for row in rows]
    all_rows = [row for row in all_rows if row]
    grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for row in all_rows:
        grouped[_group_key(row)].append(row)
    changed_cases = 0
    generated: set[str] = set()
    for _key, items in grouped.items():
        case = build_case(items)
        if case is None:
            continue
        generated.add(case["activity_id"])
        current = await session.get(orm.ProbeFileActivityCase, case["activity_id"])
        values = dict(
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
            writer=case["writer"],
            assessment=case["assessment"],
            evidence_truncated=case["evidence_truncated"],
            state="active",
            withdrawal_reason=None,
            updated_at=datetime.now(UTC),
        )
        _update_case(current, case, values, session)
        changed_cases += 1
    # 更正或撤回时，旧案件不能继续伪装为当前活动。保留行和引用，状态改为 withdrawn。
    directories = {row["directory"] for row in source_rows}
    if directories:
        old = await session.scalars(
            select(orm.ProbeFileActivityCase).where(
                orm.ProbeFileActivityCase.source_tenant_id.in_(tenants),
                orm.ProbeFileActivityCase.device_id.in_(devices),
                orm.ProbeFileActivityCase.directory.in_(directories),
                orm.ProbeFileActivityCase.last_seen.between(start, end),
                orm.ProbeFileActivityCase.state == "active",
            )
        )
        for row in old:
            if row.activity_id not in generated:
                row.state = "withdrawn"
                row.withdrawal_reason = "evidence_superseded"
                row.publication_version += 1
                row.updated_at = datetime.now(UTC)
    return changed_cases


async def rebuild(session: AsyncSession) -> int:
    """完整重建入口，用于迁移、重启或显式历史校验。"""
    rows = await session.scalars(
        select(orm.BehaviorObservation).where(
            orm.BehaviorObservation.source_product.in_(PROBE_PRODUCTS),
            orm.BehaviorObservation.action.in_(
                FILE_ACTIONS | {"ransomware_signal", "canary_signal", "canary_tampered"}
            ),
            _active(),
        )
    )
    all_rows = [_record(row) for row in rows]
    groups: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)
    for row in all_rows:
        if row:
            groups[_group_key(row)].append(row)
    count = 0
    generated: set[str] = set()
    for items in groups.values():
        case = build_case(items)
        if case is None:
            continue
        generated.add(case["activity_id"])
        current = await session.get(orm.ProbeFileActivityCase, case["activity_id"])
        values = dict(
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
            writer=case["writer"],
            assessment=case["assessment"],
            evidence_truncated=case["evidence_truncated"],
            updated_at=datetime.now(UTC),
            state="active",
            withdrawal_reason=None,
        )
        _update_case(current, case, values, session)
        count += 1
    for row in await session.scalars(
        select(orm.ProbeFileActivityCase).where(orm.ProbeFileActivityCase.state == "active")
    ):
        if row.activity_id not in generated:
            row.state = "withdrawn"
            row.withdrawal_reason = "evidence_superseded"
            row.publication_version += 1
            row.updated_at = datetime.now(UTC)
    return count


def case_view(row: orm.ProbeFileActivityCase) -> dict[str, Any]:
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
        "object_ids": list(row.object_ids or []),
        "writer": dict(row.writer or {}),
        "assessment": dict(row.assessment or {}),
        "evidence_truncated": row.evidence_truncated,
        "state": row.state,
        "withdrawal_reason": row.withdrawal_reason,
        "observation_ids": list(row.observation_ids or []),
        "source_object_ids": list(row.source_object_ids or []),
    }
