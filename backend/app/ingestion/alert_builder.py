"""Legacy telemetry aggregation into raw_alert fallback records (ISSUE-016).

Probe TCP ingest does not use this builder. Each SECURITY_EVENT is already one
alert keyed by eventId. If a probe record is passed in here, eventId is the
whole group key so it cannot collapse into another host's hour bucket.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from app.models.enums import EventType

_ENTITY_KEYS = (
    "account",
    "hostname",
    "src_ip",
    "dst_ip",
    "domain",
    "file_name",
    "pid",
    "process_name",
    "process",
    "cmdline",
    "path",
    "bundle_name",
)
_OPERATIONAL_EVENT_TYPES = frozenset({"provider_error", "health_check", "heartbeat"})


class AlertBuilder:
    """Aggregate suspicious telemetry sharing entity combinations + time window."""

    def __init__(self, *, window: timedelta = timedelta(hours=1)) -> None:
        if window.total_seconds() <= 0:
            raise ValueError("window must be positive")
        self._window = window

    def build(self, normalized_records: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Return deterministic raw_alert dictionaries.

        Output fields are fixed by ISSUE-016: ``alert_type``, ``source_type``,
        ``records``, ``primary_entities`` and ``occurred_at``.
        """
        groups: dict[
            tuple[str, tuple[str, ...], int],
            list[tuple[datetime, dict[str, Any]]],
        ] = defaultdict(list)
        window_seconds = int(self._window.total_seconds())

        for raw in normalized_records:
            if not isinstance(raw, dict) or not _is_suspicious(raw):
                continue
            occurred = _record_time(raw)
            if occurred is None:
                continue
            event_id = _probe_event_id(raw)
            if event_id:
                # One probe event stays one alert. The hour bucket must not merge it.
                groups[("probe", (f"event_id:{event_id}",), 0)].append((occurred, dict(raw)))
                continue
            entities = _primary_entities(raw)
            if not entities:
                entities = [f"record:{_singleton_id(raw)}"]
            bucket = int(occurred.timestamp()) // window_seconds
            groups[("telemetry", tuple(entities), bucket)].append((occurred, dict(raw)))

        alerts: list[dict[str, Any]] = []
        for (_kind, entity_key, _bucket), records in sorted(
            groups.items(),
            key=lambda item: (item[0][2], item[0][0], item[0][1]),
        ):
            records.sort(key=lambda item: (item[0], str(item[1].get("record_id", ""))))
            raw_records = [record for _, record in records]
            alerts.append(
                {
                    "alert_type": _alert_type(raw_records),
                    "source_type": _group_source_type(raw_records),
                    "records": raw_records,
                    "primary_entities": list(entity_key),
                    "occurred_at": records[0][0].isoformat(),
                }
            )
        return alerts


def _is_suspicious(record: dict[str, Any]) -> bool:
    if _probe_event_id(record):
        return True
    if record.get("is_noise") is True or record.get("is_key_event") is False:
        return False
    record_id = str(record.get("record_id") or "").lower()
    if record_id.startswith("noise-") or "-noise-" in record_id:
        return False
    event_type = str(record.get("event_type") or "").lower()
    if event_type in _OPERATIONAL_EVENT_TYPES:
        return False
    if event_type == "login" and str(record.get("result") or "").lower() == "success":
        return False
    if record.get("is_key_event") is True:
        return True
    if record.get("is_conflict_seed") is True:
        return True
    action = str(record.get("action") or "").lower()
    if action in {
        "upload",
        "archive",
        "network_connect",
        "process_create",
        "file_access",
    }:
        return True
    return _as_int(record.get("bytes_out")) >= 1_000_000


def _record_time(record: dict[str, Any]) -> datetime | None:
    raw = record.get("logged_at") or record.get("occurred_at") or record.get("timestamp")
    if isinstance(raw, datetime):
        parsed = raw
    elif isinstance(raw, str):
        try:
            parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        except ValueError:
            return None
    else:
        raw_ms = record.get("timestampMs")
        if isinstance(raw_ms, int) and not isinstance(raw_ms, bool) and raw_ms > 0:
            return datetime.fromtimestamp(raw_ms / 1000.0, tz=UTC)
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed


def _probe_event_id(record: dict[str, Any]) -> str:
    for key in ("eventId", "event_id"):
        value = record.get(key)
        if isinstance(value, str) and value.strip():
            if key == "event_id" and not _looks_like_probe(record):
                continue
            return value.strip()
    return ""


def _looks_like_probe(record: dict[str, Any]) -> bool:
    if str(record.get("source_type") or "").strip() in {"ohos_probe", "ohos_edr_probe"}:
        return True
    if record.get("msgType") == "SECURITY_EVENT":
        return True
    return isinstance(record.get("deviceId"), str) and bool(str(record.get("deviceId")).strip())


def _singleton_id(record: dict[str, Any]) -> str:
    for key in ("record_id", "event_id", "eventId"):
        value = record.get(key)
        if value is not None and str(value).strip():
            return str(value).strip()
    encoded = json.dumps(record, ensure_ascii=True, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def _group_source_type(records: list[dict[str, Any]]) -> str:
    """Keep a declared source. Untagged probe records are not labeled file."""
    declared: list[str] = []
    for record in records:
        value = str(record.get("source_type") or "").strip()
        if not value and _probe_event_id(record):
            value = "ohos_probe"
        if value and value not in declared:
            declared.append(value)
    if len(declared) == 1:
        return declared[0]
    if declared:
        return "mixed"
    return "file"


def _primary_entities(record: dict[str, Any]) -> list[str]:
    entities: list[str] = []
    for key in _ENTITY_KEYS:
        value = record.get(key)
        if value is not None and str(value).strip():
            entities.append(f"{key}:{str(value).strip()}")
    event_name = record.get("event_name") or record.get("action") or record.get("event_type")
    if event_name is not None and str(event_name).strip():
        entities.append(f"event:{str(event_name).strip()}")
    if not entities:
        record_id = record.get("record_id") or record.get("event_id")
        if record_id is not None and str(record_id).strip():
            entities.append(f"record:{str(record_id).strip()}")
    return sorted(set(entities))


def _alert_type(records: list[dict[str, Any]]) -> str:
    channels = {str(record.get("channel") or "").lower() for record in records}
    actions = {str(record.get("action") or "").lower() for record in records}
    if "dns" in channels or "network" in channels or "upload" in actions:
        return EventType.A3_NETWORK.value
    if "file" in channels or "dlp" in channels:
        return EventType.A2_FILE.value
    if "endpoint" in channels:
        return EventType.A1_PROCESS.value
    return EventType.A9_SYS_LOG.value


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0
