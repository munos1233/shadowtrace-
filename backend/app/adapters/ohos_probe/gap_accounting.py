"""只读取已入库的设备缺口。历史累计值、不同计量单位和上行拒收不相加。"""

from __future__ import annotations

import errno
import re

from sqlalchemy import literal_column, select

from app.adapters.ohos_probe.coverage import epoch_ms
from app.adapters.ohos_probe.telemetry_rollup import expand_telemetry
from app.db.models import SourceObject as Source

LIMIT = 64
_AUDIT = {
    "audit_group_full": ("rejected_record", True),
    "audit_group_evict": ("pending_group", True),
    "audit_group_closed": ("pending_group", True),
    "audit_connect_deferred_drop": ("connect_hint", True),
    "audit_datagram_invalid": ("invalid_datagram", True),
    "audit_datagram_truncated": ("truncated_datagram", True),
    "audit_sender_rejected": ("rejected_sender", False),
    "audit_receive_error": ("receive_failure", False),
    "audit_record_invalid": ("invalid_record", True),
    "audit_group_timeout": ("timed_out_group", False),
    "audit_lost": ("kernel_record", True),
    "audit_lost_reset": ("counter_reset", False),
    "audit_activity_userspace_budget": ("activity_sample", True),
    "audit_socket_overrun": ("overrun_notice", False),
    "audit_read_capped": ("read_round", False),
}
_FILE = {
    "file_identity_budget": ("identity_snapshot", False),
    "file_identity_unavailable": ("identity_snapshot", False),
    "file_pair_hint_evicted": ("pair_hint", False),
    "watch_recovered": ("recovered_watch", False),
    "watch_unavailable": ("failed_attempt", False),
    "canary_unavailable": ("failed_attempt", False),
    "extended_rate": ("filtered_record", True),
    "inotify_batch_limit": ("filtered_record", True),
    "queue_overflow": ("overrun_notice", False),
    **dict.fromkeys(
        (
            "watch_limit",
            "watch_path_limit",
            "watch_depth_limit",
            "watch_scan_queue",
            "watch_scan_entries",
            "inotify_pair_limit",
            "directory_discovery_limit",
        ),
        ("limit_hit", False),
    ),
}
_SPECS = {"KERNEL_AUDIT": _AUDIT, "KERNEL_INOTIFY": _FILE}


def _code(value):
    return value if isinstance(value, str) and re.fullmatch("[a-zA-Z0-9_]{1,96}", value) else None


def _number(value, maximum=2**53 - 1):
    return value if type(value) is int and 0 <= value <= maximum else None


def _directory(value):
    if (
        isinstance(value, str)
        and value.startswith("/")
        and value.isprintable()
        and len(value.encode()) <= 512
        and not any(x in ("", ".", "..") for x in value.split("/")[1:])
    ):
        return value
    return None


def _location(frame, payload):
    # 脱敏或截断后的目录不能当成准确落点，拒权只依据端侧 errno。
    detection = frame.get("detection")
    if not isinstance(detection, dict):
        return {}
    for field in ("lossyFields", "sanitizedFields"):
        flags = detection.get(field, [])
        if not isinstance(flags, list) or any(
            not isinstance(key, str)
            or key.split(".")[-1] in {"root", "directory", "scopeEntry"}
            or "sampleDirectories" in key
            for key in flags
        ):
            return {}
    root = _directory(payload.get("root"))
    directory = _directory(payload.get("directory"))
    if not root:
        return {}
    error = _number(payload.get("errorCode"), 4095)
    result = {
        "root": root,
        "generation": _number(payload.get("rootGeneration")),
        "operation": _code(payload.get("operation")),
        "error": error,
        "permission_denied": error in (errno.EPERM, errno.EACCES),
    }
    state = payload.get("watchState")
    if state is None:
        if (
            payload.get("locationKnown", True) is not True
            or payload.get("locationTruncated") is True
            or not directory
            or not (directory == root or directory.startswith(root + "/"))
        ):
            return {}
        return dict(result, directory=directory)

    size = _number(payload.get("locationCount"), 2**31 - 1)
    first, last = epoch_ms(payload.get("firstFailureMs")), epoch_ms(payload.get("lastFailureMs"))
    attempts = _number(payload.get("attemptsSinceFailure"))
    recovery = state == "recovered"
    if (
        state not in ("opened", "changed", "ongoing", "recovered")
        or payload.get("reason") not in ("watch_limit", "watch_unavailable", "watch_recovered")
        or recovery != (payload.get("reason") == "watch_recovered")
        or not size
        or not result["generation"]
        or not first
        or not last
        or last < first
        or not attempts
        or attempts < size
        or payload.get("locationKnown") is not (size == 1)
        or payload.get("locationTruncated") is not (size > 4)
    ):
        return {}
    samples = [directory] if size == 1 else payload.get("sampleDirectories")
    if not isinstance(samples, list) or len(samples) != min(4, size):
        return {}
    user = payload.get("scopeEntry") if root == "/data/app/el2" else None
    for path in samples:
        if not _directory(path) or not (path == root or path.startswith(root + "/")):
            return {}
        if root == "/data/app/el2":
            part = path[len(root) + 1 :].split("/", 1)[0]
            if part != user or len(part) > 10 or (part and not (part.isascii() and part.isdigit())):
                return {}
    if recovery:
        result.update(
            previous_error=_number(payload.get("previousError"), 4095),
            error=None,
            permission_denied=False,
        )
    if size == 1:
        result["directory"] = directory
    else:
        result["samples"] = samples
    return dict(
        result,
        state=state,
        locations=size,
        user_id=user or None,
        first_failure_ms=first,
        last_failure_ms=last,
        attempts=attempts,
    )


def _present(row, layer, device, *, detail=None):
    frame = row.raw_payload if detail is None else detail
    payload = frame.get("payload")
    if frame.get("deviceId") != device or not isinstance(payload, dict):
        return None
    reason = _code(payload.get("reason"))
    start = epoch_ms(payload.get("gapFromMs"))
    end = epoch_ms(payload.get("gapToMs"))
    interval = bool(start and end and start <= end)
    result = {
        "id": row.source_record_id,
        "source": layer,
        "reason": reason or "unknown",
        "recorded_ms": int(row.ingested_at.timestamp() * 1000) if row.ingested_at else None,
        "from_ms": start if interval else None,
        "to_ms": end if interval else None,
        "reported_ms": epoch_ms(frame.get("timestampMs")),
        "location_truncated": payload.get("locationTruncated") is True,
    }
    if layer == "KERNEL_INOTIFY":
        result.update(_location(frame, payload))
    spec = _SPECS[layer].get(reason)
    count = _number(payload.get("count"))
    dropped = _number(payload.get("dropped"))
    # 旧版内核 lost 已取差，watch_unavailable 已独立交换。旧用户态 Audit 共用跨原因累计数。
    if dropped and not {"countMode", "countUnit", "count", "lostCountKnown"}.intersection(payload):
        if spec and reason in {"audit_lost", "watch_unavailable"}:
            result.update(count=dropped, unit=spec[0], lost_count_known=spec[1], legacy=True)
        elif layer == "KERNEL_AUDIT" and spec:
            result["legacy_reported"] = dropped
        return result
    if (
        not interval
        or not count
        or not spec
        or payload.get("countMode") != "delta"
        or spec[0] != payload.get("countUnit")
        or spec[1] is not payload.get("lostCountKnown")
        or dropped != (count if spec[1] else 0)
    ):
        return result
    if reason == "audit_activity_userspace_budget":
        pressure, capacity = (
            _number(payload.get("pressureCount")),
            _number(payload.get("capacityCount")),
        )
        if pressure is None or capacity is None or pressure + capacity != count:
            return result
        result.update(pressure=pressure, capacity=capacity)
    return dict(result, count=count, unit=spec[0], lost_count_known=spec[1])


def gap_query(tenant, device, layer):
    # 使用部分索引，分源取最近入库的记录。单独取一条判断是否还有更早的记录。
    return (
        select(Source.source_record_id, Source.ingested_at, Source.raw_payload)
        .where(
            Source.source_tenant_id == tenant,
            Source.connector_id == device,
            literal_column(
                "source_kind='alert' AND source_product IN ('ohos_edr_probe','ohos_probe') "
                "AND raw_payload#>>'{source,eventName}'='COLLECTOR_GAP' "
                "AND raw_payload#>>'{source,layer}' IN ('KERNEL_AUDIT','KERNEL_INOTIFY')"
            ),
            literal_column("raw_payload#>>'{source,layer}'") == layer,
        )
        .order_by(Source.ingested_at.desc(), Source.source_record_id.desc())
        .limit(LIMIT + 1)
    )


async def recent_collector_gaps(db, tenant: str, device: str):
    items = []
    truncated = []
    for layer in _SPECS:
        rows = (await db.execute(gap_query(tenant, device, layer))).all()
        # 原上限按逻辑记录计算。逐帧有界展开，保留原到达顺序，汇总头与明细不重复相加。
        recent = []
        for row in rows:
            details = expand_telemetry(row.raw_payload)
            if details:
                for index in reversed(range(len(details))):
                    item = _present(row, layer, device, detail=details[index])
                    if item:
                        item["id"] = f"{row.source_record_id}#{index}"
                        item["source_event_id"] = details[index]["eventId"]
                        recent.append(item)
            elif item := _present(row, layer, device):
                recent.append(item)
            if len(recent) > LIMIT:
                truncated.append(layer)
                break
        items.extend(recent[:LIMIT])
    items.sort(key=lambda item: item["recorded_ms"] or 0, reverse=True)
    return {"items": items, "truncated_sources": truncated, "limit_per_source": LIMIT}
