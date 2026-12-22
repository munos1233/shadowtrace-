"""按端侧的受限增量协议还原逻辑观测。明细不能覆盖身份、规则和来源，也不单独入库或 ACK。"""

from __future__ import annotations

from app.adapters.ohos_probe.coverage import epoch_ms
from app.adapters.ohos_probe.event_clock import anchor

_FIELDS = {
    "watch_delta": frozenset(
        {
            "count",
            "gapFromMs",
            "gapToMs",
            "directory",
            "sampleDirectories",
            "firstFailureMs",
            "lastFailureMs",
            "attemptsSinceFailure",
            "locationCount",
            "locationKnown",
            "locationTruncated",
        }
    ),
    "budget_delta": frozenset({"dropped"}),
    "selinux_repeat": frozenset({"loggedAtMs", "windowFirstMs", "windowLastMs"}),
}
META = frozenset(
    {
        "telemetryClass",
        "telemetryParts",
        "telemetryRecords",
        "telemetryFirstMs",
        "telemetryLastMs",
    }
)


def _positive(value):
    return type(value) is int and 0 < value < 2**53


def _matches(frame, payload, kind):
    source = frame.get("source")
    subject = frame.get("subject")
    detection = frame.get("detection")
    if not all(isinstance(x, dict) for x in (source, subject, detection)):
        return False
    if (
        frame.get("category") != "A9_SYS_LOG"
        or frame.get("schemaVersion") != "1.1"
        or "execRevision" in frame
        or not frame.get("bootId")
        or not frame.get("processObserverId")
        or subject.get("pid") != -1
        or subject.get("uid") != -1
        or any(subject.get(k) for k in ("bundleName", "exePath", "cmdline", "tokenId"))
        or subject.get("execGen") != 0
        or subject.get("startTicks") != 0
        or detection.get("severity") != "MEDIUM"
        or detection.get("iocMatched") is not False
        or any(
            detection.get(k)
            for k in (
                "ruleMatched",
                "priorityDelivery",
                "ruleId",
                "ruleIds",
                "detail",
                "confidence",
                "lossyFields",
                "sanitizedFields",
            )
        )
    ):
        return False
    src = (source.get("layer"), source.get("domain"), source.get("eventName"))
    if kind == "selinux_repeat":
        return src == ("HILOG", "SELINUX", "HILOG_SELINUX_DENIED") and "reportedPid" not in payload
    if src[1:] != ("COLLECTOR", "COLLECTOR_GAP"):
        return False
    reason = payload.get("reason")
    if kind == "budget_delta":
        return (src[0], reason) in (
            ("KERNEL_PROCFS", "writer_truncated"),
            ("SIGNATURE", "signature_budget"),
        )
    return (
        src[0] == "KERNEL_INOTIFY"
        and payload.get("countMode") == "delta"
        and payload.get("lostCountKnown") is False
        and type(payload.get("dropped")) is int
        and payload["dropped"] == 0
        and (reason, payload.get("countUnit"), payload.get("watchState"))
        in (
            ("watch_unavailable", "failed_attempt", "ongoing"),
            ("watch_limit", "limit_hit", "ongoing"),
            ("watch_scan_queue", "limit_hit", None),
        )
    )


def expand_telemetry(frame: dict) -> list[dict]:
    """仅返回完整且守恒的明细。无汇总或明细损坏时由调用方按单帧处理。"""
    p = frame.get("payload")
    if not isinstance(p, dict):
        return []
    kind, parts = p.get("telemetryClass"), p.get("telemetryParts")
    if (
        not isinstance(kind, str)
        or kind not in _FIELDS
        or not isinstance(parts, list)
        or not 2 <= len(parts) <= 12
        or not _positive(p.get("telemetryRecords"))
        or p["telemetryRecords"] != len(parts)
        or not _matches(frame, p, kind)
    ):
        return []
    first = epoch_ms(frame.get("timestampMs"))
    if not first or first != epoch_ms(p.get("telemetryFirstMs")):
        return []
    fields = _FIELDS[kind]
    common = {k: v for k, v in p.items() if k not in META and k not in fields}
    rows, ids = [], set()
    previous = first
    count = windows = 0
    starts, ends = [], []
    part_keys = {"values", "eventId", "timestampMs", "windowAggCount"}
    base = anchor(frame.get("eventClock"))
    if "eventClock" in frame:
        if not base or len(frame["eventClock"]) != 3:
            return []
        part_keys.add("clockDeltaMs")
    for part in parts:
        if not isinstance(part, dict) or part.keys() != part_keys:
            return []
        clock = {}
        if base:
            delta = part["clockDeltaMs"]
            if (not isinstance(delta, list) or len(delta) != 2
                    or any(type(value) is not int for value in delta)
                    or (not rows and delta != [0, 0])):
                return []
            wall = epoch_ms(base[0] + delta[0])
            mono = epoch_ms(base[1] + delta[1])
            if not wall or not mono:
                return []
            clock["eventClock"] = {"wallMs": wall, "monoMs": mono, "segment": base[2]}
        values, event_id = part["values"], part["eventId"]
        stamp, n = epoch_ms(part["timestampMs"]), part["windowAggCount"]
        if (
            not isinstance(values, dict)
            or not fields.issuperset(values)
            or not isinstance(event_id, str)
            or not event_id
            or len(event_id) > 256
            or event_id in ids
            or not stamp
            or stamp < previous
            or stamp - first > 120_000
            or stamp // 600_000 != first // 600_000
            or not _positive(n)
            or (kind != "selinux_repeat" and n != 1)
            or (not rows and (stamp != first or event_id != frame.get("eventId")))
        ):
            return []
        if kind == "watch_delta":
            start, end = epoch_ms(values.get("gapFromMs")), epoch_ms(values.get("gapToMs"))
            if not start or not end or start > end or not _positive(values.get("count")):
                return []
            starts.append(start)
            ends.append(end)
            count += values["count"]
        elif kind == "budget_delta":
            if not _positive(values.get("dropped")):
                return []
            count += values["dropped"]
        else:
            start = epoch_ms(values.get("windowFirstMs", stamp))
            end = epoch_ms(values.get("windowLastMs", stamp))
            if (
                not epoch_ms(values.get("loggedAtMs"))
                or not start
                or not end
                or not start <= stamp <= end
            ):
                return []
            starts.append(start)
            ends.append(end)
        ids.add(event_id)
        windows += n
        previous = stamp
        rows.append(
            dict(
                frame,
                **clock,
                eventId=event_id,
                timestampMs=stamp,
                windowAggCount=n,
                payload=common | values,
            )
        )
    if (
        epoch_ms(p.get("telemetryLastMs")) != previous
        or not _positive(frame.get("windowAggCount"))
        or windows != frame["windowAggCount"]
        or windows > 2**32 - 1
    ):
        return []
    if kind != "selinux_repeat":
        total = p.get("count" if kind == "watch_delta" else "dropped")
        if not _positive(total) or count != total:
            return []
    if kind == "selinux_repeat" and p.get("loggedAtMs") != rows[0]["payload"]["loggedAtMs"]:
        return []
    if starts:
        left, right = (
            ("gapFromMs", "gapToMs") if kind == "watch_delta" else ("windowFirstMs", "windowLastMs")
        )
        if epoch_ms(p.get(left)) != min(starts) or epoch_ms(p.get(right)) != max(ends):
            return []
    return rows
