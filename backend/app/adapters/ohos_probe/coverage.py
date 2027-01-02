"""从探针心跳投影采集覆盖，保持采集状态、数据年龄和断连相互独立。"""

from __future__ import annotations

import errno
import re
from itertools import islice
from typing import Any

HEARTBEAT_STALE_MS = 90_000
MAX_CLOCK_SKEW_MS = 300_000
MAX_EPOCH_MS = 253402300799999
_DENIED = frozenset({errno.EPERM, errno.EACCES})
_WATCH_ROOT_LIMIT = 24
_WATCH_SCOPE_LIMIT = 64
_BUSINESS_WAIT_LIMIT = 128
_CANARY_LIMIT = 4
_UPLINK_LANES = ("normal", "medium", "gap", "alert", "receipt")
_FRAMEWORK = {
    "HISYSEVENT": "hisyseventRegistered",
    "CES": "cesSubscribed",
    "PRIVACY_CBK": "privacyRegistered",
}
_PERIODIC = {
    "KERNEL_AUDIT": HEARTBEAT_STALE_MS,
    "HILOG": HEARTBEAT_STALE_MS,
    "BMS_INVENTORY": 7_200_000,
    "NET_SNAPSHOT": 600_000,
}
_KNOWN = (
    "KERNEL_INOTIFY",
    "KERNEL_AUDIT",
    "KERNEL_NETLINK",
    "KERNEL_PROCFS",
    "KERNEL_KMSG",
    "HILOG",
    "HISYSEVENT",
    "CES",
    "PRIVACY_CBK",
    "SYSPARA_WATCHER",
    "BMS_INVENTORY",
    "NET_SNAPSHOT",
    "SELF_INTEGRITY",
    "OHOS_INNERAPI",
)


def epoch_ms(value: Any) -> int | None:
    return value if type(value) is int and 0 < value <= MAX_EPOCH_MS else None


def _object(value: Any) -> dict:
    return value if isinstance(value, dict) else {}


def _rows(value: Any, limit: int) -> list[dict]:
    return (
        [row for row in value[:limit] if isinstance(row, dict)] if isinstance(value, list) else []
    )


def _number(value: Any, *, maximum: int = 2**53 - 1) -> int | None:
    return value if type(value) is int and 0 <= value <= maximum else None


def _string(value: Any, limit: int = 512) -> str | None:
    return value[:limit] if isinstance(value, str) and value else None


def _flag(value: Any) -> bool | None:
    return value if type(value) is bool else None


def _permission_denied(error: Any) -> bool:
    return type(error) is int and abs(error) in _DENIED


def _interval(start: Any, end: Any, reason: Any = None, *, allow_open: bool = False) -> dict | None:
    start_ms, end_ms = epoch_ms(start), epoch_ms(end)
    if end_ms is None:
        # P1-12：进行中的开放缺口（有起点、无终点）不得退化为 None 而被历史闭合缺口掩盖。
        if allow_open and start_ms is not None:
            return {"from_ms": start_ms, "to_ms": None, "open": True, "reason": _string(reason, 96)}
        return None
    return {
        "from_ms": start_ms if start_ms is not None and start_ms <= end_ms else None,
        "to_ms": end_ms,
        "reason": _string(reason, 96),
    }


def _app_counts(row: dict) -> dict:
    user = row.get("userId")
    if (
        row.get("root") != "/data/app/el2"
        or not isinstance(user, str)
        or len(user) > 10
        or not user.isascii()
        or not user.isdigit()
        or user != row.get("entry")
    ):
        return {}
    count = _number(row.get("watchedApps"), maximum=512)
    total = _number(row.get("watchedDirectories"), maximum=512)
    if count is None or total is None or count > total:
        return {}
    if count == 0:
        return {"watched_apps": 0}
    if (_number(row.get("maxWatchedDepth"), maximum=8) or 0) < 3:
        return {}
    low = _number(row.get("minAppWatches"), maximum=total)
    high = _number(row.get("maxAppWatches"), maximum=total)
    if (
        not low
        or not high
        or low > high
        or low * (count - 1) + high > total
        or (count == 1 and high != low)
    ):
        return {}
    return {"watched_apps": count, "min_app_watches": low, "max_app_watches": high}


def _rotation(value: Any, uncovered: int) -> dict | None:
    """只接收当前代的调度统计。旧心跳缺字段时不推断已达标。"""
    row = _object(value)
    target = _number(row.get("targetMs"))
    oldest = _number(row.get("oldestMs"))
    peak = _number(row.get("peakMs"))
    waiting = _number(row.get("waiting"), maximum=uncovered)
    if not target or waiting is None or oldest is None or peak is None or oldest > peak:
        return None
    overdue = _number(row.get("overdue"), maximum=waiting)
    never = _number(row.get("neverAdmitted"), maximum=waiting)
    if overdue is None or never is None or (oldest and not waiting) or bool(overdue) != (oldest > target):
        return None
    return dict(target_ms=target, oldest_ms=oldest, peak_ms=peak,
                waiting=waiting, overdue=overdue, never_admitted=never)


def _hap_users(raw: dict) -> list[dict]:
    users = {}
    for row in _rows(raw.get("hapUsers"), _WATCH_SCOPE_LIMIT):
        user = row.get("userId")
        if not isinstance(user, str) or len(user) > 10 or not user.isascii() or not user.isdigit():
            continue
        counts = {
            key: _number(row.get(raw_key), maximum=limit)
            for key, raw_key, limit in (
                ("observed_apps", "observedApps", 1024),
                ("watched_apps", "watchedApps", 512),
                ("observed_directories", "observedDirectories", 1024),
                ("watched_directories", "watchedDirectories", 512),
                ("business_directories", "businessDirectories", 1024),
                ("watched_business_directories", "watchedBusinessDirectories", 512),
            )
        }
        if None in counts.values():
            continue
        if not (
            counts["watched_apps"] <= counts["observed_apps"] <= counts["observed_directories"]
            and counts["watched_apps"]
            <= counts["watched_directories"]
            <= counts["observed_directories"]
            and counts["watched_business_directories"]
            <= counts["business_directories"]
            <= counts["observed_directories"]
            and counts["watched_business_directories"] <= counts["watched_directories"]
        ):
            continue
        patrol = {
            key: _number(row.get(raw_key), maximum=1024)
            for key, raw_key in (
                ("branches", "branches"), ("watched_branches", "watchedBranches"),
                ("ordinary_directories", "ordinaryDirectories"),
                ("watched_ordinary_directories", "watchedOrdinaryDirectories"),
                ("patrol_quota_never_admitted", "patrolQuotaNeverAdmitted"),
            )
        }
        age = _number(row.get("patrolQuotaWaitMs"))
        if age is not None and None not in patrol.values():
            total = patrol["branches"] + patrol["ordinary_directories"]
            live = patrol["watched_branches"] + patrol["watched_ordinary_directories"]
            if (
                patrol["watched_branches"] <= patrol["branches"]
                and patrol["watched_ordinary_directories"] <= patrol["ordinary_directories"]
                and total + counts["business_directories"] <= counts["observed_directories"]
                and live + counts["watched_business_directories"] <= counts["watched_directories"]
                and patrol["patrol_quota_never_admitted"] <= total - live
            ):
                counts.update(patrol, patrol_quota_wait_ms=age)
                rotation = _rotation(row.get("patrolRotation"), total - live)
                if rotation and rotation["waiting"] >= rotation["never_admitted"] >= patrol["patrol_quota_never_admitted"]:
                    counts["patrol_rotation"] = rotation
        reasons = {
            "business_" + name.lower(): _number(row.get("business" + name), maximum=1024)
            for name in ("Quota", "Denied", "Missing", "Pending", "Failed")
        }
        waiting, peak = _number(row.get("uncoveredAgeMs")), _number(row.get("maxUncoveredMs"))
        if (
            None not in reasons.values()
            and sum(reasons.values()) == counts["business_directories"] - counts["watched_business_directories"]
            and waiting is not None and peak is not None and waiting <= peak
        ):
            counts.update(reasons, uncovered_age_ms=waiting, max_uncovered_ms=peak,
                          last_business_recovery_ms=epoch_ms(row.get("lastBusinessRecoveryMs")))
            rotation = _rotation(row.get("businessRotation"), reasons["business_quota"] + reasons["business_pending"])
            if rotation and rotation["oldest_ms"] <= waiting and rotation["peak_ms"] <= peak:
                counts["business_rotation"] = rotation
        users[user] = dict(
            counts, user_id=user, oldest_patrol_age_ms=_number(row.get("oldestPatrolAgeMs"))
        )
    return list(users.values())


def _business_waits(raw: dict) -> list[dict]:
    waits = []
    for row in _rows(raw.get("businessWaits"), _BUSINESS_WAIT_LIMIT):
        user, state, kind = row.get("userId"), row.get("state"), row.get("kind")
        if not isinstance(user, str) or len(user) > 10 or not user.isascii() or not user.isdigit():
            continue
        if state not in ("watched", "recovered", "quota", "pending", "denied", "missing", "failed"):
            continue
        if kind not in ("files", "documents", "Documents", "database", "preferences"):
            continue
        app, directory = _number(row.get("appId")), _number(row.get("directoryId"))
        age, peak = _number(row.get("uncoveredAgeMs")), _number(row.get("maxUncoveredMs"))
        app_age, app_peak = _number(row.get("appUncoveredAgeMs")), _number(row.get("appMaxUncoveredMs"))
        if not app or not directory or None in (age, peak, app_age, app_peak):
            continue
        if not (age <= peak <= app_peak and age <= app_age <= app_peak):
            continue
        periods = []
        for reason in ("quota", "denied", "missing"):
            period = _object(_object(row.get("recentPeriods")).get(reason))
            ended, duration = epoch_ms(period.get("endedMs")), _number(period.get("durationMs"))
            if ended and duration is not None and duration <= peak:
                periods.append({"state": reason, "ended_ms": ended, "duration_ms": duration})
        waits.append({
            "recent_periods": periods,
            "user_id": user, "app_id": app, "directory_id": directory, "kind": kind,
            "state": state, "state_age_ms": _number(row.get("stateAgeMs")),
            "uncovered_age_ms": age, "max_uncovered_ms": peak,
            "app_uncovered_age_ms": app_age, "app_max_uncovered_ms": app_peak,
            "last_recovery_ms": epoch_ms(row.get("lastRecoveryMs")), "error": _number(row.get("error")),
        })
    return waits


def _file_view(raw: dict) -> dict | None:
    if not raw:
        return None
    roots = []
    root_rows = raw.get("roots")
    scope_rows = raw.get("scopes")
    failure_rows = raw.get("lastFailures")
    canary_rows = raw.get("canaries")
    for row in _rows(root_rows, _WATCH_ROOT_LIMIT):
        root = _string(row.get("root"))
        if root is None:
            continue
        active = row.get("rootWatched")
        count = _number(row.get("watchedDirectories"), maximum=512)
        error = _number(row.get("openError"))
        bundle = root == "/data/app/el1/bundle/public"
        label = row.get("labelState") if bundle else None
        if label not in ("expected", "generic_el1", "other", "unverified"):
            label = None
        resync = _flag(row.get("inventoryRecheckRequired")) if bundle else None
        hap = root == "/data/app/el2"
        observed = _number(row.get("observedDirectories"), maximum=1024) if hap else None
        complete = _flag(row.get("demandComplete")) if hap else None
        if complete and (observed is None or count != observed or active is not True or error):
            complete = False
        status = (
            "permission_denied"
            if _permission_denied(error)
            else "missing"
            if error == errno.ENOENT
            else "unavailable"
            if error
            else "partial"
            if row.get("partial") is True
            or complete is False
            or resync
            or label in ("generic_el1", "other")
            else "watched"
            if active is True
            else "partial"
            if count
            else "not_watched"
            if active is False
            else "unknown"
        )
        roots.append(
            {
                "root": root,
                "status": status,
                "open_error": error,
                "watched_directories": count,
                "watch_limit": _number(row.get("watchLimit"), maximum=512),
                "depth_limit": _number(row.get("depthLimit")),
                "generation": _number(row.get("rootGeneration")),
                "borrow_limit": _number(row.get("borrowLimit"), maximum=512) if hap else None,
                "borrowed": _number(row.get("borrowedWatches"), maximum=512) if hap else None,
                "observed_directories": observed,
                "demand_complete": complete,
                "label_state": label,
                "label_error": _number(row.get("labelError"), maximum=4095) if bundle else None,
                "inventory_recheck_required": resync,
            }
        )
    scopes = [
        {
            "root": root,
            "entry": _string(row.get("entry"), 128),
            "user_id": _string(row.get("userId"), 32),
            "device": _number(row.get("device")),
            "mount_id": _number(row.get("mountId")),
            "watched_directories": _number(row.get("watchedDirectories"), maximum=512),
            "max_watched_depth": _number(row.get("maxWatchedDepth")),
            **_app_counts(row),
        }
        for row in _rows(scope_rows, _WATCH_SCOPE_LIMIT)
        if (root := _string(row.get("root"))) is not None
    ]
    failures = []
    for row in _rows(failure_rows, _WATCH_SCOPE_LIMIT):
        root = _string(row.get("root"))
        error = _number(row.get("lastError"))
        if root is None or not error:
            continue
        entry = _string(row.get("entry"), 128)
        failures.append(
            {
                "root": root,
                "entry": entry,
                "user_id": entry
                if root == "/data/app/el2" and entry and entry.isascii() and entry.isdigit()
                else None,
                "last_error": error,
                "permission_denied": _permission_denied(error),
            }
        )
    truncated = raw.get("truncated") is True or any(
        isinstance(rows, list) and len(rows) > limit
        for rows, limit in (
            (root_rows, _WATCH_ROOT_LIMIT),
            (scope_rows, _WATCH_SCOPE_LIMIT),
            (raw.get("hapUsers"), _WATCH_SCOPE_LIMIT),
            (failure_rows, _WATCH_SCOPE_LIMIT),
            (canary_rows, _CANARY_LIMIT),
        )
    )
    return {
        "available": _flag(raw.get("available")),
        "sampled_at_ms": epoch_ms(raw.get("sampledAtMs")),
        # P1-02：采样暂停与预算不可见根须 surfaced，不得把 partial/暂停投成正常 watched。
        "sampling_paused": _flag(raw.get("samplingPaused")),
        "last_patrol_ms": epoch_ms(raw.get("lastPatrolMs")),
        "next_patrol_ms": epoch_ms(raw.get("nextPatrolMs")),
        "invisible_roots": [
            name for item in islice(raw["invisibleRoots"], _WATCH_ROOT_LIMIT)
            if (name := _string(item if isinstance(item, str) else _object(item).get("root")))
        ] if isinstance(raw.get("invisibleRoots"), list) else [],
        "watch_limit": _number(raw.get("watchLimit"), maximum=512),
        "extended_watch_limit": _number(raw.get("extendedWatchLimit"), maximum=512),
        "extended_watches": _number(raw.get("extendedWatches"), maximum=512),
        "hap_reclaims": _number(raw.get("hapReclaims")),
        "loan_returns": _number(raw.get("loanReturns")),
        "hap_users": _hap_users(raw),
        "business_waits": _business_waits(raw),
        "business_waits_omitted": _number(raw.get("businessWaitsOmitted"), maximum=1024),
        "deferred_hap_scans": _number(raw.get("deferredHapScans"), maximum=8),
        "pending_scans": _number(raw.get("pendingScans")),
        "truncated": truncated,
        "roots": roots,
        "scopes": scopes,
        "last_failures": failures,
        "canaries": [
            {
                "path": path,
                "parent_watched": _flag(row.get("parentWatched")),
                "business": _flag(row.get("business")),
                "seed_changed": (
                    _flag(row.get("seedChanged")) if row.get("business") is True
                    and row.get("known") is True and row.get("present") is True else None
                ),
                "present": _flag(row.get("present")) if row.get("known") is True else None,
                "open_error": _number(row.get("openError")),
            }
            for row in _rows(canary_rows, _CANARY_LIMIT)
            if (path := _string(row.get("path"))) is not None
        ],
    }


def _audit_scope(raw: Any) -> dict | None:
    if not isinstance(raw, dict):
        return None
    uid = raw.get("execMmapUid")
    return {
        "file_root": _string(raw.get("fileRoot")) if isinstance(raw.get("fileRoot"), str) else None,
        "file_enabled": bool(raw["fileRoot"]) if isinstance(raw.get("fileRoot"), str) else None,
        "image_root": _string(raw.get("imageRoot"))
        if isinstance(raw.get("imageRoot"), str)
        else None,
        "image_enabled": bool(raw["imageRoot"]) if isinstance(raw.get("imageRoot"), str) else None,
        "exec_mmap_uid": _number(uid, maximum=2**31 - 1),
        "exec_mmap_enabled": uid >= 0 if type(uid) is int and -1 <= uid < 2**31 else None,
        "ptrace_attach": _flag(raw.get("ptraceAttach")),
        "architectures": [
            name
            for name in raw["architectures"][:4]
            if isinstance(name, str) and name in ("aarch64", "arm")
        ]
        if isinstance(raw.get("architectures"), list)
        else [],
    }


def _audit_wire(raw: dict) -> dict | None:
    # 仅展示本次探针进程快照。旧心跳没有计数，缺字段或不守恒时不能补零。
    fields = {
        "received": "received",
        "legacy_unicast": "legacyUnicast",
        "standard": "standard",
        "invalid": "invalid",
        "truncated": "truncated",
        "sender_rejected": "senderRejected",
    }
    counts = {}
    for name, key in fields.items():
        value = _number(raw.get(key))
        if value is None:
            return None
        counts[name] = value
    if counts["received"] != sum(value for key, value in counts.items() if key != "received"):
        return None
    # 拼接数据报可含多条记录，控制回复不计入业务记录。两个口径分开展示。
    counts["serial_records"] = _number(raw.get("serialRecords"))
    counts["invalid_records"] = _number(raw.get("invalidRecords"))
    return counts


def _audit_view(raw: dict) -> dict | None:
    if not raw:
        return None
    sampled = epoch_ms(raw.get("sampledAtMs"))
    steady = _number(raw.get("sampledSteadyMs"))

    def wall_time(value: Any) -> int | None:
        offset = _number(value)
        if sampled is None or steady is None or offset is None or offset > steady:
            return None
        return epoch_ms(sampled - (steady - offset))

    def project(row: dict) -> dict:
        begin = wall_time(row.get("sinceSteadyMs"))
        end = wall_time(row.get("untilSteadyMs"))
        return {
            "state": _string(row.get("state"), 64) or "unknown",
            "error": row.get("error") if type(row.get("error")) is int else None,
            "from_ms": begin,
            "to_ms": end if end is not None and (begin is None or end >= begin) else None,
            "window_ms": _number(row.get("windowMs")),
            "records_per_second": _number(row.get("kernelRecordsPerSecond")),
            "requested": _audit_scope(row.get("requested")),
            "effective": _audit_scope(row.get("effective")),
        }

    return {
        "sampled_at_ms": sampled,
        "wire": _audit_wire(_object(raw.get("wire"))),
        "current": project(_object(raw.get("current"))),
        "recent_intervals": [project(row) for row in _rows(raw.get("recentIntervals"), 8)],
        "older_intervals_omitted": _number(raw.get("olderIntervalsOmitted")) or 0,
    }


def _work_state(source: str, health: dict) -> str | None:
    if source not in ("KERNEL_PROCFS", "RANSOMWARE_RULE"):
        return None
    value = health.get("workState")
    if value in ("degraded", "paused", "limited", "verifying"):
        return value
    if value == "active" and epoch_ms(health.get("lastWorkSuccessAtMs")):
        return value
    return None


def _source_state(
    source: str, health: dict, framework: dict, files: dict | None, audit: dict | None
) -> str:
    if source == "KERNEL_INOTIFY" and files is not None:
        roots = files["roots"]
        if any(root["status"] == "permission_denied" for root in roots):
            return (
                "degraded"
                if any(root["status"] in ("watched", "partial") for root in roots)
                else "permission_denied"
            )
        if files["available"] is False:
            return "unavailable"
        if any(
            c["business"] is True and (
                c["parent_watched"] is not True or c["present"] is not True
                or c["seed_changed"] is not False or c["open_error"]
            ) for c in files["canaries"]
        ):
            return "degraded"
        if files["available"] is True and roots:
            return (
                "degraded"
                if (
                    files["truncated"]
                    or files["pending_scans"]
                    or files["deferred_hap_scans"]
                    or any(root["status"] != "watched" for root in roots)
                )
                else "enabled"
            )
    if source == "KERNEL_AUDIT" and audit is not None:
        current = audit["current"]
        # 高频规则安装被拒，不代表普通连接审计也被拒。
        if current["state"] == "permission_denied" and current["requested"] is None:
            return "permission_denied"
    registration = framework.get(_FRAMEWORK.get(source, ""))
    if registration is False:
        return "unavailable"
    last_check = epoch_ms(health.get("lastSuccessfulCheckAtMs")) or 0
    last_event = epoch_ms(health.get("lastAcceptedEventAtMs")) or 0
    last_gap = epoch_ms(health.get("lastGapToMs")) or 0
    work = _work_state(source, health)
    # 聚合缺口可能比实际恢复晚一轮到达。只对同一项工作采信实时复核结果。
    work_gap = (
        source == "KERNEL_PROCFS" and health.get("lastGapReason") in
        ("writer_entry_evicted", "writer_truncated", "writer_fd_unavailable", "writer_cpu_clock")
    ) or (
        source == "RANSOMWARE_RULE" and health.get("lastGapReason") in
        ("ransomware_sample_limit", "ransomware_sample_pressure", "ransomware_sample_io")
    )
    if work and (work_gap or not last_gap or last_gap < max(last_check, last_event)):
        return "enabled" if work == "active" else "degraded"
    if last_gap and last_gap >= max(last_check, last_event):
        if health.get("lastGapReason") in ("permission_denied", "source_permission_denied"):
            return "permission_denied"
        if source == "HILOG" and health.get("lastGapReason") in {
            "hilog_request_failed", "hilog_handshake_timeout", "hilog_subscription_rejected",
            "hilog_invalid_frame", "hilog_stream_timeout",
        }:
            return "unavailable"
        return "unavailable" if health.get("lastGapReason") == "source_down" else "degraded"
    return "enabled" if registration is True or last_check or last_event else "unknown"


def _gap_storage(uplink: dict) -> dict | None:
    if uplink.get("available") is not True:
        return None
    source = _object(uplink.get("gapStorage"))
    stats = {
        key: _number(source.get(raw_key))
        for key, raw_key in (
            ("primary_rows", "primaryRows"), ("primary_bytes", "primaryBytes"),
            ("journal_rows", "journalRows"), ("journal_bytes", "journalBytes"),
            ("journal_row_limit", "journalRowLimit"), ("journal_byte_limit", "journalByteLimit"),
            ("stored", "stored"), ("full", "full"), ("duplicates", "duplicates"),
        )
    }
    if None in stats.values():
        return None
    extra = {
        key: _number(source.get(raw))
        for key, raw in (
            ("evidence_rows", "evidenceRows"), ("evidence_bytes", "evidenceBytes"),
            ("evidence_row_limit", "evidenceRowLimit"),
            ("evidence_byte_limit", "evidenceByteLimit"),
        )
    }
    if None not in extra.values():
        stats.update(extra)
    return stats


def collector_unavailable(raw: dict[str, Any]) -> bool:
    # 仅主网关明确报告的失联影响采集。对照网关、单域及旧版不参与判断。
    return _object(_object(raw.get("uplink")).get("primaryGateway")).get("observerLive") is False


def coverage_view(
    raw: dict[str, Any], *, connected: bool, received_at_ms: int | None, now_ms: int
) -> dict[str, Any]:
    """时间戳来自探针。判定心跳是否过期只使用 SOC 接收时间。"""
    source_health = _object(raw.get("sourceHealth"))
    reported = _object(source_health.get("sources"))
    framework = _object(raw.get("framework"))
    files = _file_view(_object(raw.get("fileWatch")))
    audit = _audit_view(_object(raw.get("auditActivity")))
    sampled = epoch_ms(source_health.get("sampledAtMs"))
    heartbeat_age = max(0, now_ms - received_at_ms) if received_at_ms is not None else None
    unavailable = connected and collector_unavailable(raw)
    if not raw:
        heartbeat = "not_reported"
    elif unavailable or not connected or (
        heartbeat_age is not None and heartbeat_age > HEARTBEAT_STALE_MS
    ):
        heartbeat = "stale"
    else:
        heartbeat = "fresh" if heartbeat_age is not None else "age_unknown"
    skew = sampled - received_at_ms if sampled is not None and received_at_ms is not None else None
    clock_untrusted = skew is not None and abs(skew) > MAX_CLOCK_SKEW_MS

    rows = []
    names = (
        dict.fromkeys(
            [
                *_KNOWN,
                *(
                    key
                    for key in islice(reported, 48)
                    if isinstance(key, str) and 0 < len(key) <= 64
                ),
            ]
        )
        if raw
        else {}
    )
    for name in names:
        health = _object(reported.get(name))
        success = epoch_ms(health.get("lastSuccessfulCheckAtMs"))
        accepted = epoch_ms(health.get("lastAcceptedEventAtMs"))
        state = _source_state(name, health, framework, files, audit)
        window = _PERIODIC.get(name)
        # 清单以最后成功查询为准。网络快照只有最近入队证据，其余按事件触发。
        sample = (success or accepted) if name == "NET_SNAPSHOT" else success
        age = None
        if heartbeat == "stale":
            freshness = "stale"
        elif clock_untrusted or (
            sampled is not None and sample is not None and sample > sampled + 1_000
        ):
            freshness = "clock_untrusted"
        elif window is None:
            freshness = "event_driven" if state != "unknown" else "not_reported"
        elif sample is None:
            freshness = "not_reported"
        elif sampled is None or heartbeat_age is None:
            freshness = "age_unknown"
        else:
            age = max(0, sampled - sample) + heartbeat_age
            freshness = "stale" if age > window else "fresh"
        rows.append(
            {
                "source": name,
                "state": state,
                "freshness": freshness,
                "data_age_ms": age,
                "retention_tier": retention_tier(age),
                "retention_action": retention_action(retention_tier(age)),
                "last_success_at_ms": success,
                "work_state": _work_state(name, health),
                "last_work_success_at_ms": epoch_ms(health.get("lastWorkSuccessAtMs")),
                "last_recovered_at_ms": epoch_ms(health.get("lastRecoveryAtMs")),
                "last_accepted_at_ms": accepted,
                "last_gap": _interval(
                    health.get("lastGapFromMs"),
                    health.get("lastGapToMs"),
                    health.get("lastGapReason"),
                ),
                "last_queue_drop": _interval(
                    health.get("lastQueueDropFromMs"), health.get("lastQueueDropToMs")
                ),
                "queue_dropped_total": _number(health.get("queueDroppedTotal")),
            }
        )
    retention_sampling = "full" if any(r["retention_tier"] == "hot" for r in rows) else "aggregated"
    uplink = _object(raw.get("uplink"))
    lanes = _object(uplink.get("lanes"))
    busy = uplink.get("available") is False and uplink.get("reason") == "spool_busy"
    previous = _object(uplink.get("lastKnown")) if busy else {}
    sampled_disk = epoch_ms(previous.get("sampledAtMs"))
    disk_lanes = _object(previous.get("lanes")) if sampled_disk else {}
    return {
        "received_at_ms": received_at_ms,
        "sampled_at_ms": sampled,
        "heartbeat_freshness": heartbeat,
        "collector_unavailable": unavailable,
        "clock_offset_ms": skew,
        "clock_untrusted": clock_untrusted,
        "sources_truncated": source_health.get("truncated") is True or len(reported) > 48,
        "sources": rows,
        "retention": {
            "hot": sum(1 for r in rows if r["retention_tier"] == "hot"),
            "warm": sum(1 for r in rows if r["retention_tier"] == "warm"),
            "cold": sum(1 for r in rows if r["retention_tier"] == "cold"),
            "expired": sum(1 for r in rows if r["retention_tier"] == "expired"),
            "policy_ms": {
                "hot": RETENTION_HOT_MS, "warm": RETENTION_WARM_MS, "cold": RETENTION_COLD_MS,
            },
            # P1-12：阈值不止计数，须驱动具体动作——expired 回收、cold 仅聚合、warm 降采样。
            # reclaim/downsample 列出待执行源（保全例外在执行器侧排除），sampling 声明研判采样策略。
            "plan": {
                "reclaim": [r["source"] for r in rows if r["retention_action"] == "reclaim"],
                "downsample": [r["source"] for r in rows if r["retention_action"] == "downsample"],
                "aggregate_only": [
                    r["source"] for r in rows if r["retention_action"] == "aggregate_only"
                ],
                "sampling": retention_sampling,
            },
        },
        "file_watch": files,
        "audit_activity": audit,
        "uplink_busy": busy,
        "uplink_unavailable": uplink.get("available") is False,
        "uplink_gap_storage": _gap_storage(uplink),
        "uplink_last_disk_sample_ms": sampled_disk,
        "uplink_last_disk_ages": {
            name: _number(lane.get("diskOldestAgeMs"))
            for name in _UPLINK_LANES
            if (lane := _object(disk_lanes.get(name))) and lane.get("diskPending") is True
        },
        "uplink_lanes": [
            {
                "lane": name,
                "disk_pending": _flag(lane.get("diskPending")),
                "memory_pending": _flag(lane.get("memoryPending")),
                "oldest_pending_age_ms": _number(lane.get("oldestPendingAgeMs")),
            }
            for name in _UPLINK_LANES
            if (lane := _object(lanes.get(name)))
        ],
        **_uplink_reports(uplink),
    }


# P1-12：分层留存阈值（热/温/冷），遥测按阈值合并采样，避免每事件全量研判。
RETENTION_HOT_MS = 24 * 3600 * 1000
RETENTION_WARM_MS = 7 * 24 * 3600 * 1000
RETENTION_COLD_MS = 30 * 24 * 3600 * 1000


def retention_tier(age_ms: int | None) -> str:
    """P1-12：按遥测年龄分层留存——hot 全量可检索原始事实；warm 降采样保留；
    cold 仅聚合摘要；expired 超出留存窗口待回收。年龄未知返回 unknown（不臆造）。
    """
    if age_ms is None:
        return "unknown"
    if age_ms <= RETENTION_HOT_MS:
        return "hot"
    if age_ms <= RETENTION_WARM_MS:
        return "warm"
    if age_ms <= RETENTION_COLD_MS:
        return "cold"
    return "expired"


def retention_action(tier: str) -> str:
    """P1-12：留存阈值驱动的具体数据动作（非仅计数）。

    hot→keep_full 全量保留可检索；warm→downsample 降采样保留；
    cold→aggregate_only 仅聚合摘要；expired→reclaim 待回收（保全例外在执行器排除）；
    unknown→retain_unknown 年龄未知不臆造回收。
    """
    return {
        "hot": "keep_full",
        "warm": "downsample",
        "cold": "aggregate_only",
        "expired": "reclaim",
    }.get(tier, "retain_unknown")


def _uplink_counts(uplink: dict, *, archived: bool) -> dict[str, int]:
    raw = uplink.get("lastCounts" if archived else "counts")
    if not isinstance(raw, dict):
        return {}
    counts = {}
    for key, value in raw.items():
        if type(value) is int and value > 0 and key not in {"audit_group_full", "signature_budget"}:
            counts[str(key)] = value
    return counts


def _loss_origin(raw: Any) -> dict[str, str]:
    # 交付与确认可能跨启动。旧报告没有损失来源时，不用当前心跳身份补齐。
    origin = _object(raw)
    boot = origin.get("bootId")
    observer = origin.get("processObserverId")
    if (
        isinstance(boot, str) and re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", boot)
        and isinstance(observer, str) and re.fullmatch(r"[0-9]{1,10}-[0-9]{1,20}", observer)
    ):
        return {"boot_id": boot, "process_observer_id": observer}
    reason = origin.get("lossOrigin")
    known = ("capacity_exceeded", "multiple", "identity_unavailable")
    return {"loss_origin": reason if reason in known else "legacy_unknown"}


def _gap_details(raw: Any, counts: dict[str, int]) -> dict:
    details = _object(_object(raw).get("gapRejections"))
    if not details or len(details) > 25:
        return {}
    for key, value in details.items():
        if (
            not isinstance(key, str)
            or not re.fullmatch(r"(?:[A-Za-z0-9_]{1,48}/[A-Za-z0-9_]{1,48}|unknown|overflow)", key)
            or type(value) is not int or not 0 < value < 2**63
        ):
            return {}
    if sum(details.values()) > counts.get("gap_full", 0):
        return {}
    result = {"gap_rejections": dict(details)}
    recovered = _object(_object(raw).get("gapRequeued"))
    if recovered and len(recovered) <= len(details) and all(
        type(n) is int and 0 < n <= details.get(key, 0) for key, n in recovered.items()
    ):
        result["gap_requeued"] = dict(recovered)
    return result


def _uplink_reports(uplink: dict) -> dict:
    # openGapToMs 是本轮最近一次发生时间。排队、撤销和拒收都不能证明已入库。
    active = _interval(
        uplink.get("openGapFromMs"), uplink.get("openGapToMs"),
        uplink.get("openGapReason"), allow_open=True,
    )
    if active:
        active["open"] = True
        active.update(_loss_origin(uplink.get("openGapOrigin")))
    last = _interval(
        uplink.get("lastGapFromMs"), uplink.get("lastGapToMs"), uplink.get("lastGapReason")
    )
    if last:
        last.update(_loss_origin(uplink.get("lastGapOrigin")))
    confirmed = _object(uplink.get("confirmedGap"))
    ack = _interval(confirmed.get("fromMs"), confirmed.get("toMs"), "uplink_spool_loss")
    ack_at = epoch_ms(confirmed.get("ackAtMs"))
    history = None
    if ack and ack_at and _string(confirmed.get("reportId"), 128):
        history = {
            **ack, **_loss_origin(confirmed), "ack_at_ms": ack_at,
            "counts": _uplink_counts(confirmed, archived=False),
        }
    pending = uplink.get("lossReportPending") is True
    current_counts = _uplink_counts(uplink, archived=False)
    last_counts = _uplink_counts(uplink, archived=True)
    disposition = uplink.get("lastGapResult")
    reports = {}
    if active:
        reports["active"] = {
            **active, "counts": current_counts,
            **_gap_details(uplink.get("openGapOrigin"), current_counts),
        }
    if history:
        reports["confirmed"] = {**history, **_gap_details(confirmed, history["counts"])}
    if last:
        last.update(_gap_details(uplink.get("lastGapOrigin"), last_counts))
        if pending:
            reports["pending"] = {**last, "counts": last_counts}
        elif disposition == "rejected":
            reports["rejected"] = {**last, "counts": last_counts}
        elif not history or disposition != "confirmed":
            reports["unknown"] = {**last, "counts": last_counts}
    return {
        "uplink_gap_reports": reports,
        "uplink_gap": active or last or history,
        "uplink_rejected": _uplink_rejected(uplink),
        "uplink_loss_unacked": pending,
        "uplink_loss_counts": current_counts if active else last_counts,
    }


def _uplink_rejected(uplink: dict) -> dict[str, int]:
    counts = _uplink_counts(uplink, archived=False)
    rejected = {}
    for key, channel in (("alert_full", "alert"), ("receipt_full", "receipt"), ("gap_full", "gap")):
        if counts.get(key, 0) > 0:
            rejected[channel] = counts[key]
    if counts.get("gap_report_full", 0) > 0:
        rejected["gap"] = rejected.get("gap", 0) + counts["gap_report_full"]
    return rejected


def online_status(view: dict[str, Any], *, connected: bool) -> dict[str, Any]:
    """P1-12：在线判定综合 TCP/最后心跳/源级覆盖/积压/时钟可信，而非单一 connected。

    offline=TCP 断开；degraded=连接在但心跳过期/未报、时钟不可信、关键源 stale 或上行积压；
    online=连接在且心跳新鲜、时钟可信、无关键源 stale、无积压。
    """
    if not connected:
        return {"status": "offline", "reasons": ["tcp_disconnected"]}
    reasons: list[str] = []
    heartbeat = view.get("heartbeat_freshness")
    if view.get("collector_unavailable"):
        # 原采集快照仍可查阅。只报一条失联，避免重复列出每个过期来源。
        reasons.append("collector_unavailable")
    elif heartbeat == "stale":
        reasons.append("heartbeat_stale")
    elif heartbeat in ("not_reported", "age_unknown"):
        reasons.append("heartbeat_not_reported")
    if view.get("clock_untrusted"):
        reasons.append("clock_untrusted")
    current_sources = [] if view.get("collector_unavailable") else view.get("sources", [])
    for row in current_sources:
        if not isinstance(row, dict):
            continue
        if row.get("freshness") == "stale":
            reasons.append(f"source_stale:{row.get('source')}")
        if row.get("state") in {"degraded", "unavailable", "permission_denied"}:
            reasons.append(f"source_{row.get('state')}:{row.get('source')}")
    rejected = view.get("uplink_rejected")
    if isinstance(rejected, dict):
        for channel in ("alert", "receipt", "gap"):
            if rejected.get(channel):
                reasons.append(f"uplink_rejected:{channel}")
    if view.get("uplink_loss_unacked"):
        reasons.append("uplink_loss_unacked")
    if view.get("uplink_unavailable") or view.get("uplink_busy"):
        reasons.append("uplink_unavailable")
    for lane in view.get("uplink_lanes", []):
        if not isinstance(lane, dict) or not (
            lane.get("disk_pending") or lane.get("memory_pending")
        ):
            continue
        if lane.get("lane") == "gap" and view.get("uplink_loss_unacked"):
            continue
        # 一次心跳内的正常排队保留原始年龄。告警、回执、缺测及真实损失不享受宽限。
        age = _number(lane.get("oldest_pending_age_ms"))
        if lane.get("lane") in ("normal", "medium", "gap") and age is not None and age < 30_000:
            continue
        reasons.append(f"uplink_backlog:{lane.get('lane')}")
    gap = view.get("uplink_gap")
    if isinstance(gap, dict) and gap.get("open"):
        reasons.append("uplink_gap_open")
    return {"status": "degraded" if reasons else "online", "reasons": reasons}
