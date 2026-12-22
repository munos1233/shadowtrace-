"""探针清单与网络快照的持久接收、幂等投影和重同步判定。"""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import case, func, select, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm.attributes import flag_modified

from app.adapters.ohos_probe.command import canonical_json
from app.adapters.ohos_probe.coverage import MAX_CLOCK_SKEW_MS, epoch_ms, retention_tier
from app.adapters.ohos_probe.translator import normalized_boot_id
from app.db.models import ProbeObservation
from app.db.session import get_session_factory

INVENTORY = "SOFTWARE_INVENTORY_DELTA"
NETWORK = "NET_ENV_SNAPSHOT"
_NETWORK_SOURCES = (
    ("interfaces", "interfaces", "lastInterfaceSuccessMs", "interfaceCount"),
    ("defaultRoutes", "routes", "lastRouteSuccessMs", "routeCount"),
)
OBSERVATION_EVENTS = frozenset({INVENTORY, NETWORK})
MAX_BUNDLES = 512
MAX_CHANGES = 64
MAX_PAGES = 2 * MAX_BUNDLES // MAX_CHANGES
MAX_PENDING_SCANS = 3
MAX_DELIVERIES = 128
RETENTION_BATCH = 32
PAGE_WAIT_MS = 120_000
NETWORK_INTERVAL_MS = 5 * 60_000
MAX_NETWORK_AGE_MS = 2 * NETWORK_INTERVAL_MS
MAX_INVENTORY_AGE_MS = 2 * 60 * 60 * 1000
MAX_EPOCH_MS = 253402300799999
_SCAN_ID = re.compile(r"([1-9][0-9]{0,14})-([0-9]{1,20})")
_BUNDLE = re.compile(r"[A-Za-z0-9._]{1,128}")


def _now_ms() -> int:
    return int(datetime.now(UTC).timestamp() * 1000)


def _in_range(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def _scan_order(value: Any) -> tuple[int, int]:
    match = _SCAN_ID.fullmatch(value) if isinstance(value, str) else None
    if not match or int(match[1]) >= MAX_EPOCH_MS:
        return (0, 0)
    return int(match[1]), int(match[2])


def valid_inventory_scan(scan: Any) -> bool:
    return bool(_scan_order(scan)[0])


def earlier_inventory_scan(scan: Any, reference: Any) -> bool:
    # 端侧第一段为持久化递增的 epoch，第二段为本次启动的 steadyMs。
    # 墙钟回退且单调时间前进时不能把新扫描当成旧消息吞掉。
    left, right = _scan_order(scan), _scan_order(reference)
    return bool(left[0] and left < right and left[1] <= right[1])


def _metadata(msg: dict, received_ms: int) -> dict:
    timestamp = msg.get("timestampMs")
    valid_timestamp = timestamp if _in_range(timestamp, 1, MAX_EPOCH_MS) else None
    observed_at = None
    if valid_timestamp is not None:
        seconds, millis = divmod(valid_timestamp, 1000)
        observed_at = datetime.fromtimestamp(seconds, UTC).replace(microsecond=millis * 1000)
    return {
        "timestampMs": valid_timestamp,
        "observedAt": observed_at.isoformat() if observed_at else None,
        "receivedAtMs": received_ms,
        "eventId": str(msg.get("eventId") or "")[:128],
    }


def _inventory_detail(item: dict[str, Any]) -> dict[str, Any]:
    """P1-07：每用户/安装来源/签名状态/禁用状态；不可得显式 unknown，不臆造。"""
    user = item.get("userId")
    source = item.get("installSource")
    signature = item.get("signatureState")
    disabled = item.get("disabled")
    return {
        "userId": user if type(user) is int and user >= 0 else "unknown",
        "installSource": source if isinstance(source, str) and source else "unknown",
        "signatureState": signature if isinstance(signature, str) and signature else "unknown",
        "disabled": disabled if type(disabled) is bool else "unknown",
    }


def _inventory_key(item: dict[str, Any]) -> str | None:
    """返回安装实例键。同名包在不同用户下必须是两个独立对象。"""
    name = item.get("name")
    if not isinstance(name, str) or not _BUNDLE.fullmatch(name):
        return None
    user = item.get("userId")
    if type(user) is int and user >= 0:
        return f"{user}:{name}"
    # 旧端没有用户字段时仍保持唯一，不能把两个未知实例静默合并。
    return f"unknown:{name}"


def _inventory_projection(instances: dict[str, dict[str, Any]]) -> tuple[dict, dict]:
    """给旧页面保留包级摘要，同时持久保留每个用户的安装实例。"""
    bundles: dict[str, int] = {}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for instance in instances.values():
        name = instance["name"]
        grouped.setdefault(name, []).append(instance)
    details: dict[str, dict[str, Any]] = {}
    for name, rows in grouped.items():
        versions = {row["versionCode"] for row in rows}
        bundles[name] = max(versions)
        if len(rows) == 1:
            details[name] = _inventory_detail(rows[0])
        else:
            details[name] = {
                "userId": "multiple",
                "installSource": "multiple" if len({row.get("installSource") for row in rows}) > 1 else rows[0].get("installSource", "unknown"),
                "signatureState": "multiple" if len({row.get("signatureState") for row in rows}) > 1 else rows[0].get("signatureState", "unknown"),
                "disabled": "multiple" if len({row.get("disabled") for row in rows}) > 1 else rows[0].get("disabled", "unknown"),
                "instanceCount": len(rows),
            }
    return bundles, details


def _inventory_page(payload: dict) -> dict | None:
    scan, number, total = payload.get("scanId"), payload.get("page"), payload.get("total")
    last, baseline = payload.get("lastPage"), payload.get("baseline")
    parent = payload.get("previousScanId")
    if (
        not _scan_order(scan)[0]
        or not _in_range(number, 1, MAX_PAGES)
        or not _in_range(total, 0, MAX_BUNDLES)
        or type(last) is not bool
        or type(baseline) is not bool
    ):
        return None
    if parent not in (None, ""):
        parent_order = _scan_order(parent)
        if baseline or not parent_order[0] or parent_order >= _scan_order(scan):
            return None
    rows: dict[str, list] = {}
    instances: set[str] = set()
    for kind, versions in (
        ("added", ("versionCode",)),
        ("removed", ("versionCode",)),
        ("updated", ("from", "to")),
    ):
        entries = payload.get(kind)
        if not isinstance(entries, list) or len(entries) > MAX_CHANGES:
            return None
        rows[kind] = []
        for item in entries:
            if not isinstance(item, dict):
                return None
            name = item.get("name")
            instance_key = _inventory_key(item)
            if instance_key is None or instance_key in instances:
                return None
            if not all(_in_range(item.get(key), 0, 2**63 - 1) for key in versions):
                return None
            instances.add(instance_key)
            entry = {"name": name, "instanceKey": instance_key, **{key: item[key] for key in versions}}
            if kind in ("added", "updated"):
                entry.update(_inventory_detail(item))
            rows[kind].append(entry)
    if len(instances) > MAX_CHANGES or (not last and len(instances) != MAX_CHANGES):
        return None
    if baseline and (rows["removed"] or rows["updated"]):
        return None
    return {
        "scanId": scan,
        "page": number,
        "total": total,
        "lastPage": last,
        "baseline": baseline,
        "previousScanId": parent or "",
        **rows,
    }


def _apply_scan(snapshot: dict, scan_id: str, scan: dict) -> dict | None:
    if scan["baseline"]:
        instances: dict[str, dict[str, Any]] = {}
    else:
        instances = dict(snapshot.get("bundleInstances", {}))
        if "bundleInstances" not in snapshot:
            # 旧快照仅在有明确的用户字段时恢复身份，禁止靠包名推断当前用户。
            for name, version in (snapshot.get("bundles") or {}).items():
                detail = _inventory_detail((snapshot.get("bundleDetails") or {}).get(name) or {})
                key = _inventory_key({"name": name, **detail})
                if key is None:
                    return None
                instances[key] = {
                    "name": name,
                    "instanceKey": key,
                    "versionCode": version,
                    **detail,
                }
    changes: dict[str, list] = {"added": [], "removed": [], "updated": []}
    seen: set[str] = set()
    for number in range(1, scan["last"] + 1):
        page = scan["pages"][str(number)]
        for kind, entries in changes.items():
            for item in page[kind]:
                name = item["name"]
                instance_key = item.get("instanceKey") or f"unknown:{name}"
                if instance_key in seen:
                    return None
                seen.add(instance_key)
                if kind == "added" and instance_key not in instances:
                    instances[instance_key] = {
                        "name": name,
                        "instanceKey": instance_key,
                        "versionCode": item["versionCode"],
                        **_inventory_detail(item),
                    }
                elif kind == "removed" and instances.get(instance_key, {}).get("versionCode") == item["versionCode"]:
                    del instances[instance_key]
                elif kind == "removed" and instance_key not in instances:
                    # 迟到或重复删除只标记本次扫描不一致，不能删掉另一个用户的同名实例。
                    pass
                elif kind == "updated" and instances.get(instance_key, {}).get("versionCode") == item["from"]:
                    instances[instance_key] = {
                        **instances[instance_key],
                        "versionCode": item["to"],
                        **_inventory_detail(item),
                    }
                else:
                    return None
                entries.append(item)
    if len(instances) != scan["total"]:
        return None
    bundles, details = _inventory_projection(instances)
    return {
        "scanId": scan_id,
        "baseline": scan["baseline"],
        "total": len(instances),
        "bundles": bundles,
        "bundleDetails": details,
        "bundleInstances": instances,
        "pageCount": scan["last"],
        **scan["metadata"],
        **changes,
    }


def _publish_complete_scans(state: dict) -> None:
    pending = state["pending"]
    snapshot = state.get("snapshot", {})
    for scan_id in sorted(pending, key=_scan_order):
        scan = pending[scan_id]
        if scan["invalid"] or not scan["last"] or len(scan["pages"]) != scan["last"]:
            continue
        if not scan["baseline"] and (
            not snapshot.get("scanId") or scan["parent"] != snapshot.get("scanId")
        ):
            continue
        publication = _apply_scan(snapshot, scan_id, scan)
        if publication is None:
            scan["invalid"] = True
            continue
        snapshot = publication
        state["snapshot"] = publication
        state.pop("lostScanId", None)
        state.pop("baselineLost", None)
    for scan_id in list(pending):
        if _scan_order(scan_id) <= _scan_order(snapshot.get("scanId")):
            del pending[scan_id]


def _reduce_inventory(state: dict, payload: dict, metadata: dict) -> str:
    page = _inventory_page(payload)
    if page is None:
        return "invalid_inventory_page"
    scan_id, number = page["scanId"], page["page"]
    if _scan_order(scan_id) <= max(
        _scan_order(state.get("snapshot", {}).get("scanId")), _scan_order(state.get("lostScanId"))
    ):
        return "old_scan"
    pending = state.setdefault("pending", {})
    if scan_id not in pending and len(pending) >= MAX_PENDING_SCANS:
        oldest = min(pending, key=_scan_order)
        if _scan_order(scan_id) < _scan_order(oldest):
            return "pending_scan_limit"
        del pending[oldest]
        state["droppedScanId"] = oldest
    scan = pending.setdefault(
        scan_id,
        {
            "total": page["total"],
            "baseline": page["baseline"],
            "parent": page["previousScanId"],
            "pages": {},
            "firstReceivedMs": metadata["receivedAtMs"],
            "last": 0,
            "invalid": False,
            "metadata": metadata,
        },
    )
    previous = scan["pages"].get(str(number))
    if (
        scan["invalid"]
        or scan["total"] != page["total"]
        or scan["baseline"] != page["baseline"]
        or scan["parent"] != page["previousScanId"]
        or scan["metadata"].get("bootId") != metadata.get("bootId")
        or previous is not None
        and previous != page
        or scan["last"]
        and (number > scan["last"] or page["lastPage"] != (number == scan["last"]))
        or page["lastPage"]
        and any(int(key) > number for key in scan["pages"])
    ):
        scan["invalid"] = True
        return "inventory_page_conflict"
    if previous is not None:
        return "same_page"
    scan["pages"][str(number)] = page
    if page["lastPage"]:
        scan["last"] = number
        scan["metadata"] = metadata
    _publish_complete_scans(state)
    return "inventory_page_committed"


def _sync_summary(state: dict, *, now_ms: int | None = None) -> dict:
    snapshot = state.get("snapshot", {})
    scan_id = snapshot.get("scanId", "")
    pending = []
    for key, scan in sorted(
        state.get("pending", {}).items(), key=lambda item: _scan_order(item[0])
    ):
        last = scan["last"]
        upper = last or max(map(int, scan["pages"]), default=1)
        pending.append(
            {
                "scanId": key,
                "firstReceivedMs": scan["firstReceivedMs"],
                "baseline": scan["baseline"],
                "invalid": scan["invalid"],
                "lastPageKnown": bool(last),
                "missingPages": [
                    page for page in range(1, upper + 1) if str(page) not in scan["pages"]
                ],
            }
        )
    dropped = state.get("droppedScanId")
    summary = {
        "scanId": scan_id,
        "bootId": snapshot.get("bootId", ""),
        "baselineLost": bool(state.get("baselineLost")),
        "lostScanId": state.get("lostScanId", ""),
        "pending": pending,
        "observedAtMs": snapshot.get("timestampMs") or snapshot.get("receivedAtMs"),
        "droppedScanId": dropped if _scan_order(dropped) > _scan_order(scan_id) else "",
    }
    # P1-09：摘要必须自带健康状态，投影据此区分 assembling/current，
    # 否则 inventory_page_committed 永远 accepted，组装完成不可识别。
    # 按接收时刻评估（非真实墙钟），避免历史时间戳被误判 stale。
    summary["status"] = inventory_health(summary, now_ms=now_ms)["status"]
    return summary


def queued_inventory_deadline(
    uplink: Any, scan: Any, boot: str, received_ms: int, previous: int
) -> int:
    """仅同一启动的已落盘清单允许等待一次。重发心跳不续期。"""
    if previous or not boot or not valid_inventory_scan(scan) or not isinstance(uplink, dict):
        return previous
    queued = uplink.get("queuedInventory")
    sample = epoch_ms(uplink.get("sampledAtMs"))
    if uplink.get("available") is not True or not isinstance(queued, dict) or not sample:
        return 0
    if queued.get("scanId") != scan or normalized_boot_id(queued.get("bootId")) != boot:
        return 0
    if abs(sample - received_ms) > MAX_CLOCK_SKEW_MS:
        return 0
    return received_ms + PAGE_WAIT_MS


def inventory_delivery_health(health: dict, deadline: int, *, now_ms: int | None = None) -> dict:
    """缺页、无效清单及父基线丢失沿用原有重同步判定。"""
    now = _now_ms() if now_ms is None else now_ms
    if (
        health.get("status") == "resync_required"
        and health.get("reason") == "unseen_completed_scan"
        and 0 < deadline - now <= PAGE_WAIT_MS
    ):
        return {**health, "status": "assembling", "reason": "queued_on_device"}
    return health


def inventory_health(
    summary: dict, last_device_scan: Any = None, *, now_ms: int | None = None,
    device_boot: str = "",
) -> dict:
    """等待乱序补齐。已知缺页超时或整次扫描丢失时触发端侧重同步。"""
    now = _now_ms() if now_ms is None else now_ms
    scan_id = summary.get("scanId", "")
    pending = summary.get("pending", [])
    expired = next(
        (
            item
            for item in pending
            if item["invalid"] or now - item["firstReceivedMs"] >= PAGE_WAIT_MS
        ),
        None,
    )
    device_scan = _scan_order(last_device_scan)
    known = {scan_id, *(item["scanId"] for item in pending)}
    baseline_boot = normalized_boot_id(summary.get("bootId"))
    current_boot = normalized_boot_id(device_boot)
    # 仅完整基线可以覆盖更早的心跳。待组装扫描的父基线仍可能缺失。
    older = (
        baseline_boot == current_boot and not summary.get("baselineLost")
        and earlier_inventory_scan(last_device_scan, scan_id)
    )
    unseen = device_scan[0] != 0 and last_device_scan not in known and not older
    reason = ""
    if expired:
        if expired["invalid"]:
            reason = "invalid_scan"
        elif expired["missingPages"]:
            reason = "missing_pages"
        elif not expired["lastPageKnown"]:
            reason = "missing_final_page"
        else:
            reason = "missing_baseline_or_parent"
    elif summary.get("baselineLost") and not any(item.get("baseline") for item in pending):
        reason = "baseline_lost"
    elif summary.get("droppedScanId"):
        reason = "pending_scan_limit"
    elif (baseline_boot and current_boot and baseline_boot != current_boot and scan_id
          and not pending and not unseen):
        reason = "inventory_boot_changed"
    elif unseen:
        reason = "unseen_completed_scan"
    orders = [
        _scan_order(scan_id),
        _scan_order(summary.get("lostScanId")),
        device_scan,
        *(_scan_order(item["scanId"]) for item in pending),
    ]
    observed = summary.get("observedAtMs")
    stale = type(observed) is int and now - observed > MAX_INVENTORY_AGE_MS
    status = "no_baseline"
    if reason:
        status = "resync_required"
    elif pending:
        status = "assembling"
    elif scan_id:
        status = "stale" if stale else "current"
    return {
        "status": status,
        "reason": reason,
        "pending": pending,
        "afterScanEpochMs": max(orders)[0],
    }


def _reduce_network(state: dict, payload: dict, metadata: dict) -> str:
    timestamp, event_id = metadata["timestampMs"], metadata["eventId"]
    interfaces, routes = payload.get("interfaces"), payload.get("defaultRoutes", [])
    if (
        timestamp is None
        or not event_id
        or not isinstance(interfaces, list)
        or not isinstance(routes, list)
        or len(interfaces) > 64
        or len(routes) > 64
        or len(canonical_json(payload)) > 32768
    ):
        return "invalid_network_snapshot"
    current = state.get("snapshot") or {}
    # 老版本聚合可能只剩 lastObservedMs。缺失同毫秒的排序键时不臆造顺序。
    cursor = state.get("networkCursor") or current
    previous_ms = cursor.get("timestampMs") or cursor.get("lastObservedMs")
    # 设备校时后真实采样可能比上一条未来时间戳小，不能让异常游标长期挡住它。
    received = epoch_ms(metadata.get("receivedAtMs"))
    future = received is not None and timestamp > received + MAX_CLOCK_SKEW_MS
    corrected = cursor.get("clockUntrusted") is True and not future
    if not corrected and type(previous_ms) is int and (
        timestamp < previous_ms
        or (
            timestamp == previous_ms
            and (not cursor.get("eventId") or event_id <= cursor["eventId"])
        )
    ):
        return "old_snapshot"

    merged = {**payload, **metadata}
    # 启动标识只认帧头。补传不能把旧启动实例改为本次连接的实例。
    merged["bootId"] = normalized_boot_id(metadata.get("bootId"))
    # 留存状态和聚合计数由中控产生，不能从上行报文继承。
    for key in (
        "reclaimed",
        "reclaimedAtMs",
        "tier",
        "downsampled",
        "downsampledAtMs",
        "interfaceCount",
        "routeCount",
        "lastObservedMs",
        "lastFailedAtMs",
    ):
        merged.pop(key, None)
    degraded = False
    unknown = False
    for field, prefix, stamp, count in _NETWORK_SOURCES:
        valid, known = prefix + "Valid", prefix + "Known"
        observed = prefix + "ObservedAtMs"
        stale, tier = prefix + "Stale", prefix + "Tier"
        merged.pop(tier, None)
        merged[prefix + "BootId"] = merged["bootId"]
        if any(type(payload.get(k, True)) is not bool for k in (valid, known)):
            return "invalid_network_snapshot"
        # 端侧 last*SuccessMs 为单调时间。跨启动只比较 SOC 保存的来源观察时间。
        if payload.get(valid, True) and payload.get(known, True):
            merged[field] = payload.get(field, [])
            merged[valid] = merged[known] = True
            merged[stale] = False
            merged[observed] = timestamp
            continue
        degraded |= payload.get(valid) is False
        unknown = True
        # 失败帧可能仍携带端上缓存。只能沿用 SOC 已保存的值及原始成功时刻，
        # 否则压缩/回收后的下一帧就会把旧明细重新带回来。
        last = current.get(observed)
        if observed not in current and current.get(valid, True) and field in current:
            last = current.get("timestampMs")
        cached = (
            type(last) is int and isinstance(current.get(field), list)
            and current.get(known, True) is True
        )
        merged[valid] = False
        merged[known] = merged[stale] = cached
        merged[observed] = last
        merged[prefix + "BootId"] = current.get(prefix + "BootId", current.get("bootId", ""))
        merged.pop(stamp, None)
        if cached:
            merged[field] = current[field]
            merged[stamp] = current.get(stamp)
        else:
            merged.pop(field, None)
            if count in current:
                merged[count] = current[count]
                merged[observed] = last or current.get("timestampMs")
        if tier in current:
            merged[tier] = current[tier]
    state["networkCursor"] = {
        "timestampMs": timestamp, "eventId": event_id, "clockUntrusted": future,
    }
    if current and not merged["interfacesValid"] and not merged["routesValid"]:
        # 全部来源失败仅推进接收游标，不能把旧值伪装成新观测，也不能推迟其过期。
        merged = {**current, "lastFailedAtMs": timestamp}
        for field, prefix, _, _ in _NETWORK_SOURCES:
            merged[prefix + "Valid"] = False
            merged[prefix + "Stale"] = merged[prefix + "Known"] = (
                isinstance(current.get(field), list) and current.get(prefix + "Known", True)
            )
    status = "degraded" if degraded else "unknown" if unknown else "current"
    state["snapshot"] = {
        **merged, "status": status, "stale": status != "current",
        "collectionStatus": status, "lastAttemptMs": timestamp,
        "lastAttemptReceivedMs": metadata.get("receivedAtMs"),
    }
    return "network_snapshot_committed" if status == "current" else "network_snapshot_degraded"


async def network_sync_status(
    device_id: str, boot: str, event_id: str, *, session_factory: Any = None
) -> str:
    """仅同启动、双来源有效且有明细的已提交版本可结束协商。"""
    if not event_id or not normalized_boot_id(boot):
        return "refresh"
    saved = await read_observation(device_id, NETWORK, session_factory=session_factory)
    if not saved or saved.get("eventId") != event_id:
        return "resend"
    view = network_view(saved, boot)
    if (
        view.get("status") == "current"
        and view.get("interfacesValid") is True and view.get("routesValid") is True
        and isinstance(view.get("interfaces"), list) and isinstance(view.get("defaultRoutes"), list)
    ):
        return "current"
    # 同一投递已被去重，重发原件无法恢复已降采样或已失败的读回。
    return "refresh"


def network_view(
    snapshot: dict, current_boot_id: str, *, now_ms: int | None = None
) -> dict:
    """只读时计算年龄，设备断连、消息补传及留存任务均不能刷新成功时间。"""
    if not snapshot:
        return {}
    now = _now_ms() if now_ms is None else now_ms
    boot = normalized_boot_id(current_boot_id)
    view = dict(snapshot)
    observed = epoch_ms(view.get("timestampMs")) or epoch_ms(view.get("lastObservedMs"))
    received = epoch_ms(view.get("receivedAtMs"))

    def age(stamp):
        return max(0, now - stamp) if stamp and stamp <= now + MAX_CLOCK_SKEW_MS else None

    def relation(value):
        prior = normalized_boot_id(value)
        if not boot or not prior:
            return "unknown"
        return "same" if prior == boot else "different"

    age_ms = age(observed)
    received_age = age(received)
    instance = relation(view.get("bootId"))
    collection = view.get("collectionStatus", view.get("status", "unknown"))
    if view.get("reclaimed"):
        state = "reclaimed"
    elif view.get("downsampled") or instance == "different":
        state = "historical"
    elif observed is None:
        state = "unknown"
    elif age_ms is None or (received and observed > received + MAX_CLOCK_SKEW_MS):
        state = "clock_untrusted"
    elif age_ms > MAX_NETWORK_AGE_MS:
        state = "stale"
    elif instance != "same" or received_age is None:
        state = "unknown"
    else:
        state = "fresh"
    view.update(
        observationAgeMs=age_ms, receiveAgeMs=received_age, bootRelation=instance,
        evaluatedAtMs=now, maxAgeMs=MAX_NETWORK_AGE_MS, freshness=state,
        collectionStatus=collection, status=collection if state == "fresh" else state,
        stale=state != "fresh" or collection != "current",
        retentionStatus="reclaimed" if view.get("reclaimed") else
        "summary" if view.get("downsampled") else "detail",
    )
    for field, prefix, _, _ in _NETWORK_SOURCES:
        stamp = epoch_ms(view.get(prefix + "ObservedAtMs"))
        if not stamp and field in view and view.get(prefix + "Valid") is True:
            stamp = observed
        elapsed = age(stamp)
        identity = relation(view.get(prefix + "BootId", view.get("bootId")))
        view[prefix + "AgeMs"] = elapsed
        view[prefix + "BootRelation"] = identity
        view[prefix + "Stale"] = (
            state != "fresh" or identity != "same" or elapsed is None
            or elapsed > MAX_NETWORK_AGE_MS or view.get(prefix + "Valid") is not True
        )
    return view


def _observation_projection(result: str, state: dict[str, Any], kind: str) -> str:
    """P1-09：把内部归约结果投影为对外四态，杜绝 invalid 仍报 ingested。

    applied=已落为当前现状；accepted=已持久接收但投影未定（如清单分页未到齐）；
    pending=保留旧值/待重同步/降级（非新现状）；rejected=永久拒收（坏数据，不可重试）。
    """
    if result in {
        "invalid_payload",
        "invalid_inventory_page",
        "inventory_page_conflict",
        "invalid_network_snapshot",
    }:
        return "rejected"
    if result in {
        "old_scan",
        "old_snapshot",
        "pending_scan_limit",
        "same_page",
        "network_snapshot_degraded",
    }:
        return "pending"
    if result == "network_snapshot_committed":
        return "applied"
    if result == "inventory_page_committed":
        sync = state.get("sync") or {}
        return "applied" if sync.get("status") == "current" else "accepted"
    return "accepted"


def reduce_observation(state: dict, kind: str, msg: dict, received_ms: int) -> str:
    """变更行状态。调用方提交事务后才可确认交付。"""
    if kind == INVENTORY:
        _repair_inventory(state, received_ms)
    delivery = msg.get("deliveryId")
    ledger = state.setdefault("deliveries", [])
    payload = msg.get("payload")
    metadata = _metadata(msg, received_ms)
    digest = hashlib.sha256(
        canonical_json(
            {
                "eventId": msg.get("eventId"),
                "timestampMs": msg.get("timestampMs"),
                "payload": payload,
            }
        ).encode()
    ).hexdigest()
    legacy_digest = digest
    boot = normalized_boot_id(msg.get("bootId"))
    if boot:
        metadata["bootId"] = boot
        digest = hashlib.sha256((boot + ":" + digest).encode()).hexdigest()
    for old_delivery, old_digest, old_result in ledger:
        if delivery == old_delivery:
            if old_digest not in (digest, legacy_digest):
                raise ValueError("observation delivery identity conflict")
            # P1-10：拒收投递重投仍须拒收（端侧得知原拒因），不得回 duplicate 被发送层
            # 当 committed 致首拒 ACK 丢失；已接收/待重同步投递重投保持幂等 duplicate。
            if _observation_projection(old_result, state, kind) == "rejected":
                return "rejected"
            return "duplicate"
    if not isinstance(payload, dict):
        result = "invalid_payload"
    elif kind == INVENTORY:
        result = _reduce_inventory(state, payload, metadata)
        state["sync"] = _sync_summary(state, now_ms=received_ms)
    else:
        result = _reduce_network(state, payload, metadata)
    if delivery:
        state["deliveries"] = [*ledger[-(MAX_DELIVERIES - 1) :], [delivery, digest, result]]
    return _observation_projection(result, state, kind)


async def persist_observation(msg: dict, kind: str, *, session_factory: Any = None) -> str:
    factory = get_session_factory() if session_factory is None else session_factory
    device_id = str(msg["deviceId"]).strip()
    async with factory() as db, db.begin():
        table = ProbeObservation
        await db.execute(
            insert(table).values(device_id=device_id, kind=kind, state={}).on_conflict_do_nothing()
        )
        row = (
            await db.scalars(
                select(table)
                .where(table.device_id == device_id, table.kind == kind)
                .with_for_update()
            )
        ).one()
        state = dict(row.state)
        status = reduce_observation(state, kind, msg, _now_ms())
        if status != "duplicate":
            row.state = state
            flag_modified(row, "state")
    return status


async def read_observation(
    device_id: str, kind: str, *, attribute: str | None = "snapshot", session_factory: Any = None
) -> dict:
    factory = get_session_factory() if session_factory is None else session_factory
    state = ProbeObservation.state
    # 已被旧版留存损坏的清单在首次心跳就要请求全量，无需等待扫描任务。
    check_sync = kind == INVENTORY and attribute == "sync"
    column = (
        state[attribute]
        if attribute is not None
        else state.delete_path(["deliveries"]).delete_path(["pending"])
    )
    stmt = select(column)
    if check_sync:
        # 总量按安装实例计。仅缺少实例字段的旧版快照按包计，损坏的实例表不能降级。
        snap = state["snapshot"]
        members = case(
            (snap.has_key("bundleInstances"), snap["bundleInstances"]),
            else_=snap["bundles"],
        )
        keys = (
            select(func.jsonb_object_keys(members))
            .correlate(ProbeObservation)
            .limit(MAX_BUNDLES + 1)
            .subquery()
        )
        count = select(func.count()).select_from(keys).scalar_subquery()
        stmt = stmt.add_columns(
            case((func.jsonb_typeof(members) == "object", count), else_=-1),
            state["snapshot"]["scanId"], state["snapshot"]["total"], state["snapshot"]["bootId"],
        )
    async with factory() as db:
        row = (
            await db.execute(
                stmt.where(ProbeObservation.device_id == device_id, ProbeObservation.kind == kind)
            )
        ).first()
    if not row or not isinstance(row[0], dict):
        return {}
    value = row[0]
    if check_sync and value.get("scanId") and not _valid_baseline(
        row[1], row[2], row[3], value["scanId"]
    ):
        return {
            **value,
            "lostScanId": value["scanId"],
            "scanId": "",
            "baselineLost": True,
            "status": "resync_required",
        }
    if check_sync and value.get("scanId"):
        return {**value, "bootId": row[4] or ""}
    if kind == INVENTORY and attribute is None:
        _repair_inventory(value, _now_ms())
        if value.get("sync", {}).get("scanId"):
            value["sync"]["bootId"] = value["snapshot"].get("bootId", "")
    return value


def _valid_baseline(count: int, scan: Any, total: Any, previous: str | None) -> bool:
    return (
        0 <= count <= MAX_BUNDLES and _scan_order(scan)[0] > 0
        and (not previous or previous == scan)
        and _in_range(total, count, count)
    )


def _repair_inventory(state: dict, now: int) -> bool:
    """旧版清理曾保留健康摘要却删除增量基线。仅保存游标，禁止从空表应用差量。"""
    snap = state.get("snapshot") or {}
    previous = (state.get("sync") or {}).get("scanId")
    members = snap.get("bundleInstances", snap.get("bundles"))
    count = len(members) if isinstance(members, dict) else -1
    if _valid_baseline(count, snap.get("scanId"), snap.get("total"), previous):
        return False
    if state.get("baselineLost") or not (snap or previous):
        return False
    state["baselineLost"] = True
    state["lostScanId"] = snap.get("scanId") or previous or ""
    state["snapshot"] = {
        "status": "resync_required",
        "reclaimed": True,
        "lastObservedMs": snap.get("timestampMs") or snap.get("lastObservedMs"),
    }
    state["sync"] = _sync_summary(state, now_ms=now)
    return True


def _reduce_network_sources(snap: dict, ts: int, now: int, tier: str) -> tuple[dict, dict]:
    """来源各自降采样；整张快照变冷时才把整张投影切换为统计视图。"""
    reduced = dict(snap) if tier == "hot" else {
        "eventId": snap.get("eventId"),
        "bootId": snap.get("bootId"),
        "receivedAtMs": snap.get("receivedAtMs"),
        "collectionStatus": snap.get("collectionStatus", snap.get("status")),
        "timestampMs": ts,
        "status": "stale",
        "stale": True,
        "tier": tier,
        "downsampled": True,
        "downsampledAtMs": snap.get("downsampledAtMs", now),
    }
    changed = {}
    for field, prefix, stamp, count in _NETWORK_SOURCES:
        observed, source_tier = prefix + "ObservedAtMs", prefix + "Tier"
        last = snap.get(observed)
        if type(last) is not int:
            if field not in snap and count not in snap:
                continue
            last = ts  # 兼容旧版只有整张快照时间的统计记录。
        level = retention_tier(max(0, now - last))
        if level == "hot":
            continue
        reduced.pop(field, None)
        reduced.pop(stamp, None)
        reduced[observed] = last
        reduced[source_tier] = level
        reduced[prefix + "Known"] = reduced[prefix + "Valid"] = reduced[prefix + "Stale"] = False
        if level == "expired":
            reduced.pop(count, None)
        elif count in snap or field in snap:
            reduced[count] = snap.get(count, len(snap.get(field) or []))
        if snap.get(source_tier) != level or field in snap:
            changed[prefix] = level
    return reduced, changed


def retention_reduce(
    state: dict[str, Any],
    *,
    now_ms: int,
    held: bool = False,
    kind: str | None = None,
) -> dict[str, Any]:
    """只压缩可丢弃的历史字段。网络保留排序游标，清单保留增量基线直至过期。"""
    snap = state.get("snapshot") or {}
    inventory = kind == INVENTORY or (kind is None and ("sync" in state or "bundles" in snap))
    ts = snap.get("timestampMs") or snap.get("receivedAtMs") or snap.get("lastObservedMs")
    age = max(0, now_ms - ts) if type(ts) is int else None
    tier = retention_tier(age)
    report = dict(
        action="hold" if held else "retain_unknown",
        reclaimed=False,
        held=held,
        tier=tier,
        age_ms=age,
        changed=False,
    )
    if held:
        return report
    if inventory:
        report["changed"] = _repair_inventory(state, now_ms)
        # 过期清单不能带走刚接收的乱序分页。独立回收已过期的未完成扫描。
        pending = state.get("pending", {})
        for key, scan in list(pending.items()):
            first = scan.get("firstReceivedMs")
            if type(first) is int and retention_tier(max(now_ms - first, 0)) == "expired":
                del pending[key]
                state["droppedScanId"] = key
                report["changed"] = True
        # 即使没有新帧，旧清单也应从 current 转为 stale，缺页超时应显式请求重同步。
        if state.get("sync") or pending or report["changed"]:
            summary = _sync_summary(state, now_ms=now_ms)
            if state.get("sync") != summary:
                state["sync"] = summary
                report["changed"] = True
        snap = state.get("snapshot") or {}
    if age is None or snap.get("reclaimed"):
        return report
    if tier == "hot" and inventory:
        return {**report, "action": "keep_full"}
    if tier == "expired":
        state["snapshot"] = {
            "reclaimed": True,
            "reclaimedAtMs": now_ms,
            "lastObservedMs": ts,
            "eventId": snap.get("eventId"),
            "status": "reclaimed",
            "stale": True,
            "tier": tier,
        }
        if inventory:
            state["lostScanId"] = snap.get("scanId", "")
            state["baselineLost"] = True
            state["sync"] = _sync_summary(state, now_ms=now_ms)
        else:
            state["pending"] = {}
        return {**report, "action": "reclaim", "reclaimed": True, "changed": True}
    if inventory:
        # 仅移除发布历史，保留实例表和兼容旧版的包级投影。
        reduced = {k: v for k, v in snap.items() if k not in ("added", "updated", "removed")}
        reduced.update(
            tier=tier, downsampled=True, downsampledAtMs=snap.get("downsampledAtMs", now_ms)
        )
    else:
        reduced, sources = _reduce_network_sources(snap, ts, now_ms, tier)
        if tier == "hot" and reduced == snap:
            return {**report, "action": "keep_full"}
        report["sources"] = sources
        if tier == "hot" and sources:
            state["snapshot"] = reduced
            level = next(iter(sources.values()))
            action = {"warm": "downsample", "cold": "aggregate_only", "expired": "reclaim_source"}
            return {**report, "tier": level, "action": action[level], "changed": True}
    if reduced != snap:
        state["snapshot"] = reduced
        report.update(action="downsample" if tier != "cold" else "aggregate_only", changed=True)
    else:
        report["action"] = "unchanged"
    return report


async def sweep_retention(
    *,
    session_factory: Any = None,
    held_devices: Any = (),
    now_ms: int | None = None,
    cursor: tuple[str, str] | None = None,
) -> dict[str, Any]:
    """按联合主键轮转一批。跳过正在入库的行，下轮再处理，不重复写未变化的快照。"""
    factory = get_session_factory() if session_factory is None else session_factory
    now = _now_ms() if now_ms is None else now_ms
    report: dict[str, Any] = {
        "reclaimed": [],
        "downsampled": [],
        "held": [],
        "scanned": 0,
        "next_cursor": None,
        "updated": 0,
    }
    table = ProbeObservation
    stmt = select(table).where(table.kind.in_(OBSERVATION_EVENTS))
    if cursor:
        stmt = stmt.where(tuple_(table.device_id, table.kind) > cursor)
    stmt = (
        stmt.order_by(table.device_id, table.kind)
        .limit(RETENTION_BATCH)
        .with_for_update(skip_locked=True)
    )
    async with factory() as db, db.begin():
        rows = (await db.scalars(stmt)).all()
        held = set(held_devices() if callable(held_devices) else held_devices)
        for row in rows:
            report["scanned"] += 1
            state = dict(row.state)
            result = retention_reduce(state, kind=row.kind, now_ms=now, held=row.device_id in held)
            if result["changed"]:
                row.state = state
                flag_modified(row, "state")
                report["updated"] += 1
            entry = {"device": row.device_id, "kind": row.kind, "tier": result["tier"]}
            if result.get("sources"):
                entry["sources"] = result["sources"]
            if result["action"] == "reclaim_source":
                report["reclaimed"].append(entry)
            elif result["reclaimed"]:
                report["reclaimed"].append({**entry, "age_ms": result["age_ms"]})
            elif result["action"] in ("downsample", "aggregate_only"):
                report["downsampled"].append(entry)
            elif result["held"]:
                report["held"].append(entry)
        if len(rows) == RETENTION_BATCH:
            report["next_cursor"] = (rows[-1].device_id, rows[-1].kind)
    return report
