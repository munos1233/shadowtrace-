"""冷签名只补充来源事件。不同写者按设备串行处理，先到的样本可跨网关重启等待。"""

from __future__ import annotations

import hashlib
import logging
from time import time_ns

from sqlalchemy import select, text

from app.adapters.ohos_probe.command import canonical_json
from app.adapters.ohos_probe.exec_revision import (
    candidate_root,
    current_frame,
    logical_id,
    withdrawn,
)
from app.adapters.ohos_probe.translator import normalized_boot_id
from app.db import models as orm

logger = logging.getLogger(__name__)
KIND = "SIGNATURE_PENDING"
MAX_WAITING = 1024
MAX_EVIDENCE = 32
MAX_WAIT_MS = 30 * 86400000
MAINTENANCE_BATCH = 64
MAX_CONFLICTS = 256
_FINAL_CONFLICTS = {
    "revision_conflict",
    "boot_conflict",
    "identity_conflict",
    "path_conflict",
    "bundle_conflict",
    "user_conflict",
    "evidence_full",
}


def _identity(frame):
    subject = frame.get("subject") or {}
    payload = frame.get("payload") or {}
    if not isinstance(subject, dict) or not isinstance(payload, dict):
        return {"boot": ""}
    hap = payload.get("hapSignature") or {}
    if not isinstance(hap, dict):
        hap = {}
    identity = {
        "boot": normalized_boot_id(frame.get("bootId")),
        "observer": frame.get("processObserverId"),
        **{
            key: subject.get(key)
            for key in ("pid", "startTicks", "execGen", "uid", "tokenId", "exePath", "bundleName")
        },
        "user": payload.get("userId"),
        "app": hap.get("appId") or payload.get("appId"),
        "version": hap.get("bundleVersionCode", payload.get("bundleVersionCode")),
    }

    for key in ("fileObjectId", "fileSha256", "sha256"):
        if key in payload:
            identity[key] = payload[key]
    if any(
        not isinstance(v, (str, int, type(None)))
        or isinstance(v, bool)
        or (isinstance(v, str) and len(v) > 4096)
        for v in identity.values()
    ):
        return {"boot": ""}
    return identity


def _binding(original, sample):
    target, sender = _identity(original), sample["identity"]
    if not target["boot"] or target["boot"] != sender["boot"]:
        return "boot_conflict"
    for key in (
        "observer",
        "pid",
        "startTicks",
        "execGen",
        "uid",
        "tokenId",
        "exePath",
        "bundleName",
        "user",
        "app",
        "version",
        "fileObjectId",
        "fileSha256",
        "sha256",
    ):
        left, right = target.get(key), sender.get(key)
        if (
            left not in (None, "", -1)
            and right not in (None, "", -1)
            and (type(left) is not type(right) or left != right)
        ):
            return "identity_conflict"
    evidence = sample["fact"]
    if evidence["scope"] == "executable_path":
        if not target["exePath"] or target["exePath"] != sender["exePath"]:
            return "path_conflict"
        return "path_observation"
    bundle = evidence.get("bundle_name")
    if any(v and bundle and v != bundle for v in (target["bundleName"], sender["bundleName"])):
        return "bundle_conflict"
    uid = sender["uid"]
    if type(uid) is not int or uid < 200000 or target["uid"] != uid:
        return "unbound"
    if any(
        v is not None and (type(v) is not int or v != uid // 200000)
        for v in (target["user"], sender["user"])
    ):
        return "user_conflict"
    if not (
        bundle
        and target["bundleName"] == bundle
        and target["app"]
        and target["app"] == evidence.get("app_id")
        and type(target["version"]) is int
        and target["version"] == evidence.get("bundle_version_code")
    ):
        return "unbound"
    return "install_record"


def _sample(translated):
    attrs = translated.normalized_attributes
    fact = attrs.get("hap_signature") or attrs.get("executable_integrity")
    source = attrs.get("signature_source_event_id")
    if not source or source == translated.event_id or not isinstance(fact, dict):
        return None
    data = {
        "source": source,
        "identity": _identity(translated.raw_payload),
        "fact": fact,
        "tenant": translated.source_reference.source_tenant_id,
        "product": translated.source_reference.source_product,
    }
    # 证书摘要、采样时刻和安装身份都参与幂等键，补传时不依赖投递 ID。
    data["key"] = hashlib.sha256(canonical_json(data).encode()).hexdigest()
    data["sampleId"] = translated.event_id[:128]
    return data


async def _target(db, device, sample):
    src, link, event = orm.SourceObject, orm.SourceEventLink, orm.SecurityEvent
    ref = dict(
        source_product=sample["product"],
        source_tenant_id=sample["tenant"],
        connector_id=device,
        source_kind="alert",
        source_object_id=sample["source"],
    )
    source = await db.scalar(
        select(src).where(*(getattr(src, k) == v for k, v in ref.items())).with_for_update()
    )
    if source is None and (root := candidate_root(sample["source"])):
        ref["source_object_id"] = root
        source = await db.scalar(
            select(src).where(*(getattr(src, k) == v for k, v in ref.items())).with_for_update()
        )
        # 补证可能先于对应执行修订。不能把尚未收到的版本钉死到旧版。
        if source is not None:
            snapshot = current_frame(source.normalized)
            if not snapshot or snapshot.get("eventId") != sample["source"]:
                return None
    if source is None:
        return None
    # 来源是归档主体。只对同一冻结版本、唯一且仍为主来源的事件保留兼容投影。
    row = None
    if source.current_state_version == 1:
        matches = (
            await db.scalars(
                select(event)
                .join(link, event.event_id == link.event_id)
                .where(
                    link.source_record_id == source.source_record_id,
                    link.role.in_(("primary", "provisional")),
                    event.current_primary_source_record_id == source.source_record_id,
                )
                .limit(2)
                .with_for_update(of=event)
            )
        ).all()
        if len(matches) == 1 and all(
            (matches[0].creation_source_ref or {}).get(k) == v for k, v in ref.items()
        ):
            row = matches[0]
    archive = await db.get(
        orm.ProbeSignatureArchive, (source.source_record_id, source.current_state_version)
    )
    if archive is None:
        archive = orm.ProbeSignatureArchive(
            source_record_id=source.source_record_id,
            source_revision=source.current_state_version,
            evidence=[],
        )
    return source, row, archive


def _source_frame(source, sample):
    frame = source.raw_payload
    if source.current_state_version > 1:
        # raw_payload 永远是首版。修订后没有可核实的新帧及时间界限时，不能借用旧身份。
        attrs = (source.normalized or {}).get("attributes")
        frame = attrs.get("raw_alert_snapshot") if isinstance(attrs, dict) else None
        stamp = frame.get("timestampMs") if isinstance(frame, dict) else None
        updated = source.current_source_updated_at
        if (
            not updated
            or type(stamp) is not int
            or stamp != round(updated.timestamp() * 1000)
            or sample["fact"].get("sampled_at_ms", 0) < stamp
        ):
            return None
    if (
        not isinstance(frame, dict)
        or frame.get("deviceId") != source.connector_id
        or logical_id(frame) != source.source_object_id
        or frame.get("eventId") != sample["source"]
        or withdrawn(frame)
    ):
        return None
    origin = frame.get("source")
    if not isinstance(origin, dict):
        return None
    if frame.get("category") == "A1_PROCESS":
        name = origin.get("eventName")
        if name == "PROC_EXEC" or (
            name == "PROC_FORK" and sample["fact"]["scope"] == "installed_hap"
        ):
            return frame
    if (
        frame.get("category") == "A8_HAP_PERM"
        and origin.get("layer") == "CES"
        and origin.get("domain") == "CES_PACKAGE"
        and sample["fact"]["scope"] == "installed_hap"
    ):
        return frame
    return None


def _append(db, source, row, archive, sample, now):
    if sample.get("target") not in (None, [source.source_record_id, source.current_state_version]):
        return "revision_conflict"
    frame = _source_frame(source, sample)
    if frame is None:
        return "revision_conflict"
    binding = _binding(frame, sample)
    if binding.endswith("_conflict"):
        return binding
    if any(e.get("sampleKey") == sample["key"] for e in archive.evidence):
        return "duplicate"
    if len(archive.evidence) >= MAX_EVIDENCE:
        return "evidence_full"
    fact = {
        **sample["fact"],
        "sourceEventId": sample["source"],
        "sourceRecordId": source.source_record_id,
        "sourceRevision": source.current_state_version,
        "sampleId": sample["sampleId"],
        "sampleKey": sample["key"],
        "binding": binding,
        "mergedAtMs": now,
    }
    archive.evidence = [*archive.evidence, fact]
    db.add(archive)
    if row is not None:
        snap = dict(row.raw_alert_snapshot or {})
        normalized = dict(snap.get("normalized") or {})
        evidence = list(normalized.get("signature_evidence") or [])
        if len(evidence) < MAX_EVIDENCE and not any(
            e.get("sampleKey") == sample["key"] for e in evidence
        ):
            normalized["signature_evidence"] = [*evidence, fact]
            row.raw_alert_snapshot = {**snap, "normalized": normalized}
            row.row_version = int(row.row_version or 1) + 1
    return "merged"


async def _process(db, device, now, *, translated=None, sample=None):
    # 固定锁序为设备、来源、事件。首写和重启补挂也走同一顺序。
    await db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:key, 0))"), {"key": KIND + device}
    )
    record = await db.get(orm.ProbeObservation, (device, KIND))
    state = dict(record.state) if record else {}
    waiting = dict(state.get("waiting", {}))
    pending = {k: v for k, v in waiting.items() if now - v["received"] <= MAX_WAIT_MS}
    dropped = len(waiting) - len(pending)
    conflicts = dict(state.get("conflicts", {}))
    conflict_delta = 0
    for key, item in list(pending.items()):
        if item.get("reason") in _FINAL_CONFLICTS or item.get("retryable") is False:
            conflicts[key] = item
            del pending[key]
            conflict_delta += 1
    if sample:
        pending.setdefault(sample["key"], {**sample, "received": now})
    maintenance = translated is None
    if maintenance:
        # 每轮最多八条，游标持久化，冲突项不会永久阻挡后续未处理样本。
        cursor = state.get("cursor", "")
        keys = sorted(pending, key=lambda k: (k <= cursor, k))[:MAINTENANCE_BATCH]
        if keys:
            state["cursor"] = keys[-1]
    else:
        ref = translated.source_reference
        source_id = sample["source"] if sample else translated.event_id
        keys = [
            k
            for k, item in pending.items()
            if item["source"] == source_id
            and item["tenant"] == ref.source_tenant_id
            and item["product"] == ref.source_product
        ]

    groups = {}
    for key in keys:
        item = pending[key]
        groups.setdefault((item["tenant"], item["product"], item["source"]), []).append(item)
    changed = False
    for group in groups.values():
        target = await _target(db, device, group[0])
        if not target:
            continue
        source = target[0]
        for item in group:
            if source.current_state_version > 1:
                # 采样可能晚于更正时刻。已在旧版归档的同一事实不可通过补传改绑。
                archive = orm.ProbeSignatureArchive
                previous = await db.scalar(
                    select(archive.source_revision)
                    .where(
                        archive.source_record_id == source.source_record_id,
                        archive.source_revision < source.current_state_version,
                        archive.evidence.contains([{"sampleKey": item["key"]}]),
                    )
                    .limit(1)
                )
                if previous is not None:
                    del pending[item["key"]]
                    continue
            outcome = _append(db, *target, item, now)
            if outcome in ("merged", "duplicate"):
                del pending[item["key"]]
                changed |= outcome == "merged"
            elif outcome in _FINAL_CONFLICTS or str(outcome).endswith("_conflict"):
                # 已确定冲突的样本离开等待池，单独记账，避免挡住可重试缺来源项。
                conflicts[item["key"]] = {
                    "target": [source.source_record_id, source.current_state_version],
                    **item,
                    "reason": outcome,
                    "retryable": False,
                }
                pending.pop(item["key"], None)
                conflict_delta += 1
            else:
                pending[item["key"]] = {
                    "target": [source.source_record_id, source.current_state_version],
                    **item,
                    "reason": outcome,
                    "retryable": True,
                }
    if len(pending) > MAX_WAITING:
        oldest = min(
            pending,
            key=lambda k: (
                pending[k].get("retryable") is not False,
                not pending[k].get("reason"),
                pending[k]["received"],
            ),
        )
        del pending[oldest]
        dropped += 1
    if dropped:
        logger.warning("COLLECTOR_GAP source=SIGNATURE device=%s dropped=%d", device, dropped)
    if len(conflicts) > MAX_CONFLICTS:
        for key, _item in sorted(conflicts.items(), key=lambda pair: pair[1].get("received", 0))[
            : len(conflicts) - MAX_CONFLICTS
        ]:
            del conflicts[key]
    if waiting != pending or dropped or conflict_delta or (maintenance and keys):
        if record is None:
            record = orm.ProbeObservation(device_id=device, kind=KIND)
            db.add(record)
        record.state = {
            **state,
            "waiting": pending,
            "conflicts": conflicts,
            "conflict_count": int(state.get("conflict_count", 0)) + conflict_delta,
            "dropped": state.get("dropped", 0) + dropped,
            "dropped_delta": dropped,
            "waiting_count": len(pending),
            "oldest_waiting_ms": (
                min(item["received"] for item in pending.values()) if pending else None
            ),
        }
        changed = True
    return changed


async def sweep_signatures(cursor=None, *, session_factory=None):
    """仅轮询有待补证的设备，独立于 ACK 和事件派发。"""
    if session_factory is None:
        from app.db.session import get_session_factory

        session_factory = get_session_factory()
    obs = orm.ProbeObservation
    async with session_factory() as db, db.begin():
        device = await db.scalar(
            select(obs.device_id)
            .where(
                # 使用与迁移一致的部分索引，空等待设备无需扫描或展开 JSON。
                text("kind = 'SIGNATURE_PENDING' AND state->'waiting' <> '{}'::jsonb"),
                obs.device_id > (cursor or ""),
            )
            .order_by(obs.device_id)
            .limit(1)
        )
        if device:
            await _process(db, device, time_ns() // 1000000)
        return device


async def reconcile_signatures(translated, session_factory):
    attrs = translated.normalized_attributes
    incoming = translated.is_signature_sample
    if (
        not incoming
        and attrs.get("source_event_name") not in ("PROC_EXEC", "PROC_FORK")
        and attrs.get("source_domain") != "CES_PACKAGE"
    ):
        return False
    sample = _sample(translated) if incoming else None
    if incoming and sample is None:
        raise ValueError("invalid signature sample")
    async with session_factory() as db, db.begin():
        return await _process(
            db, translated.device_id, time_ns() // 1000000, translated=translated, sample=sample
        )
