"""目录待核索引。事实仍由行为观察持有，任何批次都不提供处置身份。"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict

from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import array

from app.db.models import ProbePendingCorrelation as Note

LIMIT = 64


def batch_key(fact, valid_boot):
    # 无有效启动键时逐条隔离。执行线索与写入线索分开。
    parts = [
        fact["tenant"],
        fact["product"],
        fact["device"],
        fact["boot_id"] if valid_boot else "?" + fact["observation_id"],
        fact["kind"],
        fact["path"].rsplit("/", 1)[0],
        str(int(fact["observed_at"].timestamp()) // 10),
    ]
    return hashlib.sha256(
        json.dumps(parts, separators=(",", ":"), ensure_ascii=False).encode()
    ).hexdigest()


async def append(db, notes):
    """调用者已取得设备发布锁。GIN 查重，仅读取未满的尾块。"""
    incoming = {n["observation_ids"][0]: n for n in notes}
    ids = sorted(incoming)
    for start in range(0, len(ids), 512):
        rows = await db.scalars(
            select(Note.observation_ids).where(
                Note.observation_ids.op("?|")(array(ids[start : start + 512]))
            )
        )
        for members in rows:
            for oid in members:
                incoming.pop(oid, None)
    groups = defaultdict(list)
    for oid, note in incoming.items():
        groups[note["batch_id"], note["reason"]].append(oid)
    keys = sorted({key for key, _ in groups})
    for start in range(0, len(keys), 512):
        block = keys[start : start + 512]
        tails = await db.scalars(
            select(Note)
            .where(Note.batch_id.in_(block), func.jsonb_array_length(Note.observation_ids) < LIMIT)
            .order_by(Note.note_id)
            .with_for_update()
        )
        for row in tails:
            more = groups.get((row.batch_id, row.reason))
            if more:
                count = LIMIT - len(row.observation_ids)
                row.observation_ids = [*row.observation_ids, *more[:count]]
                del more[:count]
        for key in block:
            for reason in REASONS:
                more = groups.get((key, reason), [])
                for offset in range(0, len(more), LIMIT):
                    members = more[offset : offset + LIMIT]
                    n = incoming[members[0]]
                    db.add(
                        Note(
                            note_id=n["note_id"],
                            batch_id=key,
                            source_tenant_id=n["tenant"],
                            device_id=n["device"],
                            file_path=n["path"],
                            reason=reason,
                            observation_ids=members,
                            idempotency_key=n["idempotency_key"],
                        )
                    )
        await db.flush()
    return len(incoming)


REASONS = (
    "object_unknown",
    "fd_candidate",
    "audit_open_candidate",
    "live_lookup",
    "object_only",
    "missing_file_identity",
    "missing_generation",
    "exec_attempt_only",
    "identity_conflict",
)


def visible(tenant, devices, batches=None):
    """逐成员检查来源修订。投影失败时先隐藏旧证据，不牵连同批其余观察。"""
    from sqlalchemy import true
    from sqlalchemy.orm import aliased

    from app.db.models import BehaviorObservation as Obs
    from app.db.models import SourceObject

    ids = func.jsonb_array_elements_text(Note.observation_ids).table_valued("value").lateral()
    newer = aliased(Obs)
    # 在单行主键 LATERAL 内完成修订与覆盖核验，避免数组估算 100 行导致外层对 source_object 退化为全表 Hash Anti Join。
    obs = (
        select(
            Obs.observation_id,
            Obs.source_object_id,
            Obs.observed_at,
            Obs.normalized_attributes,
            Obs.action,
        )
        .where(
            Obs.observation_id == ids.c.value,
            Obs.source_tenant_id == tenant,
            Obs.connector_id == Note.device_id,
            ~select(1).where(newer.supersedes_observation_id == Obs.observation_id).exists(),
            ~select(1)
            .where(
                SourceObject.source_record_id == Obs.provenance["source_record_id"].astext,
                SourceObject.source_tenant_id == tenant,
                SourceObject.connector_id == Obs.connector_id,
                SourceObject.current_state_version > Obs.source_revision,
            )
            .exists(),
        )
        .limit(1)
        .correlate(Note, ids)
        .lateral("obs_pk")
    )
    stmt = (
        select(
            Note.batch_id,
            Note.device_id,
            Note.reason,
            Note.file_path,
            obs.c.observation_id,
            obs.c.source_object_id,
            obs.c.observed_at,
            obs.c.normalized_attributes,
            obs.c.action,
        )
        .select_from(Note)
        .join(ids, true())
        .join(obs, true())
        .where(Note.source_tenant_id == tenant)
    )
    if devices is not None:
        stmt = stmt.where(Note.device_id.in_(devices))
    if batches is not None:
        stmt = stmt.where(Note.batch_id.in_(batches))
    return stmt.subquery()


def _field(attrs, key):
    return func.coalesce(func.nullif(attrs[key].astext, ""), attrs["attributes"][key].astext)


async def count_batches(db, tenant, devices) -> int:
    if devices is not None and not devices:
        return 0
    # 避免 PG 因 jsonb_array_elements_text 默认估算 100 行触发高延迟 LLVM JIT。
    await db.execute(text("SET LOCAL jit=off"))
    rows = visible(tenant, devices).c
    return int(
        await db.scalar(select(func.count(func.distinct(rows.batch_id)))) or 0
    )


async def page(db, tenant, devices, start, size):
    from sqlalchemy import case

    if devices is not None and not devices:
        return 0, []
    # 避免 PG 因 jsonb_array_elements_text 默认估算 100 行触发高延迟 LLVM JIT。
    await db.execute(text("SET LOCAL jit=off"))
    rows = visible(tenant, devices).c
    groups = (
        select(rows.batch_id, func.max(rows.observed_at).label("last"))
        .group_by(rows.batch_id)
        .subquery()
    )
    # 一次快照先对已聚合批次分页并顺带读出总数，避免重复扫描待核明细。
    batches = (
        await db.execute(
            select(groups.c.batch_id, func.count().over().label("total_groups"))
            .order_by(groups.c.last.desc(), groups.c.batch_id)
            .offset(start)
            .limit(size)
        )
    ).all()
    if not batches:
        total = await db.scalar(select(func.count()).select_from(groups)) if start else 0
        return int(total or 0), []
    total = int(batches[0][1])
    keys = [row[0] for row in batches]
    c = visible(tenant, devices, keys).c
    attrs = c.normalized_attributes
    obj = _field(attrs, "fileObjectId")
    observed = case(
        (
            obj.op("~")(r"^[0-9]{1,20}:[1-9][0-9]{0,19}$")
            & _field(attrs, "fileIdentitySource").in_(("path_snapshot", "proc_exe_snapshot")),
            obj,
        )
    )
    stats = await db.execute(
        select(
            c.batch_id,
            c.device_id,
            func.min(c.file_path),
            func.min(c.observed_at),
            func.max(c.observed_at),
            func.count(),
            func.count(func.distinct(observed)),
            func.min(c.observation_id),
            func.min(_field(attrs, "boot_id")),
            func.min(c.action),
            *(func.count().filter(c.reason == reason) for reason in REASONS),
        ).group_by(c.batch_id, c.device_id)
    )
    results = {}
    for key, device, path, first, last, count, objects, preview, boot, action, *counts in stats:
        gaps = {k: v for k, v in zip(REASONS, counts, strict=True) if v}
        results[key] = {
            "note_id": key,
            "device_id": device,
            "file_path": path.rsplit("/", 1)[0],
            "reason": next(iter(gaps), "unknown"),
            "reason_counts": gaps,
            "observation_ids": [preview],
            "has_more_sources": count > 1,
            "observation_count": count,
            "distinct_objects": objects,
            "first_seen": first.isoformat(),
            "last_seen": last.isoformat(),
            "activity": "exec" if action == "execute" else "write",
            "boot_id": boot,
            "relation": "待核关联",
            "admission_reason": "pending_correlation",
            "established": False,
        }
    return total, [results[key] for key in keys]


async def members(db, tenant, devices, key, start, size):
    from app.services.probe_incident_assembler import _evidence_path

    await db.execute(text("SET LOCAL jit=off"))
    batch = visible(tenant, devices, [key])
    c = batch.c
    total = await db.scalar(select(func.count()).select_from(batch))
    rows = await db.execute(
        select(c).order_by(c.observed_at, c.observation_id).offset(start).limit(size)
    )
    items = []
    for row in rows:
        attrs = row.normalized_attributes
        nested = attrs.get("attributes") if isinstance(attrs.get("attributes"), dict) else {}
        kind = (
            "exec"
            if row.action == "execute" or attrs.get("source_event_name") == "PROC_EXEC"
            else "write"
        )
        items.append(
            {
                "source_object_id": row.source_object_id,
                "observation_id": row.observation_id,
                "observed_at": row.observed_at.isoformat(),
                "reason": row.reason,
                "file_path": _evidence_path(kind, attrs, nested),
            }
        )
    return {"items": items, "total": total}
