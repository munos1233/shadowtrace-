"""同一授权域、设备、启动实例、规则演进和强对象交集共享一项调查义务。"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import delete, func, select, text, tuple_
from sqlalchemy.dialects.postgresql import array, insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.contracts import get_telemetry_evidence_port
from app.core.probe_access import PROBE_PRODUCTS
from app.db import models as orm
from app.services.auto_investigate_policy import _normalized_snapshot

_RULES = {
    "ransomware_bulk_rename",
    "ransomware_high_entropy_writes",
    "ransomware_combined",
}
_RANK = {"critical": 2, "high": 1}


def _nested(normalized: dict[str, Any]) -> dict[str, Any]:
    attrs = normalized.get("attributes")
    return attrs if isinstance(attrs, dict) else {}


def _text(normalized: dict[str, Any], key: str) -> str:
    value = normalized.get(key)
    if not isinstance(value, str) or not value:
        value = _nested(normalized).get(key)
    return value.strip() if isinstance(value, str) else ""


def _rule(event: Any) -> str:
    normalized = _normalized_snapshot(event)
    return _text(normalized, "ioc_rule_id") or _text(normalized, "rule_id")


def _batch(event: Any) -> str:
    return _text(_normalized_snapshot(event), "ransomware_batch")


def _boot(event: Any, source: orm.SourceObject | None) -> str:
    normalized_boot_id = get_telemetry_evidence_port().normalized_boot_id
    boot = normalized_boot_id(_text(_normalized_snapshot(event), "boot_id"))
    if boot:
        return boot
    payload = source.raw_payload if source is not None else None
    if isinstance(payload, dict):
        return normalized_boot_id(payload.get("bootId"))
    return ""


def _ids(payload: dict[str, Any] | None) -> list[str]:
    if not isinstance(payload, dict):
        return []
    values = payload.get("representativeIds")
    if not isinstance(values, list):
        return []
    return [item for item in values if isinstance(item, str) and item]


def _object_id(row: orm.SourceObject | None) -> str:
    if row is None or row.current_state_version != 1:
        return ""
    normalized = row.normalized if isinstance(row.normalized, dict) else {}
    if str(normalized.get("withdrawn") or "").lower() == "true":
        return ""
    payload = row.raw_payload.get("payload") if isinstance(row.raw_payload, dict) else None
    if not isinstance(payload, dict):
        return ""
    value = payload.get("fileObjectId")
    return value if isinstance(value, str) and value else ""


async def _batch_sources(
    session: AsyncSession, events: list[orm.SecurityEvent]
) -> dict[str, orm.SourceObject]:
    """批量加载事件主来源，替代逐事件 N+1 点查。"""
    if not events:
        return {}
    by_record_id: dict[str, orm.SourceObject] = {}
    record_ids = sorted(
        {e.current_primary_source_record_id for e in events if e.current_primary_source_record_id}
    )
    if record_ids:
        for row in await session.scalars(
            select(orm.SourceObject).where(orm.SourceObject.source_record_id.in_(record_ids))
        ):
            by_record_id[row.source_record_id] = row

    result: dict[str, orm.SourceObject] = {}
    fallback_refs: list[tuple[str, str, str, str, str]] = []
    fallback_events: list[tuple[str, tuple[str, str, str, str, str]]] = []
    for event in events:
        if event.current_primary_source_record_id in by_record_id:
            result[event.event_id] = by_record_id[event.current_primary_source_record_id]
            continue
        ref = event.creation_source_ref or {}
        if not isinstance(ref, dict):
            continue
        key = (
            str(ref.get("source_tenant_id") or ""),
            str(ref.get("connector_id") or ""),
            str(ref.get("source_product") or ""),
            str(ref.get("source_kind") or "alert"),
            str(ref.get("source_object_id") or ""),
        )
        if key[0] and key[1] and key[4]:
            fallback_refs.append(key)
            fallback_events.append((event.event_id, key))

    if fallback_refs:
        unique_refs = sorted(set(fallback_refs))
        by_ref: dict[tuple[str, str, str, str, str], orm.SourceObject] = {}
        for start in range(0, len(unique_refs), 512):
            rows = await session.scalars(
                select(orm.SourceObject).where(
                    tuple_(
                        orm.SourceObject.source_tenant_id,
                        orm.SourceObject.connector_id,
                        orm.SourceObject.source_product,
                        orm.SourceObject.source_kind,
                        orm.SourceObject.source_object_id,
                    ).in_(unique_refs[start : start + 512])
                )
            )
            for row in rows:
                by_ref[
                    (
                        row.source_tenant_id,
                        row.connector_id,
                        row.source_product,
                        row.source_kind,
                        row.source_object_id,
                    )
                ] = row
        for event_id, key in fallback_events:
            if key in by_ref:
                result[event_id] = by_ref[key]
    return result


def _rep_boot(row: orm.SourceObject) -> str:
    payload = row.raw_payload if isinstance(row.raw_payload, dict) else {}
    normalized = row.normalized if isinstance(row.normalized, dict) else {}
    normalized_boot_id = get_telemetry_evidence_port().normalized_boot_id
    return normalized_boot_id(payload.get("bootId")) or normalized_boot_id(
        normalized.get("boot_id")
    )


async def _batch_event_objects(
    session: AsyncSession,
    events: list[orm.SecurityEvent],
    sources: dict[str, orm.SourceObject],
) -> dict[str, set[str]]:
    """批量加载所有代表来源对象编号，并核对代表来源与告警的 boot_id 一致。"""
    needed: set[tuple[str, str, str, str, str]] = set()
    event_refs: dict[str, list[tuple[str, str, str, str, str]]] = {}
    for event in events:
        source = sources.get(event.event_id)
        if source is None or not isinstance(source.raw_payload, dict):
            continue
        payload = source.raw_payload.get("payload")
        ids = _ids(payload if isinstance(payload, dict) else None)
        if not ids:
            continue
        keys = [
            (
                source.source_tenant_id,
                source.source_product,
                source.connector_id,
                source.source_kind,
                item,
            )
            for item in ids
        ]
        event_refs[event.event_id] = keys
        needed.update(keys)

    if not needed:
        return {}
    resolved: dict[tuple[str, str, str, str, str], tuple[str, str]] = {}
    all_keys = sorted(needed)
    for start in range(0, len(all_keys), 512):
        rows = await session.scalars(
            select(orm.SourceObject).where(
                tuple_(
                    orm.SourceObject.source_tenant_id,
                    orm.SourceObject.source_product,
                    orm.SourceObject.connector_id,
                    orm.SourceObject.source_kind,
                    orm.SourceObject.source_object_id,
                ).in_(all_keys[start : start + 512])
            )
        )
        for row in rows:
            oid = _object_id(row)
            if oid:
                resolved[
                    (
                        row.source_tenant_id,
                        row.source_product,
                        row.connector_id,
                        row.source_kind,
                        row.source_object_id,
                    )
                ] = (oid, _rep_boot(row))

    objects_by_event: dict[str, set[str]] = {}
    for event in events:
        keys = event_refs.get(event.event_id)
        if not keys:
            continue
        event_boot = _boot(event, sources.get(event.event_id))
        objs = set()
        for k in keys:
            item = resolved.get(k)
            if item is None:
                continue
            oid, rep_boot = item
            if event_boot and (not rep_boot or rep_boot != event_boot):
                continue
            objs.add(oid)
        if objs:
            objects_by_event[event.event_id] = objs
    return objects_by_event


async def event_objects(session: AsyncSession, event: orm.SecurityEvent) -> set[str]:
    sources = await _batch_sources(session, [event])
    return (await _batch_event_objects(session, [event], sources)).get(event.event_id, set())


def _group_id(tenant: str, device: str, boot: str, batch: str, members: list[str]) -> str:
    digest = hashlib.sha256(
        "|".join((tenant, device, boot, batch, ",".join(members))).encode()
    ).hexdigest()
    return "igrp-" + digest[:24]


def _primary(events: list[orm.SecurityEvent]) -> orm.SecurityEvent:
    def key(event: orm.SecurityEvent):
        seen = event.occurred_at or event.created_at or datetime.min.replace(tzinfo=UTC)
        return (_RANK.get(str(event.severity).lower(), 0), seen, event.event_id)

    return max(events, key=key)


def _collect_watched_refs(
    events: list[orm.SecurityEvent], sources: dict[str, orm.SourceObject]
) -> dict[str, set[str]]:
    watched: dict[str, set[str]] = defaultdict(set)
    for event in events:
        ref = event.creation_source_ref or {}
        connector = str(ref.get("connector_id") or "") if isinstance(ref, dict) else ""
        if not connector:
            continue
        primary_oid = str(ref.get("source_object_id") or "") if isinstance(ref, dict) else ""
        if primary_oid:
            watched[connector].add(primary_oid)
        source = sources.get(event.event_id)
        if source is not None:
            if source.source_object_id:
                watched[connector].add(source.source_object_id)
            raw_payload = source.raw_payload if isinstance(source.raw_payload, dict) else {}
            payload = raw_payload.get("payload")
            for rep_id in _ids(payload if isinstance(payload, dict) else None):
                watched[connector].add(rep_id)
    return watched


async def _compute_desired_groups(
    session: AsyncSession, tenant: str, device: str | None = None
) -> tuple[
    dict[str, dict[str, Any]],
    set[str],
    list[orm.ProbeInvestigationGroup],
]:
    desired, keep_split, existing, _watched = await _compute_desired_groups_with_refs(
        session, tenant, device
    )
    return desired, keep_split, existing


async def _compute_desired_groups_with_refs(
    session: AsyncSession, tenant: str, device: str | None = None
) -> tuple[
    dict[str, dict[str, Any]],
    set[str],
    list[orm.ProbeInvestigationGroup],
    dict[str, set[str]],
]:
    query = select(orm.SecurityEvent).where(
        orm.SecurityEvent.creation_source_ref["source_tenant_id"].astext == tenant,
        orm.SecurityEvent.creation_source_ref["source_product"].astext.in_(PROBE_PRODUCTS),
        orm.SecurityEvent.severity.in_(("critical", "high")),
        orm.SecurityEvent.status != "closed",
        orm.SecurityEvent.closed_at.is_(None),
    )
    if device:
        query = query.where(orm.SecurityEvent.creation_source_ref["connector_id"].astext == device)
    events = [event for event in await session.scalars(query) if _rule(event) in _RULES]

    existing = list(
        await session.scalars(
            select(orm.ProbeInvestigationGroup).where(
                orm.ProbeInvestigationGroup.source_tenant_id == tenant,
                *(
                    [orm.ProbeInvestigationGroup.device_id == device]
                    if device
                    else []
                ),
            )
        )
    )
    if not events:
        return {}, set(), existing, {}

    sources = await _batch_sources(session, events)
    watched_refs = _collect_watched_refs(events, sources)
    objects_by_event = await _batch_event_objects(session, events, sources)

    facts: list[tuple[orm.SecurityEvent, str, str, str, set[str]]] = []
    for event in events:
        source = sources.get(event.event_id)
        boot = _boot(event, source)
        batch = _batch(event)
        objects = objects_by_event.get(event.event_id, set())
        ref = event.creation_source_ref or {}
        connector = str(ref.get("connector_id") or "") if isinstance(ref, dict) else ""
        if boot and batch and connector and objects:
            facts.append((event, connector, boot, batch, objects))

    def _cluster(items: list[tuple[orm.SecurityEvent, str, str, str, set[str]]]):
        parent = {event.event_id: event.event_id for event, *_ in items}

        def find(item: str) -> str:
            while parent[item] != item:
                parent[item] = parent[parent[item]]
                item = parent[item]
            return item

        def union(left: str, right: str) -> None:
            a, b = find(left), find(right)
            if a != b:
                parent[b] = a

        owner_by_object: dict[tuple[str, str, str, str], str] = {}
        for event, device_id, boot, batch, objects in items:
            for obj in objects:
                key = (device_id, boot, batch, obj)
                prev = owner_by_object.get(key)
                if prev is None:
                    owner_by_object[key] = event.event_id
                else:
                    union(prev, event.event_id)

        grouped: dict[str, list[tuple[orm.SecurityEvent, str, str, str, set[str]]]] = defaultdict(
            list
        )
        for item in items:
            grouped[find(item[0].event_id)].append(item)
        return list(grouped.values())

    split_rows = [
        (row.group_id, frozenset(str(item) for item in row.member_event_ids))
        for row in existing
        if row.split
    ]
    keep_split: set[str] = set()
    desired: dict[str, dict[str, Any]] = {}

    def _emit_group(members: list[tuple[orm.SecurityEvent, str, str, str, set[str]]]) -> None:
        if len(members) < 2:
            return
        ids = sorted(item[0].event_id for item in members)
        events_in = [item[0] for item in members]
        primary = _primary(events_in)
        objects = sorted(set().union(*(item[4] for item in members)))
        group_id = _group_id(tenant, members[0][1], members[0][2], members[0][3], ids)
        desired[group_id] = {
            "group_id": group_id,
            "source_tenant_id": tenant,
            "device_id": members[0][1],
            "boot_id": members[0][2],
            "batch_key": members[0][3],
            "primary_event_id": primary.event_id,
            "member_event_ids": ids,
            "object_ids": objects,
        }

    for members in _cluster(facts):
        if len(members) < 2:
            continue
        member_set = frozenset(item[0].event_id for item in members)
        matched_splits = [
            (gid, sset) for gid, sset in split_rows if sset and sset <= member_set
        ]
        if matched_splits:
            protected: set[str] = set()
            for gid, sset in matched_splits:
                keep_split.add(gid)
                protected.update(sset)
            remaining = [item for item in members if item[0].event_id not in protected]
            for sub_members in _cluster(remaining):
                _emit_group(sub_members)
            continue
        _emit_group(members)
    return desired, keep_split, existing, watched_refs


def _groups_differs(
    desired: dict[str, dict[str, Any]],
    keep_split: set[str],
    existing: list[orm.ProbeInvestigationGroup],
) -> bool:
    existing_by_id = {row.group_id: row for row in existing}
    keep_ids = set(desired) | keep_split
    if set(existing_by_id) != keep_ids:
        return True
    for group_id, spec in desired.items():
        row = existing_by_id.get(group_id)
        if row is None or row.split:
            return True
        if (
            row.primary_event_id != spec["primary_event_id"]
            or list(row.member_event_ids) != spec["member_event_ids"]
            or list(row.object_ids) != spec["object_ids"]
        ):
            return True
    return False


async def sync_groups_if_needed(
    session_factory: Any, tenant: str, device: str | None = None
) -> int:
    """只读预检调查分组脏水位；无关普通遥测零重算、零写事务、零表锁竞争。"""
    dirty_devices: list[str] = []
    async with session_factory() as reader:
        state_t = orm.ProbeInvestigationGroupState
        dirty_q = select(state_t.device_id).where(
            state_t.source_tenant_id == tenant,
            state_t.dirty_seq > state_t.synced_seq,
        )
        if device:
            dirty_q = dirty_q.where(state_t.device_id == device)
        dirty_devices = sorted({str(d) for d in await reader.scalars(dirty_q)})
        if not dirty_devices:
            # 兼容绕过触发器或历史未初始化水位行的场景：仅当水位表为空时做一次轻量核对。
            any_state_q = select(state_t.device_id).where(state_t.source_tenant_id == tenant)
            if device:
                any_state_q = any_state_q.where(state_t.device_id == device)
            has_state = await reader.scalar(any_state_q.limit(1)) is not None
            if has_state:
                return 0
            ev_q = select(orm.SecurityEvent.event_id).where(
                orm.SecurityEvent.creation_source_ref["source_tenant_id"].astext == tenant,
                orm.SecurityEvent.creation_source_ref["source_product"].astext.in_(PROBE_PRODUCTS),
                orm.SecurityEvent.severity.in_(("critical", "high")),
            )
            grp_q = select(orm.ProbeInvestigationGroup.group_id).where(
                orm.ProbeInvestigationGroup.source_tenant_id == tenant,
            )
            if device:
                ev_q = ev_q.where(
                    orm.SecurityEvent.creation_source_ref["connector_id"].astext == device
                )
                grp_q = grp_q.where(orm.ProbeInvestigationGroup.device_id == device)
            if (
                await reader.scalar(ev_q.limit(1)) is None
                and await reader.scalar(grp_q.limit(1)) is None
            ):
                return 0
            dirty_devices = [device] if device else []

    written = 0
    if dirty_devices:
        for dev in dirty_devices:
            async with session_factory() as writer, writer.begin():
                written += await refresh_groups(writer, tenant, dev)
        return written
    async with session_factory() as writer, writer.begin():
        return await refresh_groups(writer, tenant, device)


async def _sync_watched_refs(
    session: AsyncSession,
    tenant: str,
    target_devices: set[str],
    watched_refs: dict[str, set[str]],
) -> None:
    ref_t = orm.ProbeInvestigationGroupRef
    for dev in sorted(target_devices):
        desired = watched_refs.get(dev, set())
        current = set(
            await session.scalars(
                select(ref_t.source_object_id).where(
                    ref_t.source_tenant_id == tenant,
                    ref_t.device_id == dev,
                )
            )
        )
        to_remove = sorted(current - desired)
        if to_remove:
            await session.execute(
                delete(ref_t).where(
                    ref_t.source_tenant_id == tenant,
                    ref_t.device_id == dev,
                    ref_t.source_object_id.in_(to_remove),
                )
            )
        to_add = sorted(desired - current)
        if to_add:
            stmt = pg_insert(ref_t).values(
                [
                    {"source_tenant_id": tenant, "device_id": dev, "source_object_id": oid}
                    for oid in to_add
                ]
            ).on_conflict_do_nothing()
            await session.execute(stmt)


async def refresh_groups(session: AsyncSession, tenant: str, device: str | None = None) -> int:
    lock_key = f"probe_investigation_group:{tenant}:{device}" if device else f"probe_investigation_group:{tenant}"
    await session.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": lock_key},
    )
    state_t = orm.ProbeInvestigationGroupState
    seq_q = select(state_t.device_id, state_t.dirty_seq).where(
        state_t.source_tenant_id == tenant
    )
    if device:
        seq_q = seq_q.where(state_t.device_id == device)
    seq_snapshot = {str(dev): int(seq) for dev, seq in (await session.execute(seq_q)).all()}

    desired, keep_split, existing, watched_refs = await _compute_desired_groups_with_refs(
        session, tenant, device
    )
    existing_by_id = {row.group_id: row for row in existing}
    keep = set(desired) | keep_split
    written = 0
    for group_id, spec in desired.items():
        row = existing_by_id.get(group_id)
        if row is None:
            session.add(
                orm.ProbeInvestigationGroup(
                    **spec,
                    split=False,
                    version=1,
                )
            )
            written += 1
        else:
            changed = (
                row.primary_event_id != spec["primary_event_id"]
                or list(row.member_event_ids) != spec["member_event_ids"]
                or list(row.object_ids) != spec["object_ids"]
                or row.split
            )
            if changed:
                row.primary_event_id = spec["primary_event_id"]
                row.member_event_ids = spec["member_event_ids"]
                row.object_ids = spec["object_ids"]
                row.split = False
                row.version = int(row.version or 1) + 1
                written += 1

    deleted = 0
    for row in existing:
        if row.group_id not in keep:
            await session.delete(row)
            deleted += 1
    if written or deleted:
        await session.flush()

    target_devices = set(seq_snapshot) | set(watched_refs) | {row.device_id for row in existing}
    if device:
        target_devices.add(device)
    if target_devices:
        await _sync_watched_refs(session, tenant, target_devices, watched_refs)
        now = datetime.now(UTC)
        state_rows = [
            {
                "source_tenant_id": tenant,
                "device_id": dev,
                "dirty_seq": seq_snapshot.get(dev, 0),
                "synced_seq": seq_snapshot.get(dev, 0),
                "updated_at": now,
            }
            for dev in sorted(target_devices)
        ]
        stmt = pg_insert(state_t).values(state_rows)
        stmt = stmt.on_conflict_do_update(
            index_elements=[state_t.source_tenant_id, state_t.device_id],
            set_={
                "synced_seq": func.greatest(state_t.synced_seq, stmt.excluded.synced_seq),
                "updated_at": stmt.excluded.updated_at,
            },
        )
        await session.execute(stmt)
    return written


def _stage_payload(row: orm.SecurityEvent) -> dict[str, Any]:
    when = row.occurred_at or row.created_at
    return {
        "event_id": row.event_id,
        "incident_id": "alert-" + row.event_id,
        "title": row.title,
        "severity": row.severity,
        "rule_id": _rule(row),
        "publication_version": row.investigation_version,
        "occurred_at": when.isoformat() if when else None,
    }


async def stages_for_many(
    session: AsyncSession, event_ids: list[str]
) -> dict[str, list[dict[str, Any]]]:
    """一次批量查出本页全部告警的演进阶段，消除逐条告警 N+1 查询。"""
    unique_ids = sorted({str(eid) for eid in event_ids if eid})
    if not unique_ids:
        return {}
    groups = list(
        await session.scalars(
            select(orm.ProbeInvestigationGroup).where(
                orm.ProbeInvestigationGroup.split.is_(False),
                orm.ProbeInvestigationGroup.member_event_ids.op("?|")(array(unique_ids)),
            )
        )
    )
    members_by_event: dict[str, list[str]] = {}
    all_member_ids: set[str] = set(unique_ids)
    for group in groups:
        member_list = [str(item) for item in (group.member_event_ids or [])]
        for eid in member_list:
            if eid in unique_ids and eid not in members_by_event:
                members_by_event[eid] = member_list
                all_member_ids.update(member_list)
    events_by_id = {
        row.event_id: row
        for row in await session.scalars(
            select(orm.SecurityEvent).where(orm.SecurityEvent.event_id.in_(sorted(all_member_ids)))
        )
    }
    result: dict[str, list[dict[str, Any]]] = {}
    for eid in unique_ids:
        ids = members_by_event.get(eid, [eid])
        rows = [events_by_id[mid] for mid in ids if mid in events_by_id]
        rows.sort(
            key=lambda item: (
                item.occurred_at or item.created_at or datetime.min.replace(tzinfo=UTC),
                item.event_id,
            )
        )
        result[eid] = [_stage_payload(row) for row in rows]
    return result


async def group_object_keys_for_many(
    session: AsyncSession, event_ids: list[str]
) -> dict[str, str]:
    unique_ids = sorted({str(eid) for eid in event_ids if eid})
    if not unique_ids:
        return {}
    groups = list(
        await session.scalars(
            select(orm.ProbeInvestigationGroup).where(
                orm.ProbeInvestigationGroup.split.is_(False),
                orm.ProbeInvestigationGroup.member_event_ids.op("?|")(array(unique_ids)),
            )
        )
    )
    keys: dict[str, str] = {}
    for group in groups:
        gkey = f"{group.device_id}:group:{group.group_id}"
        for eid in group.member_event_ids or []:
            eid_str = str(eid)
            if eid_str in unique_ids and eid_str not in keys:
                keys[eid_str] = gkey
    return keys


async def stages_for(session: AsyncSession, event_id: str) -> list[dict[str, Any]]:
    return (await stages_for_many(session, [event_id])).get(event_id, [])


async def split_group(
    session: AsyncSession, tenant: str, event_id: str
) -> orm.ProbeInvestigationGroup | None:
    group = await session.scalar(
        select(orm.ProbeInvestigationGroup)
        .where(
            orm.ProbeInvestigationGroup.source_tenant_id == tenant,
            orm.ProbeInvestigationGroup.split.is_(False),
            orm.ProbeInvestigationGroup.member_event_ids.contains([event_id]),
        )
        .with_for_update()
    )
    if group is None:
        return None
    group.split = True
    group.version = int(group.version or 1) + 1
    await session.flush()
    return group
