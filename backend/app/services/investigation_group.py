"""同一授权域、设备、启动实例、规则演进和强对象交集共享一项调查义务。"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, tuple_
from sqlalchemy.dialects.postgresql import array
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.ohos_probe.translator import normalized_boot_id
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


async def _batch_event_objects(
    session: AsyncSession,
    events: list[orm.SecurityEvent],
    sources: dict[str, orm.SourceObject],
) -> dict[str, set[str]]:
    """批量加载所有代表来源对象编号，避免逐事件循环查询。"""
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
    resolved: dict[tuple[str, str, str, str, str], str] = {}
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
                ] = oid

    objects_by_event: dict[str, set[str]] = {}
    for event_id, keys in event_refs.items():
        objs = {resolved[k] for k in keys if k in resolved}
        if objs:
            objects_by_event[event_id] = objs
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


async def _compute_desired_groups(
    session: AsyncSession, tenant: str, device: str | None = None
) -> tuple[
    dict[str, dict[str, Any]],
    set[str],
    list[orm.ProbeInvestigationGroup],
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
        return {}, set(), existing

    sources = await _batch_sources(session, events)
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

    parent = {event.event_id: event.event_id for event, *_ in facts}

    def find(item: str) -> str:
        while parent[item] != item:
            parent[item] = parent[parent[item]]
            item = parent[item]
        return item

    def union(left: str, right: str) -> None:
        a, b = find(left), find(right)
        if a != b:
            parent[b] = a

    # 按 (device, boot, batch, object_id) 倒排索引在线性时间内求交集并查集。
    owner_by_object: dict[tuple[str, str, str, str], str] = {}
    for event, device_id, boot, batch, objects in facts:
        for obj in objects:
            key = (device_id, boot, batch, obj)
            prev = owner_by_object.get(key)
            if prev is None:
                owner_by_object[key] = event.event_id
            else:
                union(prev, event.event_id)

    clusters: dict[str, list[tuple[orm.SecurityEvent, str, str, str, set[str]]]] = defaultdict(list)
    for item in facts:
        clusters[find(item[0].event_id)].append(item)

    split_by_members = {
        frozenset(str(item) for item in row.member_event_ids): row.group_id
        for row in existing
        if row.split
    }
    keep_split: set[str] = set()
    desired: dict[str, dict[str, Any]] = {}
    for members in clusters.values():
        if len(members) < 2:
            continue
        ids = sorted(item[0].event_id for item in members)
        member_set = frozenset(ids)
        if member_set in split_by_members:
            keep_split.add(split_by_members[member_set])
            continue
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
    return desired, keep_split, existing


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
    """只读预检是否有合并义务变更；稳态读请求零写事务、零表锁竞争。"""
    async with session_factory() as reader:
        desired, keep_split, existing = await _compute_desired_groups(reader, tenant, device)
        if not _groups_differs(desired, keep_split, existing):
            return 0
    async with session_factory() as writer, writer.begin():
        return await refresh_groups(writer, tenant, device)


async def refresh_groups(session: AsyncSession, tenant: str, device: str | None = None) -> int:
    desired, keep_split, existing = await _compute_desired_groups(session, tenant, device)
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
