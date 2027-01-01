"""从已发布的事件解析当前有效主来源，创建引用只用于校验出处。"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SecurityEvent, SourceEventLink, SourceObject
from app.models.enums import SourceDisposition
from app.models.ids import canonical_source_identity
from app.services.analysis_admission import signal_issue

SCOPE = ("source_product", "source_tenant_id", "connector_id")
IDENTITY = (*SCOPE, "source_kind", "source_object_id")


def primary_reference(event: SecurityEvent) -> dict[str, Any] | None:
    """按主指针解析不可变快照。查询反证时也需要知道它归属的来源。"""
    from app.services.events.serializers import stable_source_record_id

    origin = event.creation_source_ref
    records = event.source_reference_snapshots
    if (
        event.primary_conflict
        or not isinstance(origin, dict)
        or not isinstance(records, list)
        or origin not in records
        or not event.current_primary_source_record_id
    ):
        return None
    primary = None
    for ref in records:
        if not isinstance(ref, dict) or not all(
            isinstance(ref.get(k), str) and ref[k] for k in IDENTITY
        ):
            continue
        if any(ref[k] != origin.get(k) for k in SCOPE):
            continue
        identity = canonical_source_identity(**{k: ref[k] for k in IDENTITY})
        if stable_source_record_id(identity=identity) != event.current_primary_source_record_id:
            continue
        if primary is not None and any(
            primary.get(k) != ref.get(k) for k in (*IDENTITY, "source_object_type")
        ):
            return None
        primary = ref
    return primary


def current_reference(event: SecurityEvent) -> dict[str, Any] | None:
    """处置目录、草案和批准共享。指针歧义、反证或撤回均不可首次下发。"""
    ref = primary_reference(event)
    if not ref or signal_issue(event.raw_alert_snapshot or {}) in (
        "weak_attribution",
        "source_closed",
        "evidence_unavailable",
    ):
        return None
    disposition = event.disposition_source_ref
    if disposition is not None and (
        not isinstance(disposition, dict)
        or any(disposition.get(key) != ref[key] for key in IDENTITY)
    ):
        return None
    return ref


ACTIVE_DISPOSITIONS = frozenset(
    (
        SourceDisposition.UNKNOWN.value,
        SourceDisposition.PENDING.value,
        SourceDisposition.PROCESSING.value,
    )
)


def matches_publication(event: SecurityEvent, source: SourceObject) -> bool:
    """旧版晋升后的错误投影可能恰好对应主记录 v1，未核对前不能首次派送。"""
    return (
        not event.primary_conflict
        and bool(event.evidence_digest)
        and event.current_primary_source_record_id == source.source_record_id
        and event.published_source_version is not None
        and event.published_source_version == source.current_state_version
    )


async def response_source(
    session: AsyncSession, event: SecurityEvent, *, lock: bool = False
) -> SourceObject | None:
    """处置目录只读，确认、审批和首次外发在事件锁之后锁定同一主来源。"""
    ref = current_reference(event)
    if not ref or event.closed_at is not None:
        return None
    query = (
        select(SourceObject)
        .join(SourceEventLink, SourceEventLink.source_record_id == SourceObject.source_record_id)
        .where(
            SourceEventLink.event_id == event.event_id,
            SourceEventLink.role.in_(("primary", "provisional")),
            SourceEventLink.source_record_id == event.current_primary_source_record_id,
        )
        .execution_options(populate_existing=True)
    )
    source = await session.scalar(query.with_for_update() if lock else query)
    if (
        source is None
        or not matches_publication(event, source)
        or source.current_source_disposition not in ACTIVE_DISPOSITIONS
        or any(getattr(source, k) != ref.get(k) for k in (*IDENTITY, "source_object_type"))
        or signal_issue(source.normalized)
        in ("source_closed", "weak_attribution", "evidence_unavailable")
    ):
        return None
    return source
