"""Event ingestion, connector registration, and late-evidence recheck scheduling."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast
from weakref import WeakKeyDictionary

import orjson
from sqlalchemy import case, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.core.errors import ValidationError
from app.core.event_bus import EventBus
from app.db import models as orm
from app.models.enums import (
    DispositionPolicy,
    EventStatus,
    EventType,
    FinalVerdict,
    Severity,
    SourceObjectKind,
)
from app.models.ids import canonical_source_identity, new_event_id
from app.models.security_event import SecurityEvent
from app.models.source import SourceReference
from app.services.context_service import EventContextStore, event_summary_from_security_event
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_publication import lock_source_families, project_facts
from app.services.events.serializers import (
    FILE_DEDUP_WINDOW,
    LINK_ROLE_PRIMARY,
    LINK_ROLE_PROVISIONAL,
    LINK_ROLE_RELATED,
    PROMOTION_NONE,
    IngestableSource,
    IngestResult,
    StateMachinePort,
    _CreateBundle,
    _failed_ingest_result,
    _ingest_result_from_bundle,
    _normalized_baseline_from_dict,
    _ref_dump,
    _security_event_from_row,
    _snapshot_has_risk_baseline,
    _source_snapshot_from_row,
    locator_from_reference,
    should_apply_source_update,
    stable_source_record_id,
)
from app.services.source_policy_resolver import (
    SourcePolicyResolver,
    connector_policy_from_row,
    is_live_ingest_source,
)

logger = logging.getLogger(__name__)


class LateEvidenceRecheckTracker:
    """Tracks dev-mode fallback late-evidence recheck tasks for graceful drain.

    In Celery mode (``TASK_MODE=celery``), late-evidence rechecks are dispatched
    durably via ``shadowtrace.recheck_late_evidence`` so process restarts never
    drop pending rechecks. Only non-Celery dev mode (or broker outage fallback)
    uses tracked in-process tasks, which are drained during application shutdown.
    """

    def __init__(self, *, concurrency: int = 4) -> None:
        self._concurrency = concurrency
        self.tasks: set[asyncio.Task[Any]] = set()
        self._semaphores: WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
            WeakKeyDictionary()
        )

    def _semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        sem = self._semaphores.get(loop)
        if sem is None:
            sem = asyncio.Semaphore(self._concurrency)
            self._semaphores[loop] = sem
        return sem

    def schedule_background(self, session_factory: Any, source_record_id: str) -> bool:
        from app.services.readonly_review import recheck_source_record

        try:
            sem = self._semaphore()
        except RuntimeError:
            logger.warning(
                "skipping background late evidence recheck without running loop "
                "source_record_id=%s",
                source_record_id,
            )
            return False

        async def _recheck() -> None:
            async with sem:
                try:
                    await recheck_source_record(session_factory, source_record_id)
                except Exception:
                    logger.exception(
                        "late evidence recheck failed after source commit source_record_id=%s",
                        source_record_id,
                    )

        task = asyncio.create_task(_recheck())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)
        return True

    async def drain(self, *, timeout_s: float = 10.0) -> int:
        """Await in-flight dev background rechecks on shutdown; cancel only if timed out."""
        pending = [task for task in list(self.tasks) if not task.done()]
        if not pending:
            return 0
        done, still_pending = await asyncio.wait(pending, timeout=timeout_s)
        for task in still_pending:
            task.cancel()
        if still_pending:
            await asyncio.gather(*still_pending, return_exceptions=True)
        return len(done)


_RECHECK_TRACKER = LateEvidenceRecheckTracker()
# Backwards-compatible reference to currently active dev-mode fallback tasks.
_RECHECK_TASKS: set[asyncio.Task[Any]] = _RECHECK_TRACKER.tasks


async def drain_late_evidence_rechecks(*, timeout_s: float = 10.0) -> int:
    """Gracefully drain tracked dev-mode late-evidence recheck tasks on shutdown."""
    return await _RECHECK_TRACKER.drain(timeout_s=timeout_s)


def _schedule_late_evidence_recheck(
    session_factory: Any, source_record_id: str
) -> str:
    """Dispatch durable late-evidence recheck via Celery, with dev fallback."""
    from app.core.config import TaskMode, get_settings

    settings = get_settings()
    if settings.task_mode is TaskMode.CELERY:
        try:
            from app.core.celery_app import celery_app
            from app.tasks.investigation_intent_tasks import (
                INTENT_QUEUE,
                RECHECK_LATE_EVIDENCE_TASK,
            )

            celery_app.send_task(
                RECHECK_LATE_EVIDENCE_TASK,
                kwargs={"source_record_id": source_record_id},
                queue=INTENT_QUEUE,
            )
            return "celery"
        except Exception:
            logger.warning(
                "durable celery late-evidence dispatch failed for source_record_id=%s; "
                "falling back to tracked background task (periodic readonly_review sweep "
                "also preserves durability)",
                source_record_id,
                exc_info=True,
            )
    _RECHECK_TRACKER.schedule_background(session_factory, source_record_id)
    return "background"



class EventIngestMixin:
    """Ingestion and event creation methods mixed into ``EventService``."""

    _session_factory: async_sessionmaker[AsyncSession]
    _store: EventContextStore
    _bus: EventBus | None
    _state_machine: StateMachinePort | None
    _policy: SourcePolicyResolver
    _degraded: DegradedFlagService
    _investigation_intent: Any
    _settings: Any

    if TYPE_CHECKING:
        async def _link_related_source_to_incident_event(
            self,
            session: AsyncSession,
            source: IngestableSource,
            related_obj: orm.SourceObject,
            related_record_id: str,
        ) -> _CreateBundle | None: ...

        async def _promote_or_relate_alerts(
            self,
            session: AsyncSession,
            source: IngestableSource,
            incident_obj: orm.SourceObject,
            incident_record_id: str,
            occurred: datetime,
        ) -> _CreateBundle | None: ...

        async def _admit_publication(
            self, session: AsyncSession, event: orm.SecurityEvent
        ) -> tuple[str, ...]: ...

        async def republish_in_session(
            self,
            session: AsyncSession,
            event: orm.SecurityEvent,
            *,
            incoming: IngestableSource | None = None,
            primary_changed: bool = True,
            preview: bool = False,
        ) -> bool: ...

        async def finish_supporting_publication(self, bundle: _CreateBundle | None) -> None: ...

        @staticmethod
        def _baseline(primary: orm.SourceObject, event_type: str) -> dict[str, Any]: ...

        @staticmethod
        async def _publish_context(session: AsyncSession, event: orm.SecurityEvent) -> None: ...

    async def _attach_auto_investigate_intent(
        self,
        session: AsyncSession,
        event: orm.SecurityEvent,
        source: IngestableSource,
        *,
        link_role: str,
        created_or_promoted: bool,
    ) -> str | None:
        if self._investigation_intent is None:
            return None
        ref = source.reference
        return cast(
            str | None,
            await self._investigation_intent.maybe_create_pending_in_session(
                session,
                event,
                link_role=link_role,
                source_product=ref.source_product,
                created_or_promoted=created_or_promoted,
            ),
        )


    async def ingest_source_object(
        self,
        source_object: IngestableSource,
        *,
        fail_soft: bool = False,
    ) -> IngestResult:
        """Upsert source_object and attach / create / promote an internal event."""
        try:
            bundle = await self._ingest_with_unique_retry(source_object)
        except ValidationError as exc:
            if fail_soft:
                return _failed_ingest_result(exc, source_object)
            raise
        if bundle.event is not None:
            await self._post_create_side_effects(
                bundle.event,
                force_context_refresh=not bundle.idempotent,
                publish_event=bundle.created or bundle.promoted,
            )
            if bundle.intent_ids and self._investigation_intent is not None:
                self._investigation_intent.schedule_dispatch(
                    event_id=bundle.event.event_id,
                    intent_id=bundle.intent_ids[0] if len(bundle.intent_ids) == 1 else None,
                    trigger="ingest",
                )
        for affected in bundle.affected:
            await self.finish_supporting_publication(affected)
        for merged_event_id in bundle.merged_event_ids:
            await self._store.delete_cached_context(merged_event_id)
        result = _ingest_result_from_bundle(bundle)
        if result.accepted and result.source_record_id:
            from app.core.probe_access import PROBE_PRODUCTS

            ref = getattr(source_object, "reference", None)
            if ref is None or getattr(ref, "source_product", None) in PROBE_PRODUCTS:
                _schedule_late_evidence_recheck(self._session_factory, result.source_record_id)
        return result


    async def create_event_from_source(
        self, primary_ref: SourceReference, **kwargs: Any
    ) -> SecurityEvent:
        """Create (or idempotently return) an event for a primary source reference."""
        ingest = IngestableSource(reference=primary_ref, **kwargs)
        bundle = await self._ingest_with_unique_retry(ingest)
        assert bundle.event is not None
        await self._post_create_side_effects(
            bundle.event,
            force_context_refresh=not bundle.idempotent,
            publish_event=bundle.created or bundle.promoted,
        )
        if bundle.intent_ids and self._investigation_intent is not None:
            self._investigation_intent.schedule_dispatch(
                event_id=bundle.event.event_id,
                intent_id=bundle.intent_ids[0] if len(bundle.intent_ids) == 1 else None,
                trigger="ingest",
            )
        for affected in bundle.affected:
            await self.finish_supporting_publication(affected)
        for merged_event_id in bundle.merged_event_ids:
            await self._store.delete_cached_context(merged_event_id)
        return _security_event_from_row(bundle.event)


    async def create_event(
        self,
        raw_alert: dict[str, Any],
        source_type: str = "file",
        *,
        title: str | None = None,
        event_type: EventType = EventType.A1_PROCESS,
        severity: Severity = Severity.LOW,
        occurred_at: datetime | None = None,
        primary_entity: str | None = None,
    ) -> SecurityEvent:
        """File / manual fallback create path (no stable external source ID)."""
        now = occurred_at or datetime.now(UTC)
        payload_hash = hashlib.sha256(
            orjson.dumps(raw_alert, option=orjson.OPT_SORT_KEYS)
        ).hexdigest()
        entity_key = primary_entity or str(raw_alert.get("entity") or "unknown")
        identity = f"file|{entity_key}|{payload_hash}"
        event_id = new_event_id(identity, now)

        lock_material = f"{source_type}|{entity_key}|{payload_hash}".encode()
        advisory_lock_key = int.from_bytes(
            hashlib.sha256(lock_material).digest()[:8], byteorder="big", signed=True
        )
        created = False
        async with self._session_factory() as session:
            async with session.begin():
                # Serialize the file/manual soft-dedup key across workers. Unlike a
                # process lock, this also covers multiple API workers and midnight
                # crossings where deterministic event IDs can differ.
                await session.execute(
                    text("SELECT pg_advisory_xact_lock(:lock_key)"),
                    {"lock_key": advisory_lock_key},
                )
                row = await session.get(orm.SecurityEvent, event_id)
                if row is None:
                    # Soft dedup: same payload_hash + primary entity within 1h.
                    window_start = now - FILE_DEDUP_WINDOW
                    candidates = (
                        await session.scalars(
                            select(orm.SecurityEvent).where(
                                orm.SecurityEvent.source_type == source_type,
                                orm.SecurityEvent.occurred_at >= window_start,
                                orm.SecurityEvent.occurred_at <= now + timedelta(seconds=1),
                            )
                        )
                    ).all()
                    row = next(
                        (
                            candidate
                            for candidate in candidates
                            if (candidate.raw_alert_snapshot or {}).get("payload_hash")
                            == payload_hash
                            and (candidate.raw_alert_snapshot or {}).get("primary_entity")
                            == entity_key
                        ),
                        None,
                    )

                if row is None:
                    creation_ref = SourceReference(
                        source_kind=SourceObjectKind.ALERT,
                        source_product="file",
                        source_tenant_id="local",
                        connector_id="file-local",
                        source_object_id=f"file-{payload_hash[:12]}",
                        raw_payload_hash=payload_hash,
                        ingested_at=now,
                    )
                    row = orm.SecurityEvent(
                        event_id=event_id,
                        event_type=event_type.value,
                        title=title or str(raw_alert.get("title") or "file alert"),
                        description=str(raw_alert.get("description") or ""),
                        status=EventStatus.NEW.value,
                        severity=severity.value,
                        final_verdict=FinalVerdict.NONE.value,
                        entities={},
                        creation_source_ref=_ref_dump(creation_ref),
                        source_reference_snapshots=[_ref_dump(creation_ref)],
                        disposition_source_ref=None,
                        disposition_policy=DispositionPolicy.NOT_REQUIRED.value,
                        raw_alert_ids=[creation_ref.source_object_id],
                        raw_alert_snapshot={
                            "payload_hash": payload_hash,
                            "primary_entity": entity_key,
                            "raw": raw_alert,
                        },
                        source_type=source_type,
                        occurred_at=now,
                    )
                    session.add(row)
                    session.add(
                        orm.EventAuditLog(
                            event_id=event_id,
                            from_status=None,
                            to_status=EventStatus.NEW.value,
                            operator="EventService",
                            reason="event_created",
                        )
                    )
                    await session.flush()
                    await session.refresh(row)
                    created = True

        await self._post_create_side_effects(
            row,
            force_context_refresh=created,
            publish_event=created,
        )
        return _security_event_from_row(row)


    async def _post_create_side_effects(
        self,
        row: orm.SecurityEvent,
        *,
        force_context_refresh: bool,
        publish_event: bool,
    ) -> None:
        """Idempotently ensure Context after the authoritative event commit.

        An earlier request may have committed ``security_event`` and then failed
        before ``init_context``. Repeated delivery must repair that partial state
        rather than returning a permanently context-less event.

        ``event_created`` is published only for created/promoted paths — never for
        context-repair / idempotent losers — to avoid duplicate bus events.
        """
        if row.evidence_digest:
            redis_ok = await self._store.sync_source_publication(row.event_id)
        else:
            summary = event_summary_from_security_event(row)
            init_result = await self._store.init_context(row.event_id, summary)
            initialized_now = init_result.initialized
            redis_ok = init_result.redis_ok
            if not initialized_now and force_context_refresh:
                set_result = await self._store.set(row.event_id, "event", summary)
                redis_ok = redis_ok and set_result.redis_ok

            snapshot_result = await self._ensure_source_snapshot(
                row,
                overwrite=force_context_refresh,
            )
            redis_ok = redis_ok and snapshot_result

        if not redis_ok:
            logger.warning(
                "Redis context sync failed for event_id=%s; marking degraded",
                row.event_id,
            )
            await self._degraded.set_flag(
                row.event_id,
                "redis_context_unavailable",
                True,
                writer="EventService",
            )
        if self._bus is not None and publish_event:
            payload = {
                "event_id": row.event_id,
                "event_type": row.event_type,
                "severity": row.severity,
                "created_at": row.created_at.isoformat(),
            }
            source = row.creation_source_ref
            if isinstance(source, dict) and isinstance(source.get("source_product"), str):
                payload["source_product"] = source["source_product"]
            await self._bus.publish_event(
                row.event_id,
                "event_created",
                payload,
            )


    async def _ensure_source_snapshot(
        self,
        row: orm.SecurityEvent,
        *,
        overwrite: bool,
    ) -> bool:
        """Write immutable source evidence; repair when the field was never initialized.

        ``overwrite=True`` (create/promote) refreshes snapshots after association
        changes. ``overwrite=False`` (idempotent replay) only fills a missing
        field so a crash between ``event`` init and snapshot write can heal.
        """
        snapshot = _source_snapshot_from_row(row)
        if not _snapshot_has_risk_baseline(snapshot):
            async with self._session_factory() as session:
                source_record_id = row.current_primary_source_record_id
                if source_record_id:
                    source_obj = await session.get(orm.SourceObject, source_record_id)
                    if source_obj is not None and source_obj.normalized:
                        baseline = _normalized_baseline_from_dict(
                            dict(source_obj.normalized),
                            event_type=row.event_type,
                        )
                        if baseline:
                            existing_norm = (
                                dict(snapshot["normalized"])
                                if isinstance(snapshot.get("normalized"), dict)
                                else {}
                            )
                            snapshot = {
                                **snapshot,
                                "normalized": {**existing_norm, **baseline},
                            }
        if not overwrite:
            async with self._session_factory() as session:
                exists = await session.scalar(
                    select(orm.EventContextFieldVersion.current_version).where(
                        orm.EventContextFieldVersion.event_id == row.event_id,
                        orm.EventContextFieldVersion.field_name == "source_snapshot",
                    )
                )
            if exists is not None:
                # Heal incomplete snapshots that predate ISSUE-102 baseline fields.
                if _snapshot_has_risk_baseline(snapshot):
                    existing = await self._store.get(row.event_id, "source_snapshot")
                    if isinstance(existing, dict) and not _snapshot_has_risk_baseline(existing):
                        repaired = {
                            **existing,
                            "normalized": dict(snapshot["normalized"]),
                        }
                        if existing.get("severity") is None and snapshot.get("severity"):
                            repaired["severity"] = snapshot["severity"]
                        result = await self._store.set(
                            row.event_id,
                            "source_snapshot",
                            repaired,
                        )
                        return result.redis_ok
                return True
        result = await self._store.set(row.event_id, "source_snapshot", snapshot)
        return result.redis_ok


    async def _ingest_with_unique_retry(self, source: IngestableSource) -> _CreateBundle:
        """Resolve concurrent delivery races by rereading the canonical row/link."""
        try:
            return await self._ingest(source)
        except IntegrityError as exc:
            if getattr(exc.orig, "sqlstate", None) != "23505":
                raise
            logger.info(
                "Concurrent source ingest won by another transaction; rereading "
                "canonical link connector_id=%s source_object_id=%s",
                source.reference.connector_id,
                source.reference.source_object_id,
            )
            return await self._ingest(source)


    @staticmethod
    def _validate_explicit_associations(source: IngestableSource) -> None:
        """Reject malformed or cross-connector explicit associations."""
        primary = source.reference
        associations: list[tuple[SourceReference, SourceObjectKind]] = []
        if source.incident_ref is not None:
            associations.append((source.incident_ref, SourceObjectKind.INCIDENT))
        associations.extend(
            (related, SourceObjectKind.ALERT) for related in source.related_alert_refs
        )
        primary_scope = (
            primary.source_product,
            primary.source_tenant_id,
            primary.connector_id,
        )
        for related, expected_kind in associations:
            if related.source_kind is not expected_kind:
                raise ValidationError(
                    "explicit source association has invalid kind or source scope",
                    error_code="adapter_validation_error",
                    details={
                        "source_object_id": primary.source_object_id,
                        "related_source_object_id": related.source_object_id,
                        "expected_kind": expected_kind.value,
                    },
                )
            if expected_kind is SourceObjectKind.INCIDENT:
                # Logs/assets may arrive on a different connector than the parent incident.
                if (
                    related.source_product != primary.source_product
                    or related.source_tenant_id != primary.source_tenant_id
                ):
                    raise ValidationError(
                        "explicit source association has invalid kind or source scope",
                        error_code="adapter_validation_error",
                        details={
                            "source_object_id": primary.source_object_id,
                            "related_source_object_id": related.source_object_id,
                            "expected_kind": expected_kind.value,
                        },
                    )
                continue
            related_scope = (
                related.source_product,
                related.source_tenant_id,
                related.connector_id,
            )
            if related_scope != primary_scope:
                raise ValidationError(
                    "explicit source association has invalid kind or source scope",
                    error_code="adapter_validation_error",
                    details={
                        "source_object_id": primary.source_object_id,
                        "related_source_object_id": related.source_object_id,
                        "expected_kind": expected_kind.value,
                    },
                )


    async def _ingest(self, source: IngestableSource) -> _CreateBundle:
        self._validate_explicit_associations(source)
        ref = source.reference
        identity = canonical_source_identity(
            source_product=ref.source_product,
            source_tenant_id=ref.source_tenant_id,
            connector_id=ref.connector_id,
            source_kind=ref.source_kind.value,
            source_object_id=ref.source_object_id,
        )
        source_record_id = stable_source_record_id(identity=identity)
        occurred = source.occurred_at or ref.source_updated_at or datetime.now(UTC)

        async with self._session_factory() as session:
            async with session.begin():
                await lock_source_families(
                    session,
                    ref,
                    ref.source_object_id,
                    source.incident_ref.source_object_id if source.incident_ref else "",
                    *(a.source_object_id for a in source.related_alert_refs),
                )
                await self._ensure_connector(session, source)
                # 与审批、投递一致的锁序，避免先锁来源再等待事件。
                existing_link = await session.scalar(
                    select(orm.SourceEventLink)
                    .where(orm.SourceEventLink.source_record_id == source_record_id)
                    .order_by(
                        case(
                            (orm.SourceEventLink.role == LINK_ROLE_PRIMARY, 0),
                            (orm.SourceEventLink.role == LINK_ROLE_PROVISIONAL, 1),
                            else_=2,
                        ),
                        orm.SourceEventLink.id,
                    )
                )
                linked = (
                    await session.get(
                        orm.SecurityEvent, existing_link.event_id, with_for_update=True
                    )
                    if existing_link is not None
                    else None
                )
                obj, source_state = await self._upsert_source_object(
                    session, source, source_record_id
                )
                if existing_link is not None:
                    assert linked is not None
                    changed = source_state == "update" and await self.republish_in_session(
                        session,
                        linked,
                        incoming=source,
                        primary_changed=(
                            linked.current_primary_source_record_id == source_record_id
                        ),
                    )
                    intent_ids = await self._admit_publication(session, linked) if changed else ()
                    return _CreateBundle(
                        event=linked,
                        source_record_id=source_record_id,
                        created=False,
                        idempotent=not changed,
                        intent_ids=intent_ids,
                        source_object_id=ref.source_object_id,
                        source_revision=int(obj.current_state_version),
                        link_role=existing_link.role,
                    )

                bundle = await self._link_new_source(
                    session, source, obj, source_record_id, occurred
                )
                if source_state == "insert" and ref.source_kind in (
                    SourceObjectKind.ALERT,
                    SourceObjectKind.INCIDENT,
                ):
                    bundle.affected = await self._recheck_other_owners(session, ref, bundle)
                return bundle

    async def _recheck_other_owners(
        self,
        session: AsyncSession,
        ref: SourceReference,
        bundle: _CreateBundle,
    ) -> tuple[_CreateBundle, ...]:
        """新到同名父对象可能消除原先唯一的跨连接器归属。"""
        if bundle.event is None:
            return ()
        source, link = orm.SourceObject, orm.SourceEventLink
        query = (
            select(link.event_id)
            .join(source, source.source_record_id == link.source_record_id)
            .where(
                source.source_product == ref.source_product,
                source.source_tenant_id == ref.source_tenant_id,
                source.source_object_id == ref.source_object_id,
                source.source_kind.in_(
                    [SourceObjectKind.INCIDENT.value, SourceObjectKind.ALERT.value]
                ),
                source.source_record_id != bundle.source_record_id,
                link.event_id != bundle.event.event_id,
            )
            .distinct()
            .order_by(link.event_id)
        )
        affected: list[_CreateBundle] = []
        for event_id in await session.scalars(query):
            event = await session.get(orm.SecurityEvent, event_id, with_for_update=True)
            if event is not None and await self.republish_in_session(
                session, event, primary_changed=False
            ):
                session.add(
                    orm.DataQualityError(
                        event_id=event_id,
                        stage="event_publication",
                        error_category="supporting_parent_conflict",
                        field_name="parent_source_object_id",
                        detail={"status": "pending_review", "incoming": bundle.source_record_id},
                    )
                )
                affected.append(
                    _CreateBundle(
                        event=event,
                        source_record_id=bundle.source_record_id,
                        created=False,
                        intent_ids=await self._admit_publication(session, event),
                    )
                )
        return tuple(affected)

    async def _link_new_source(
        self,
        session: AsyncSession,
        source: IngestableSource,
        obj: orm.SourceObject,
        source_record_id: str,
        occurred: datetime,
    ) -> _CreateBundle:
        ref = source.reference
        # Related Alert/Log/Asset with verified incident_ref → link to parent event.
        if source.incident_ref is not None and ref.source_kind in (
            SourceObjectKind.ALERT,
            SourceObjectKind.LOG,
            SourceObjectKind.ASSET,
        ):
            parent_bundle = await self._link_related_source_to_incident_event(
                session, source, obj, source_record_id
            )
            if parent_bundle is not None:
                return parent_bundle

        # Incident with verified related alerts → promote provisional children.
        if ref.source_kind is SourceObjectKind.INCIDENT and source.related_alert_refs:
            promoted = await self._promote_or_relate_alerts(
                session, source, obj, source_record_id, occurred
            )
            if promoted is not None:
                return promoted

        # 探针遥测只保留来源。同一对象的后续版本出现告警条件时才提升一次。
        from app.ingestion.probe_telemetry import is_probe_product, requires_security_event

        if is_probe_product(ref.source_product, source.source_type):
            alert = requires_security_event(source.normalized or {})
            if not alert or int(obj.current_state_version or 1) == 0:
                return _CreateBundle(
                    event=None,
                    source_record_id=source_record_id,
                    created=int(obj.current_state_version or 1) == 1 and not alert,
                    idempotent=False,
                    source_object_id=ref.source_object_id,
                    source_revision=int(obj.current_state_version),
                )

        # Fresh event (provisional for orphan alert; primary for incident/other).
        event = await self._create_new_event(
            session, source, obj, source_record_id, occurred
        )
        link_role = (
            LINK_ROLE_PROVISIONAL
            if ref.source_kind is SourceObjectKind.ALERT
            else LINK_ROLE_PRIMARY
        )
        intent_id = await self._attach_auto_investigate_intent(
            session,
            event,
            source,
            link_role=link_role,
            created_or_promoted=True,
        )
        probe_update = (
            is_probe_product(ref.source_product, source.source_type)
            and int(obj.current_state_version or 1) > 1
        )
        return _CreateBundle(
            event=event,
            source_record_id=source_record_id,
            created=not probe_update,
            promoted=probe_update,
            intent_ids=(intent_id,) if intent_id else (),
            source_object_id=ref.source_object_id,
            source_revision=int(obj.current_state_version),
            link_role=link_role,
        )


    async def _ensure_connector(
        self, session: AsyncSession, source: IngestableSource
    ) -> orm.SourceConnector:
        ref = source.reference
        connector = await session.get(orm.SourceConnector, ref.connector_id)
        if connector is not None:
            metadata = dict(connector.connector_metadata or {})
            metadata_tenant = metadata.get("source_tenant_id")
            if metadata_tenant is None:
                existing_tenants = set(
                    (
                        await session.scalars(
                            select(orm.SourceObject.source_tenant_id)
                            .where(orm.SourceObject.connector_id == ref.connector_id)
                            .distinct()
                        )
                    ).all()
                )
            else:
                existing_tenants = {str(metadata_tenant)}
            if connector.source_product != ref.source_product or existing_tenants - {
                ref.source_tenant_id
            }:
                raise ValidationError(
                    "connector tenant or product ownership conflicts with source reference",
                    error_code="adapter_validation_error",
                    details={
                        "connector_id": ref.connector_id,
                        "existing_source_product": connector.source_product,
                        "incoming_source_product": ref.source_product,
                        "existing_source_tenant_ids": sorted(existing_tenants),
                        "incoming_source_tenant_id": ref.source_tenant_id,
                    },
                )
            metadata["source_tenant_id"] = ref.source_tenant_id
            if source.source_type:
                existing_adapter = metadata.get("ingestion_adapter")
                if existing_adapter not in (None, source.source_type):
                    raise ValidationError(
                        "connector cannot be reassigned to a different ingestion adapter",
                        error_code="adapter_validation_error",
                        details={
                            "connector_id": ref.connector_id,
                            "existing_adapter": existing_adapter,
                            "incoming_adapter": source.source_type,
                        },
                    )
                metadata["ingestion_adapter"] = source.source_type
            connector.connector_metadata = metadata
            return connector
        settings = get_settings()
        is_mock = ref.source_product == "mock_xdr" or settings.source_mode == "mock_xdr"
        is_ohos = (
            ref.source_product in {"ohos_edr_probe", "ohos_probe"}
            or settings.source_mode in {"ohos_edr_probe", "ohos_probe"}
        )
        is_file_or_manual = (source.source_type or "").strip().lower() in {
            "file",
            "manual",
        }
        is_live = is_live_ingest_source(
            source_type=source.source_type,
            source_product=ref.source_product,
            source_mode=settings.source_mode,
        )
        if is_live and not is_ohos:
            raise ValidationError(
                "live connector must be provisioned with explicit disposition_policy_default",
                error_code="adapter_validation_error",
                details={
                    "connector_id": ref.connector_id,
                    "source_product": ref.source_product,
                },
            )
        connector = orm.SourceConnector(
            connector_id=ref.connector_id,
            source_product=ref.source_product,
            display_name=ref.connector_id,
            disposition_policy_default=(
                DispositionPolicy.REQUIRED.value
                if is_mock or is_ohos
                else DispositionPolicy.NOT_REQUIRED.value
                if is_file_or_manual
                else None
            ),
            connector_metadata=(
                {
                    **({"ingestion_adapter": source.source_type} if source.source_type else {}),
                    "source_tenant_id": ref.source_tenant_id,
                }
            ),
        )
        session.add(connector)
        await session.flush()
        return connector


    async def _upsert_source_object(
        self,
        session: AsyncSession,
        source: IngestableSource,
        source_record_id: str,
    ) -> tuple[orm.SourceObject, str]:
        ref = source.reference
        existing = await session.scalar(
            select(orm.SourceObject)
            .where(
                orm.SourceObject.source_product == ref.source_product,
                orm.SourceObject.source_tenant_id == ref.source_tenant_id,
                orm.SourceObject.connector_id == ref.connector_id,
                orm.SourceObject.source_kind == ref.source_kind.value,
                orm.SourceObject.source_object_id == ref.source_object_id,
            )
            .with_for_update()
        )
        if existing is not None:
            apply_revision = None
            if ref.source_product == "ohos_edr_probe" and ref.source_kind == SourceObjectKind.ALERT:
                from app.adapters.contracts import get_telemetry_evidence_port

                apply_revision = get_telemetry_evidence_port().revision_update(existing, source)
            if apply_revision is False or (
                apply_revision is None
                and not should_apply_source_update(
                    stored_updated_at=existing.current_source_updated_at,
                    stored_token=existing.current_concurrency_token,
                    incoming_updated_at=ref.source_updated_at,
                    incoming_token=ref.source_concurrency_token,
                )
            ):
                return existing, "unchanged"
            # Mutable current_* only — never overwrite investigation snapshot.
            existing.current_source_status_raw = ref.source_status_raw
            existing.current_source_disposition = ref.source_disposition.value
            existing.current_concurrency_token = ref.source_concurrency_token
            existing.current_source_updated_at = ref.source_updated_at
            existing.current_state_version += 1
            existing.normalized = source.normalized or {}
            from app.services.telemetry_board import stamp_source_board

            stamp_source_board(existing)
            await session.flush()
            return existing, "update"

        obj = orm.SourceObject(
            source_record_id=source_record_id,
            source_product=ref.source_product,
            source_tenant_id=ref.source_tenant_id,
            connector_id=ref.connector_id,
            source_kind=ref.source_kind.value,
            source_object_id=ref.source_object_id,
            source_object_type=ref.source_object_type,
            parent_source_object_id=ref.parent_source_object_id,
            source_status_raw=ref.source_status_raw,
            source_disposition=ref.source_disposition.value,
            source_concurrency_token=ref.source_concurrency_token,
            source_updated_at=ref.source_updated_at,
            schema_version=ref.schema_version,
            ingested_at=ref.ingested_at or datetime.now(UTC),
            raw_payload_hash=ref.raw_payload_hash,
            normalized=source.normalized or {},
            raw_payload=source.raw_payload or {},
            current_source_status_raw=ref.source_status_raw,
            current_source_disposition=ref.source_disposition.value,
            current_concurrency_token=ref.source_concurrency_token,
            current_source_updated_at=ref.source_updated_at,
            current_state_version=1,
        )
        session.add(obj)
        await session.flush()
        from app.services.telemetry_board import stamp_source_board

        stamp_source_board(obj)
        return obj, "insert"


    async def _resolve_policy(
        self, session: AsyncSession, source: IngestableSource
    ) -> DispositionPolicy:
        connector = await session.get(orm.SourceConnector, source.reference.connector_id)
        settings = get_settings()
        source_type = source.source_type
        if source_type is None and source.reference.source_product == "file":
            source_type = "file"
        is_live = is_live_ingest_source(
            source_type=source_type,
            source_product=source.reference.source_product,
            source_mode=settings.source_mode,
        )
        connector_policy = connector_policy_from_row(connector)
        try:
            policy = self._policy.resolve(
                source_type=source_type,
                source_kind=source.reference.source_kind,
                source_product=source.reference.source_product,
                connector_policy_default=connector_policy,
                source_mode=settings.source_mode,
                live_configured=is_live and connector_policy is None,
            )
        except ValueError as exc:
            raise ValidationError(
                str(exc),
                error_code="adapter_validation_error",
                details={
                    "connector_id": source.reference.connector_id,
                    "source_product": source.reference.source_product,
                    "source_mode": settings.source_mode,
                },
            ) from exc
        return policy


    async def _create_new_event(
        self,
        session: AsyncSession,
        source: IngestableSource,
        obj: orm.SourceObject,
        source_record_id: str,
        occurred: datetime,
    ) -> orm.SecurityEvent:
        ref = source.reference
        identity = canonical_source_identity(
            source_product=ref.source_product,
            source_tenant_id=ref.source_tenant_id,
            connector_id=ref.connector_id,
            source_kind=ref.source_kind.value,
            source_object_id=ref.source_object_id,
        )
        event_id = new_event_id(identity, occurred)
        collision_salt = 0
        while True:
            existing = await session.get(orm.SecurityEvent, event_id)
            if existing is None:
                break
            existing_ref = existing.creation_source_ref or {}
            existing_identity = canonical_source_identity(
                source_product=existing_ref.get("source_product", ""),
                source_tenant_id=existing_ref.get("source_tenant_id", ""),
                connector_id=existing_ref.get("connector_id", ""),
                source_kind=existing_ref.get("source_kind", ""),
                source_object_id=existing_ref.get("source_object_id", ""),
            )
            if existing_identity == identity:
                # Idempotent re-ingest of the SAME source identity — attach related link.
                session.add(
                    orm.SourceEventLink(
                        source_record_id=source_record_id,
                        event_id=event_id,
                        role=LINK_ROLE_RELATED,
                        promotion_status=PROMOTION_NONE,
                    )
                )
                await session.flush()
                return existing
            # cross-1: same id but DIFFERENT full source identity — never merge into
            # the existing case. Deterministically disambiguate (idempotent for the
            # colliding identity) and create a distinct event.
            collision_salt += 1
            event_id = new_event_id(identity, occurred, collision_salt=collision_salt)

        policy = await self._resolve_policy(session, source)
        role = (
            LINK_ROLE_PROVISIONAL
            if ref.source_kind is SourceObjectKind.ALERT
            else LINK_ROLE_PRIMARY
        )
        disposition_ref: dict[str, Any] | None
        if ref.source_kind is SourceObjectKind.INCIDENT:
            disposition_ref = locator_from_reference(ref).model_dump(mode="json")
        elif ref.source_kind is SourceObjectKind.ALERT:
            disposition_ref = locator_from_reference(ref).model_dump(mode="json")
        else:
            disposition_ref = None

        title = source.title or f"{ref.source_kind.value}:{ref.source_object_id}"
        event_type = source.event_type or EventType.A1_PROCESS
        severity = source.severity or Severity.LOW
        raw_alert_ids = [ref.source_object_id] if ref.source_kind is SourceObjectKind.ALERT else []

        row = orm.SecurityEvent(
            event_id=event_id,
            event_type=event_type.value,
            title=title,
            description=source.description,
            status=EventStatus.NEW.value,
            severity=severity.value,
            final_verdict=FinalVerdict.NONE.value,
            entities={},
            creation_source_ref=_ref_dump(ref),
            source_reference_snapshots=[_ref_dump(ref)],
            current_primary_source_record_id=source_record_id,
            disposition_source_ref=disposition_ref,
            disposition_policy=policy.value,
            raw_alert_ids=raw_alert_ids,
            source_type=source.source_type or ref.source_product,
            occurred_at=occurred,
        )
        await project_facts(session, row, obj, self._baseline(obj, event_type.value))
        session.add(row)
        session.add(
            orm.SourceEventLink(
                source_record_id=source_record_id,
                event_id=event_id,
                role=role,
                promotion_status=PROMOTION_NONE,
            )
        )
        session.add(
            orm.EventAuditLog(
                event_id=event_id,
                from_status=None,
                to_status=EventStatus.NEW.value,
                operator="EventService",
                reason="event_created",
            )
        )
        await session.flush()
        await session.refresh(row)
        await self._publish_context(session, row)
        return row

