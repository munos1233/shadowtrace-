"""Source linking, provisional event merging, and entity refresh mixin."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import case, delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.contracts import get_parameter_view_port
from app.core.event_bus import EventBus
from app.db import models as orm
from app.models.entities import EntitySet
from app.models.enums import DispositionPolicy, SourceObjectKind
from app.models.source import SourceReference
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.entity_validator import validate_entity_set
from app.services.events.serializers import (
    LINK_ROLE_PRIMARY,
    LINK_ROLE_PROVISIONAL,
    LINK_ROLE_RELATED,
    PROMOTION_NONE,
    PROMOTION_PROMOTED,
    IngestableSource,
    _CreateBundle,
    _ref_dump,
    _ref_from_source_object,
    locator_from_reference,
)
from app.services.source_entity_enricher import enrich_entities_from_source
from app.services.source_policy_resolver import SourcePolicyResolver


class EventSourceLinkMixin:
    """Source association and correlation promotion methods mixed into ``EventService``."""

    _session_factory: async_sessionmaker[AsyncSession]
    _store: EventContextStore
    _bus: EventBus | None
    _degraded: DegradedFlagService
    _policy: SourcePolicyResolver
    _settings: Any
    _investigation_intent: Any

    if TYPE_CHECKING:
        async def _post_create_side_effects(
            self,
            row: orm.SecurityEvent,
            *,
            force_context_refresh: bool,
            publish_event: bool,
        ) -> None: ...

        async def _create_new_event(
            self,
            session: AsyncSession,
            source: IngestableSource,
            obj: orm.SourceObject,
            source_record_id: str,
            occurred: datetime,
        ) -> orm.SecurityEvent: ...

        async def _resolve_policy(
            self,
            session: AsyncSession,
            source: IngestableSource,
        ) -> DispositionPolicy: ...

        async def _attach_auto_investigate_intent(
            self,
            session: AsyncSession,
            event: orm.SecurityEvent,
            source: IngestableSource,
            *,
            link_role: str,
            created_or_promoted: bool,
        ) -> str | None: ...

    async def _find_source_by_ref(
        self, session: AsyncSession, ref: SourceReference
    ) -> orm.SourceObject | None:
        obj: orm.SourceObject | None = await session.scalar(
            select(orm.SourceObject).where(
                orm.SourceObject.source_product == ref.source_product,
                orm.SourceObject.source_tenant_id == ref.source_tenant_id,
                orm.SourceObject.connector_id == ref.connector_id,
                orm.SourceObject.source_kind == ref.source_kind.value,
                orm.SourceObject.source_object_id == ref.source_object_id,
            )
        )
        return obj


    async def _link_related_source_to_incident_event(
        self,
        session: AsyncSession,
        source: IngestableSource,
        related_obj: orm.SourceObject,
        related_record_id: str,
    ) -> _CreateBundle | None:
        """When a related source carries verified incident_ref → link to parent event."""
        assert source.incident_ref is not None
        parent_obj = await self._find_source_by_ref(session, source.incident_ref)
        if parent_obj is None:
            return None
        parent_link = await session.scalar(
            select(orm.SourceEventLink).where(
                orm.SourceEventLink.source_record_id == parent_obj.source_record_id,
                orm.SourceEventLink.role.in_([LINK_ROLE_PRIMARY, LINK_ROLE_PROVISIONAL]),
            )
        )
        if parent_link is None:
            return None
        event = await session.get(orm.SecurityEvent, parent_link.event_id)
        if event is None:
            return None

        snapshots = list(event.source_reference_snapshots or [])
        snapshots.append(_ref_dump(source.reference))
        event.source_reference_snapshots = snapshots
        if source.reference.source_kind is SourceObjectKind.ALERT:
            alert_ids = list(event.raw_alert_ids or [])
            if source.reference.source_object_id not in alert_ids:
                alert_ids.append(source.reference.source_object_id)
                event.raw_alert_ids = alert_ids
        event.row_version = int(event.row_version or 1) + 1

        await self._refresh_event_entities_from_sources(session, event)

        session.add(
            orm.SourceEventLink(
                source_record_id=related_record_id,
                event_id=event.event_id,
                role=LINK_ROLE_RELATED,
                promotion_status=PROMOTION_NONE,
            )
        )
        session.add(
            orm.EventAuditLog(
                event_id=event.event_id,
                from_status=event.status,
                to_status=event.status,
                operator="EventService",
                reason="related_source_linked_to_incident_event",
            )
        )
        await session.flush()
        await session.refresh(event)
        return _CreateBundle(
            event=event,
            source_record_id=related_record_id,
            created=False,
            idempotent=False,
            source_object_id=source.reference.source_object_id,
            source_revision=int(related_obj.current_state_version),
            link_role=LINK_ROLE_RELATED,
        )


    async def _event_has_merge_blockers(self, session: AsyncSession, event_id: str) -> bool:
        action = await session.scalar(
            select(orm.Action.action_id).where(orm.Action.event_id == event_id).limit(1)
        )
        if action is not None:
            return True

        # Do not destructively merge an event once investigation artifacts exist.
        activity_queries = (
            select(orm.Evidence.evidence_id).where(orm.Evidence.event_id == event_id).limit(1),
            select(orm.Report.report_id).where(orm.Report.event_id == event_id).limit(1),
            select(orm.AgentTrace.trace_id).where(orm.AgentTrace.event_id == event_id).limit(1),
            select(orm.ToolCallLog.call_id).where(orm.ToolCallLog.event_id == event_id).limit(1),
            select(orm.LLMCallLog.id).where(orm.LLMCallLog.event_id == event_id).limit(1),
        )
        for query in activity_queries:
            if await session.scalar(query) is not None:
                return True

        # ``event`` and ``source_snapshot`` are ingestion initialization records.
        # Any other context field means an Agent/Service has started work
        # (including approval_records).
        context_activity = await session.scalar(
            select(orm.EventContextJournal.id)
            .where(
                orm.EventContextJournal.event_id == event_id,
                orm.EventContextJournal.field_name.not_in(("event", "source_snapshot")),
            )
            .limit(1)
        )
        return context_activity is not None


    async def _merge_provisional_event(
        self,
        session: AsyncSession,
        *,
        target: orm.SecurityEvent,
        secondary: orm.SecurityEvent,
    ) -> None:
        """Move a pristine provisional event into ``target`` and remove it."""
        snapshots = list(target.source_reference_snapshots or [])
        seen_snapshots = {
            (
                str(item.get("source_product")),
                str(item.get("source_tenant_id")),
                str(item.get("connector_id")),
                str(item.get("source_kind")),
                str(item.get("source_object_id")),
            )
            for item in snapshots
        }
        for item in secondary.source_reference_snapshots or []:
            identity = (
                str(item.get("source_product")),
                str(item.get("source_tenant_id")),
                str(item.get("connector_id")),
                str(item.get("source_kind")),
                str(item.get("source_object_id")),
            )
            if identity not in seen_snapshots:
                seen_snapshots.add(identity)
                snapshots.append(item)
        target.source_reference_snapshots = snapshots
        target.raw_alert_ids = list(
            dict.fromkeys([*(target.raw_alert_ids or []), *(secondary.raw_alert_ids or [])])
        )
        await self._refresh_event_entities_from_sources(session, target)

        links = (
            await session.scalars(
                select(orm.SourceEventLink).where(
                    orm.SourceEventLink.event_id == secondary.event_id
                )
            )
        ).all()
        for link in links:
            duplicate = await session.scalar(
                select(orm.SourceEventLink.id).where(
                    orm.SourceEventLink.source_record_id == link.source_record_id,
                    orm.SourceEventLink.event_id == target.event_id,
                )
            )
            if duplicate is not None:
                await session.delete(link)
            else:
                link.event_id = target.event_id
                link.role = LINK_ROLE_RELATED
                link.promotion_status = PROMOTION_PROMOTED

        # Preserve audit/data-quality history under the surviving event.
        await session.execute(
            update(orm.EventAuditLog)
            .where(orm.EventAuditLog.event_id == secondary.event_id)
            .values(event_id=target.event_id)
        )
        await session.execute(
            update(orm.DataQualityError)
            .where(orm.DataQualityError.event_id == secondary.event_id)
            .values(event_id=target.event_id)
        )
        await session.execute(
            delete(orm.EventContextJournal).where(
                orm.EventContextJournal.event_id == secondary.event_id
            )
        )
        await session.execute(
            delete(orm.EventContextFieldVersion).where(
                orm.EventContextFieldVersion.event_id == secondary.event_id
            )
        )
        if self._investigation_intent is not None:
            await self._investigation_intent.skip_active_intents_for_event_in_session(
                session,
                secondary.event_id,
                reason="event_merged",
            )
        await session.delete(secondary)


    async def _promote_or_relate_alerts(
        self,
        session: AsyncSession,
        source: IngestableSource,
        incident_obj: orm.SourceObject,
        incident_record_id: str,
        occurred: datetime,
    ) -> _CreateBundle | None:
        """Incident arrives with verified related_alert_refs → promote or relate."""
        provisional_events: list[orm.SecurityEvent] = []
        seen_source_records: set[str] = set()
        seen_event_ids: set[str] = set()
        for alert_ref in source.related_alert_refs:
            alert_obj = await self._find_source_by_ref(session, alert_ref)
            if alert_obj is None or alert_obj.source_record_id in seen_source_records:
                continue
            seen_source_records.add(alert_obj.source_record_id)
            link = await session.scalar(
                select(orm.SourceEventLink).where(
                    orm.SourceEventLink.source_record_id == alert_obj.source_record_id
                )
            )
            if link is None:
                continue
            event = await session.get(orm.SecurityEvent, link.event_id)
            if event is None:
                continue
            if link.role == LINK_ROLE_PROVISIONAL and event.event_id not in seen_event_ids:
                seen_event_ids.add(event.event_id)
                provisional_events.append(event)

        if not provisional_events:
            return None

        # Promote one pristine event, merge other pristine provisional events,
        # and keep only events with investigation state as separate related cases.
        target: orm.SecurityEvent | None = None
        blocked: list[orm.SecurityEvent] = []
        mergeable: list[orm.SecurityEvent] = []
        for event in provisional_events:
            if await self._event_has_merge_blockers(session, event.event_id):
                blocked.append(event)
            elif target is None:
                target = event
            else:
                mergeable.append(event)

        if target is None:
            # All provisional children blocked — create new incident event + related links.
            created = await self._create_new_event(
                session, source, incident_obj, incident_record_id, occurred
            )
            for event in blocked:
                await self._add_related_link_if_missing(session, incident_record_id, event.event_id)
                # Also link child event ↔ keep separate; mark related between events via audit.
                session.add(
                    orm.EventAuditLog(
                        event_id=event.event_id,
                        from_status=event.status,
                        to_status=event.status,
                        operator="EventService",
                        reason=f"related_to_incident_event:{created.event_id}",
                    )
                )
            await session.flush()
            return _CreateBundle(
                event=created,
                source_record_id=incident_record_id,
                created=True,
                related_only=True,
            )

        merged_event_ids: list[str] = []
        for secondary in mergeable:
            merged_event_ids.append(secondary.event_id)
            await self._merge_provisional_event(
                session,
                target=target,
                secondary=secondary,
            )

        # Atomic promotion: keep event_id / creation_source_ref; append Incident snapshot.
        snapshots = list(target.source_reference_snapshots or [])
        snapshots.append(_ref_dump(source.reference))
        target.source_reference_snapshots = snapshots
        target.current_primary_source_record_id = incident_record_id
        target.disposition_source_ref = locator_from_reference(source.reference).model_dump(
            mode="json"
        )
        policy = await self._resolve_policy(session, source)
        target.disposition_policy = policy.value
        if source.title:
            target.title = source.title
        target.row_version = int(target.row_version or 1) + 1

        await self._refresh_event_entities_from_sources(session, target)

        session.add(
            orm.SourceEventLink(
                source_record_id=incident_record_id,
                event_id=target.event_id,
                role=LINK_ROLE_PRIMARY,
                promotion_status=PROMOTION_PROMOTED,
            )
        )
        # Flip original provisional alert link promotion marker.
        alert_links = (
            await session.scalars(
                select(orm.SourceEventLink).where(
                    orm.SourceEventLink.event_id == target.event_id,
                    orm.SourceEventLink.role == LINK_ROLE_PROVISIONAL,
                )
            )
        ).all()
        for link in alert_links:
            link.promotion_status = PROMOTION_PROMOTED

        for other in blocked:
            session.add(
                orm.SourceEventLink(
                    source_record_id=incident_record_id,
                    event_id=other.event_id,
                    role=LINK_ROLE_RELATED,
                    promotion_status=PROMOTION_NONE,
                )
            )
            session.add(
                orm.EventAuditLog(
                    event_id=other.event_id,
                    from_status=other.status,
                    to_status=other.status,
                    operator="EventService",
                    reason=f"related_not_merged:{target.event_id}",
                )
            )

        session.add(
            orm.EventAuditLog(
                event_id=target.event_id,
                from_status=target.status,
                to_status=target.status,
                operator="EventService",
                reason="promoted_to_incident",
            )
        )
        await session.flush()
        await session.refresh(target)
        intent_id = await self._attach_auto_investigate_intent(
            session,
            target,
            source,
            link_role=LINK_ROLE_PRIMARY,
            created_or_promoted=True,
        )
        return _CreateBundle(
            event=target,
            source_record_id=incident_record_id,
            created=False,
            promoted=True,
            merged_event_ids=tuple(merged_event_ids),
            intent_ids=(intent_id,) if intent_id else (),
        )


    async def _refresh_event_entities_from_sources(
        self,
        session: AsyncSession,
        event: orm.SecurityEvent,
    ) -> None:
        """Project linked SourceObject normalized fields into ``SecurityEvent.entities``.

        Incident/alert refs come from ``creation_source_ref`` + ``source_reference_snapshots``.
        Supporting objects (asset/log) are folded in via the adapter-recorded
        ``parent_source_object_id`` back-reference so their structured host/account/process
        fields enrich entities without polluting the incident/alert snapshot set or creating
        a synthetic link. Associations are read, never inferred.
        """
        refs: list[SourceReference] = []
        creation = event.creation_source_ref
        if isinstance(creation, dict):
            refs.append(SourceReference.model_validate(creation))
        for item in event.source_reference_snapshots or []:
            if isinstance(item, dict):
                refs.append(SourceReference.model_validate(item))

        seen: set[tuple[str, str, str, str, str]] = set()
        sources: list[tuple[SourceReference, dict[str, Any]]] = []
        for ref in refs:
            if ref.identity in seen:
                continue
            seen.add(ref.identity)
            obj = await self._find_source_by_ref(session, ref)
            if obj is not None and obj.normalized:
                sources.append((ref, get_parameter_view_port().safe_fields(dict(obj.normalized))))

        for child_ref, child_normalized in await self._supporting_sources_for_refs(session, refs):
            if child_ref.identity in seen:
                continue
            seen.add(child_ref.identity)
            sources.append((child_ref, child_normalized))

        if not sources:
            return

        enrichment = enrich_entities_from_source(sources)
        validated = validate_entity_set(enrichment.entity_set, provenance="source")
        if validated.entity_set == EntitySet():
            return

        event.entities = validated.entity_set.model_dump(mode="json")


    @staticmethod
    async def _supporting_sources_for_refs(
        session: AsyncSession,
        refs: list[SourceReference],
    ) -> list[tuple[SourceReference, dict[str, Any]]]:
        """Resolve asset/log SourceObjects that declare one of ``refs`` as their parent.

        Supporting objects (assets, logs) carry the structured host/account/process fields
        that enrich entities but are ingested standalone. The adapter records their
        ``parent_source_object_id`` back to the owning incident/alert; we read that
        relationship rather than inferring one. Child objects may use a different
        connector than the parent (e.g. log-only vs disposition connectors).
        """
        parent_ids = {
            ref.source_object_id
            for ref in refs
            if ref.source_kind in (SourceObjectKind.INCIDENT, SourceObjectKind.ALERT)
        }
        if not parent_ids:
            return []
        products = {ref.source_product for ref in refs}
        tenants = {ref.source_tenant_id for ref in refs}
        children = (
            await session.scalars(
                select(orm.SourceObject).where(
                    orm.SourceObject.parent_source_object_id.in_(parent_ids),
                    orm.SourceObject.source_product.in_(products),
                    orm.SourceObject.source_tenant_id.in_(tenants),
                    orm.SourceObject.source_kind.in_(
                        [SourceObjectKind.LOG.value, SourceObjectKind.ASSET.value]
                    ),
                )
            )
        ).all()
        resolved: list[tuple[SourceReference, dict[str, Any]]] = []
        for obj in children:
            if obj.normalized:
                resolved.append(
                    (
                        _ref_from_source_object(obj),
                        get_parameter_view_port().safe_fields(dict(obj.normalized)),
                    )
                )
        return resolved


    @staticmethod
    async def _resolve_linked_parent_for_supporting_ref(
        session: AsyncSession,
        ref: SourceReference,
        parent_id: str,
    ) -> tuple[orm.SourceObject, orm.SourceEventLink] | None:
        """Resolve a parent incident/alert when ``parent_id`` repeats across connectors.

        Supporting logs/assets may reference a parent by ``source_object_id`` alone while
        using a different ``connector_id``. When multiple parent rows share that id within
        the same product/tenant, prefer the candidate that already has an event link, with
        PRIMARY links winning over PROVISIONAL/related roles.
        """
        candidates = (
            await session.scalars(
                select(orm.SourceObject)
                .where(
                    orm.SourceObject.source_product == ref.source_product,
                    orm.SourceObject.source_tenant_id == ref.source_tenant_id,
                    orm.SourceObject.source_object_id == parent_id,
                    orm.SourceObject.source_kind.in_(
                        [SourceObjectKind.ALERT.value, SourceObjectKind.INCIDENT.value]
                    ),
                )
                .order_by(orm.SourceObject.source_record_id)
            )
        ).all()
        if not candidates:
            return None

        best: tuple[orm.SourceObject, orm.SourceEventLink] | None = None
        best_rank: tuple[int, str, int] | None = None
        for obj in candidates:
            link = await session.scalar(
                select(orm.SourceEventLink)
                .where(orm.SourceEventLink.source_record_id == obj.source_record_id)
                .order_by(
                    case(
                        (orm.SourceEventLink.role == LINK_ROLE_PRIMARY, 0),
                        (orm.SourceEventLink.role == LINK_ROLE_PROVISIONAL, 1),
                        else_=2,
                    ),
                    orm.SourceEventLink.id,
                )
            )
            if link is None:
                continue
            role_rank = (
                0
                if link.role == LINK_ROLE_PRIMARY
                else 1
                if link.role == LINK_ROLE_PROVISIONAL
                else 2
            )
            rank = (role_rank, obj.source_record_id, int(link.id or 0))
            if best_rank is None or rank < best_rank:
                best_rank = rank
                best = (obj, link)
        return best


    async def refresh_events_for_supporting_ref(self, ref: SourceReference) -> None:
        """Re-enrich the parent event once a supporting object (asset/log) is ingested.

        Supporting objects are persisted on their own poll pass with no direct event
        link. When the object declares a verified ``parent_source_object_id`` we resolve
        the parent incident/alert's event and recompute its source-derived entities so the
        supporting fields fold in. No link or snapshot is created — enrichment reads the
        parent relationship the adapter already recorded (never inferred).
        """
        parent_id = ref.parent_source_object_id
        if parent_id is None:
            return
        refreshed: orm.SecurityEvent | None = None
        async with self._session_factory() as session:
            async with session.begin():
                resolved = await self._resolve_linked_parent_for_supporting_ref(
                    session, ref, parent_id
                )
                if resolved is None:
                    return
                _parent_obj, parent_link = resolved
                event = await session.get(orm.SecurityEvent, parent_link.event_id)
                if event is None:
                    return
                before = event.entities
                await self._refresh_event_entities_from_sources(session, event)
                if event.entities != before:
                    event.row_version = int(event.row_version or 1) + 1
                    session.add(
                        orm.EventAuditLog(
                            event_id=event.event_id,
                            from_status=event.status,
                            to_status=event.status,
                            operator="EventService",
                            reason="supporting_source_entities_refreshed",
                        )
                    )
                    refreshed = event
            # Session stays open (expire_on_commit=False) so the committed row remains
            # attached while we refresh derived context/redis state.
            if refreshed is not None:
                await session.refresh(refreshed)
                await self._post_create_side_effects(
                    refreshed, force_context_refresh=True, publish_event=False
                )


    async def _add_related_link_if_missing(
        self, session: AsyncSession, source_record_id: str, event_id: str
    ) -> None:
        existing = await session.scalar(
            select(orm.SourceEventLink).where(
                orm.SourceEventLink.source_record_id == source_record_id,
                orm.SourceEventLink.event_id == event_id,
            )
        )
        if existing is None:
            session.add(
                orm.SourceEventLink(
                    source_record_id=source_record_id,
                    event_id=event_id,
                    role=LINK_ROLE_RELATED,
                    promotion_status=PROMOTION_NONE,
                )
            )

