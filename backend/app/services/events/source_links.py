"""Source linking, provisional event merging, and entity refresh mixin."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import case, delete, inspect, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.event_bus import EventBus
from app.db import models as orm
from app.models.enums import (
    DispositionPolicy,
    EventType,
    Severity,
    SourceDisposition,
    SourceObjectKind,
)
from app.models.source import SourceReference
from app.services.classification_source import snapshot_has_human_classification_override
from app.services.context_service import (
    EventContextStore,
    append_context_journal_in_session,
    event_summary_from_security_event,
)
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_publication import owner, parent_candidates, project_facts
from app.services.events.serializers import (
    LINK_ROLE_PRIMARY,
    LINK_ROLE_PROVISIONAL,
    LINK_ROLE_RELATED,
    PROMOTION_NONE,
    PROMOTION_PROMOTED,
    IngestableSource,
    _CreateBundle,
    _normalized_baseline_from_dict,
    _ref_dump,
    _source_snapshot_from_row,
    locator_from_reference,
)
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
        event = await session.get(orm.SecurityEvent, parent_link.event_id, with_for_update=True)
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
        changed = await self.republish_in_session(session, event, primary_changed=False)
        return _CreateBundle(
            intent_ids=await self._admit_publication(session, event) if changed else (),
            event=event,
            source_record_id=related_record_id,
            created=False,
            idempotent=not changed,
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
        for alert_ref in sorted(source.related_alert_refs, key=lambda r: r.identity):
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
            event = await session.get(orm.SecurityEvent, link.event_id, with_for_update=True)
            if event is None:
                continue
            if (
                link.role != LINK_ROLE_PROVISIONAL
                or link.promotion_status != PROMOTION_NONE
                or event.current_primary_source_record_id != alert_obj.source_record_id
                or event.primary_conflict
            ):
                # 该告警已归属另一主事件。新 Incident 仍可独立入库，不转移原有证据。
                session.add(
                    orm.DataQualityError(
                        event_id=event.event_id,
                        stage="event_publication",
                        error_category="primary_source_conflict",
                        field_name="current_primary_source_record_id",
                        detail={
                            "status": "pending_review",
                            "alert": alert_obj.source_record_id,
                            "retained": event.current_primary_source_record_id,
                            "incoming": incident_record_id,
                        },
                    )
                )
                continue
            if event.event_id not in seen_event_ids:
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

        # 先释放临时主关系；后续所有关联和事件变化一次性发布。
        await session.execute(
            update(orm.SourceEventLink)
            .where(
                orm.SourceEventLink.event_id == target.event_id,
                orm.SourceEventLink.role == LINK_ROLE_PROVISIONAL,
            )
            .values(role=LINK_ROLE_RELATED, promotion_status=PROMOTION_PROMOTED)
        )
        await session.flush()
        with session.no_autoflush:
            merged_event_ids: list[str] = []
            for secondary in mergeable:
                merged_event_ids.append(secondary.event_id)
                await self._merge_provisional_event(
                    session,
                    target=target,
                    secondary=secondary,
                )

            target.source_reference_snapshots = [
                *(target.source_reference_snapshots or []),
                _ref_dump(source.reference),
            ]
            target.current_primary_source_record_id = incident_record_id
            target.disposition_policy = (await self._resolve_policy(session, source)).value
            session.add(
                orm.SourceEventLink(
                    source_record_id=incident_record_id,
                    event_id=target.event_id,
                    role=LINK_ROLE_PRIMARY,
                    promotion_status=PROMOTION_PROMOTED,
                )
            )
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
        await self.republish_in_session(session, target, incoming=source)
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


    @staticmethod
    def _baseline(primary: orm.SourceObject, event_type: str) -> dict[str, Any]:
        normalized = primary.normalized or {}
        snapshot: dict[str, Any] = {}
        for key in ("fp_rule", "scenario"):
            if isinstance(normalized.get(key), str) and normalized[key]:
                snapshot[key] = normalized[key]
        baseline = _normalized_baseline_from_dict(normalized, event_type=event_type)
        if baseline:
            snapshot["normalized"] = baseline
            probe_severity = baseline.get("probe_severity")
            if isinstance(probe_severity, str) and probe_severity:
                snapshot["severity"] = probe_severity
        return snapshot

    @staticmethod
    async def _publish_context(session: AsyncSession, event: orm.SecurityEvent) -> None:
        # 事件、模型输入及来源快照同一事务发布。提交后只同步缓存。
        for field, value in (
            ("event", event_summary_from_security_event(event)),
            ("source_snapshot", _source_snapshot_from_row(event)),
        ):
            await append_context_journal_in_session(session, event.event_id, field, value)

    async def republish_in_session(
        self,
        session: AsyncSession,
        event: orm.SecurityEvent,
        *,
        incoming: IngestableSource | None = None,
        primary_changed: bool = True,
        preview: bool = False,
    ) -> bool:
        """调用方持有事件行锁。仅重建事实，历史修复不得触发派送。"""
        if not event.current_primary_source_record_id or event.primary_conflict:
            return False
        with session.no_autoflush:
            primary = await session.get(orm.SourceObject, event.current_primary_source_record_id)
            if primary is None:
                return False
            origin = SourceReference.model_validate(event.creation_source_ref)
            if origin.identity[:3] != (
                primary.source_product,
                primary.source_tenant_id,
                primary.connector_id,
            ):
                return False
            current = SourceReference(
                source_kind=SourceObjectKind(primary.source_kind),
                source_product=primary.source_product,
                source_tenant_id=primary.source_tenant_id,
                connector_id=primary.connector_id,
                source_object_id=primary.source_object_id,
                source_object_type=primary.source_object_type,
                parent_source_object_id=primary.parent_source_object_id,
                source_status_raw=primary.source_status_raw,
                source_disposition=SourceDisposition(primary.source_disposition),
                source_updated_at=primary.source_updated_at,
                source_concurrency_token=primary.source_concurrency_token,
                schema_version=primary.schema_version,
                ingested_at=primary.ingested_at,
                raw_payload_hash=primary.raw_payload_hash,
            )
            refs = list(event.source_reference_snapshots or [])
            if event.creation_source_ref not in refs:
                refs.insert(0, event.creation_source_ref)
            if not any(
                SourceReference.model_validate(ref).identity == current.identity for ref in refs
            ):
                refs.append(_ref_dump(current))
            event.source_reference_snapshots = refs
            if current.source_kind in (SourceObjectKind.INCIDENT, SourceObjectKind.ALERT):
                event.disposition_source_ref = locator_from_reference(current).model_dump(
                    mode="json"
                )
            normalized = primary.normalized or {}
            if primary_changed and (
                incoming is not None
                or event.published_source_version != primary.current_state_version
            ):
                # 原始创建出处不变，当前主记录决定有效等级与默认分类。手工更正有优先权。
                severity = incoming.severity if incoming else normalized.get("severity")
                event_type = incoming.event_type if incoming else normalized.get("event_type")
                if isinstance(severity, str) and severity in Severity._value2member_map_:
                    event.severity = str(severity)
                if (
                    isinstance(event_type, str)
                    and event_type in EventType._value2member_map_
                    and not snapshot_has_human_classification_override(event.event_context_snapshot)
                ):
                    event.event_type = str(event_type)
                title = incoming.title if incoming else normalized.get("title")
                description = incoming.description if incoming else normalized.get("description")
                if isinstance(title, str) and title:
                    event.title = title
                if isinstance(description, str):
                    event.description = description
            await project_facts(session, event, primary, self._baseline(primary, event.event_type))
            # 并发令牌单独保留用于查单。仅水位前进时不触发新的调查或审批轮次。
            changed = any(
                field.key != "published_source_version" and field.history.has_changes()
                for field in inspect(event).attrs
            )
            if preview:
                return changed
            moved = inspect(event).attrs.published_source_version.history.has_changes()
            if changed:
                event.row_version = int(event.row_version or 1) + 1
                session.add(
                    orm.EventAuditLog(
                        event_id=event.event_id,
                        from_status=event.status,
                        to_status=event.status,
                        operator="EventService",
                        reason=(
                            f"source_evidence_published:"
                            f"{primary.source_record_id}:{primary.current_state_version}"
                        ),
                    )
                )
        await session.flush()
        if changed or moved:
            await session.refresh(event)
        if changed:
            from app.services.approval_engine import expire_pending_reviews

            await expire_pending_reviews(session, event.event_id)
            await self._publish_context(session, event)
        return changed

    async def _admit_publication(
        self, session: AsyncSession, event: orm.SecurityEvent
    ) -> tuple[str, ...]:
        if self._investigation_intent is None:
            return ()
        intent_id = await self._investigation_intent.admit_publication(session, event)
        return (intent_id,) if intent_id else ()

    async def publish_supporting_in_session(
        self, session: AsyncSession, ref: SourceReference
    ) -> _CreateBundle | None:
        """支持来源与事件在同一事务提交，进程重启后也能重放新版本的任务。"""
        if not ref.parent_source_object_id:
            return None
        candidates = (
            await parent_candidates(
                session, (ref.source_product, ref.source_tenant_id), {ref.parent_source_object_id}
            )
        ).get(ref.parent_source_object_id, {})
        selected = owner(candidates, ref.connector_id)
        if not selected:
            if candidates:
                session.add(
                    orm.DataQualityError(
                        stage="event_publication",
                        error_category="supporting_parent_conflict",
                        field_name="parent_source_object_id",
                        detail={
                            "status": "pending_review",
                            "child": ref.source_object_id,
                            "connector": ref.connector_id,
                            "candidate_count": len(candidates),
                        },
                    )
                )
            return None
        link = orm.SourceEventLink
        event = await session.scalar(
            select(orm.SecurityEvent)
            .join(link, link.event_id == orm.SecurityEvent.event_id)
            .where(link.source_record_id == selected)
            .order_by(
                case((orm.SecurityEvent.current_primary_source_record_id == selected, 0), else_=1),
                link.id,
            )
            .limit(1)
            .with_for_update(of=orm.SecurityEvent)
        )
        if event is None or not await self.republish_in_session(
            session, event, primary_changed=False
        ):
            return None
        return _CreateBundle(
            event=event,
            source_record_id=selected,
            created=False,
            intent_ids=await self._admit_publication(session, event),
        )

    async def finish_supporting_publication(self, bundle: _CreateBundle | None) -> None:
        if bundle is None or bundle.event is None:
            return
        await self._post_create_side_effects(
            bundle.event, force_context_refresh=True, publish_event=False
        )
        if bundle.intent_ids and self._investigation_intent is not None:
            self._investigation_intent.schedule_dispatch(
                event_id=bundle.event.event_id, intent_id=bundle.intent_ids[0], trigger="ingest"
            )

    async def refresh_events_for_supporting_ref(self, ref: SourceReference) -> None:
        async with self._session_factory() as session, session.begin():
            bundle = await self.publish_supporting_in_session(session, ref)
        await self.finish_supporting_publication(bundle)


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

