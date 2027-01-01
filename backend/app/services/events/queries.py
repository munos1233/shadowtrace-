"""Event detail, listing, and evidence query scope mixin."""

from __future__ import annotations

import logging
from contextlib import nullcontext
from datetime import datetime
from typing import Any

from sqlalchemy import and_, case, func, literal, or_, select, text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.errors import EventNotFoundError, ValidationError
from app.db import models as orm
from app.models.enums import EventStatus, EventType, FinalVerdict, Severity
from app.models.security_event import SecurityEvent
from app.services.business_scope import Scope, event_filter
from app.services.context_service import EventContextStore
from app.services.events.serializers import EventListResult, _security_event_from_row
from app.services.evidence_projection import EvidenceQueryScope

logger = logging.getLogger(__name__)


class EventQueryMixin:
    """Read/query methods mixed into ``EventService``."""

    _session_factory: async_sessionmaker[AsyncSession]
    _store: EventContextStore

    # Whitelist of columns allowed for sort_by in list_events.
    _SORT_COLUMN_MAP: dict[str, Any] = {
        "created_at": orm.SecurityEvent.created_at,
        "updated_at": orm.SecurityEvent.updated_at,
        "occurred_at": orm.SecurityEvent.occurred_at,
        "severity": case(
            {"critical": 4, "high": 3, "medium": 2, "low": 1},
            value=orm.SecurityEvent.severity,
            else_=0,
        ),
        # 与详情展示一致，明确评估为零与默认缺值分别参与全局排序。
        "risk_score": case(
            (orm.SecurityEvent.risk_score != 0, orm.SecurityEvent.risk_score),
            (
                orm.SecurityEvent.event_context_snapshot["risk_assessment"]["risk_score"]
                == literal(0, type_=JSONB),
                0,
            ),
            else_=-1,
        ),
        "status": orm.SecurityEvent.status,
        "event_type": orm.SecurityEvent.event_type,
    }

    async def get_event(self, event_id: str) -> SecurityEvent | None:
        from app.services.event_context_snapshot_projection import (
            bound_triage_severity,
            merge_evidence_summary_into_snapshot,
            merge_report_generated_into_snapshot,
            merge_storyline_summary_into_snapshot,
            project_snapshot_for_api,
        )

        persisted_report_quality: str | None = None
        async with self._session_factory() as session:
            row = await session.get(orm.SecurityEvent, event_id)
            if row is None:
                return None
            event = _security_event_from_row(row)
            # ISSUE-250: DB report row is authoritative for GET /report readability.
            persisted_report_quality = await session.scalar(
                select(orm.Report.report_quality)
                .where(orm.Report.event_id == event_id)
                .order_by(orm.Report.updated_at.desc())
                .limit(1)
            )

        snapshot = dict(event.event_context_snapshot or {})
        # Backfill missing observability from WM when ORM is empty OR only has
        # partial keys (e.g. risk_assessment) and merge writeback was skipped.
        needs_evidence = "collection_status" not in snapshot and not isinstance(
            snapshot.get("evidence_output"), dict
        )
        needs_storyline = not isinstance(snapshot.get("storyline"), dict)
        needs_flags = "analysis_only_complete" not in snapshot or "report_generated" not in snapshot
        if needs_evidence or needs_storyline or needs_flags or not snapshot:
            try:
                from app.services.context_service import _context_as_dict, _to_jsonable

                ctx = await self._store.get_full_context(event_id)
                raw = {key: _to_jsonable(value) for key, value in _context_as_dict(ctx).items()}
                if (
                    isinstance(raw.get("risk_assessment"), dict)
                    and "risk_assessment" not in snapshot
                ):
                    snapshot["risk_assessment"] = raw["risk_assessment"]
                if (
                    needs_flags
                    and raw.get("analysis_only_complete") is True
                    and snapshot.get("analysis_only_complete") is not True
                ):
                    snapshot["analysis_only_complete"] = True
                if needs_flags and raw.get("report_generated") is not None:
                    snapshot = merge_report_generated_into_snapshot(
                        snapshot, bool(raw["report_generated"])
                    )
                elif needs_flags and raw.get("report") is not None:
                    snapshot = merge_report_generated_into_snapshot(snapshot, True)
                if needs_evidence and isinstance(raw.get("evidence_output"), dict):
                    snapshot = merge_evidence_summary_into_snapshot(
                        snapshot, raw["evidence_output"]
                    )
                if needs_storyline and isinstance(raw.get("storyline"), dict):
                    snapshot = merge_storyline_summary_into_snapshot(snapshot, raw["storyline"])
                if isinstance(raw.get("classification_override"), dict):
                    snapshot["classification_override"] = raw["classification_override"]
                if raw.get("execution_substate") is not None:
                    snapshot["execution_substate"] = raw["execution_substate"]
            except Exception:
                logger.debug(
                    "hydrate event_context_snapshot failed event_id=%s",
                    event_id,
                    exc_info=True,
                )

        try:
            aoc = await self._store.get(event_id, "analysis_only_complete")
            if aoc is True and snapshot.get("analysis_only_complete") is not True:
                snapshot["analysis_only_complete"] = True
        except Exception:
            logger.debug(
                "overlay analysis_only_complete failed event_id=%s",
                event_id,
                exc_info=True,
            )

        try:
            report_generated = await self._store.get(event_id, "report_generated")
            if report_generated is not None and snapshot.get("report_generated") != bool(
                report_generated
            ):
                snapshot["report_generated"] = bool(report_generated)
        except Exception:
            logger.debug(
                "overlay report_generated failed event_id=%s",
                event_id,
                exc_info=True,
            )

        if persisted_report_quality is not None:
            # Readable report exists even when Redis/snapshot flags lag behind.
            if snapshot.get("report_generated") is not True:
                snapshot["report_generated"] = True
            if snapshot.get("report_quality") != persisted_report_quality:
                snapshot["report_quality"] = persisted_report_quality
        elif snapshot.get("report_generated") is True:
            # DB has no report row: do not claim readability (ISSUE-250).
            # Ignore embedded ``report`` blobs in CLOSED freezes — GET /report
            # is driven by the report table, not the context freeze.
            snapshot["report_generated"] = False

        if bound_triage_severity(snapshot.get("triage_severity")) is None:
            nested = snapshot.get("triage_result")
            extracted = (
                bound_triage_severity(nested.get("severity")) if isinstance(nested, dict) else None
            )
            if extracted is None:
                try:
                    triage_ctx = await self._store.get(event_id, "triage_result")
                    if isinstance(triage_ctx, dict):
                        extracted = bound_triage_severity(triage_ctx.get("severity"))
                    else:
                        extracted = bound_triage_severity(getattr(triage_ctx, "severity", None))
                except Exception:
                    logger.debug(
                        "overlay triage_severity failed event_id=%s",
                        event_id,
                        exc_info=True,
                    )
            if extracted is not None:
                snapshot["triage_severity"] = extracted

        try:
            rag_src = snapshot.get("rag_output")
            if not isinstance(rag_src, dict):
                rag_ctx = await self._store.get(event_id, "rag_output")
                if hasattr(rag_ctx, "model_dump"):
                    rag_src = rag_ctx.model_dump(mode="json")
                elif isinstance(rag_ctx, dict):
                    rag_src = rag_ctx
            if isinstance(rag_src, dict):
                snapshot["rag_output"] = rag_src
                if not isinstance(snapshot.get("org_context_matches"), list) and isinstance(
                    rag_src.get("org_context_matches"), list
                ):
                    snapshot["org_context_matches"] = rag_src["org_context_matches"]
        except Exception:
            logger.debug(
                "overlay rag_output citations failed event_id=%s",
                event_id,
                exc_info=True,
            )

        try:
            if not isinstance(snapshot.get("fp_adjudication"), dict):
                fp_ctx = await self._store.get(event_id, "fp_adjudication")
                if hasattr(fp_ctx, "model_dump"):
                    fp_ctx = fp_ctx.model_dump(mode="json")
                if isinstance(fp_ctx, dict):
                    snapshot["fp_adjudication"] = fp_ctx
        except Exception:
            logger.debug(
                "overlay fp_adjudication failed event_id=%s",
                event_id,
                exc_info=True,
            )

        # ISSUE-254: always return a hard-projected API snapshot (never CLOSED dump).
        projected = project_snapshot_for_api(snapshot)
        return event.model_copy(update={"event_context_snapshot": projected})


    async def get_evidence_query_scope(self, event_id: str) -> EvidenceQueryScope:
        """Derive the only permitted evidence tenant/connectors from trusted event state."""
        from app.services.event_evidence import response_source
        from app.services.evidence_query_plan_service import published_baseline

        async with self._session_factory() as session:
            row = await session.get(orm.SecurityEvent, event_id)
            if row is None:
                raise EventNotFoundError(
                    f"security_event not found: {event_id}",
                    details={"event_id": event_id},
                )
            event = _security_event_from_row(row)
            source = await response_source(session, row)
            publication = (
                f"{row.current_primary_source_record_id}:{row.published_source_version}:{row.evidence_digest}"
                if source is not None
                else None
            )
            required = tuple(sorted(published_baseline(row)))
        tenant_id = event.creation_source_ref.source_tenant_id
        references = [event.creation_source_ref, *event.source_reference_snapshots]
        products_by_connector: dict[str, str] = {}
        for reference in references:
            if reference.source_tenant_id != tenant_id:
                raise ValidationError(
                    "event source references span multiple source tenants",
                    error_code="adapter_validation_error",
                    details={
                        "event_id": event_id,
                        "expected_source_tenant_id": tenant_id,
                        "conflicting_source_tenant_id": reference.source_tenant_id,
                        "connector_id": reference.connector_id,
                    },
                )
            existing_product = products_by_connector.get(reference.connector_id)
            if existing_product not in (None, reference.source_product):
                raise ValidationError(
                    "event connector has conflicting source product ownership",
                    error_code="adapter_validation_error",
                    details={
                        "event_id": event_id,
                        "connector_id": reference.connector_id,
                        "existing_source_product": existing_product,
                        "conflicting_source_product": reference.source_product,
                    },
                )
            products_by_connector[reference.connector_id] = reference.source_product

        connector_ids = frozenset(products_by_connector)
        async with self._session_factory() as session:
            connectors = (
                await session.scalars(
                    select(orm.SourceConnector).where(
                        orm.SourceConnector.connector_id.in_(connector_ids)
                    )
                )
            ).all()
        for connector in connectors:
            expected_product = products_by_connector[connector.connector_id]
            metadata_tenant = (connector.connector_metadata or {}).get("source_tenant_id")
            if connector.source_product != expected_product or metadata_tenant not in (
                None,
                tenant_id,
            ):
                raise ValidationError(
                    "event connector ownership conflicts with trusted event scope",
                    error_code="adapter_validation_error",
                    details={
                        "event_id": event_id,
                        "connector_id": connector.connector_id,
                        "expected_source_product": expected_product,
                        "existing_source_product": connector.source_product,
                        "expected_source_tenant_id": tenant_id,
                        "existing_source_tenant_id": metadata_tenant,
                    },
                )
        primary_ref = source or event.disposition_source_ref or event.creation_source_ref
        return EvidenceQueryScope(
            source_tenant_id=tenant_id,
            connector_ids=connector_ids,
            source_object_id=(primary_ref.source_object_id or "").strip() or None,
            source_product=primary_ref.source_product,
            source_connector_id=primary_ref.connector_id,
            source_kind=primary_ref.source_kind,
            event_id=event_id,
            publication=publication,
            required_queries=required,
        )


    async def list_events(
        self,
        *,
        status: EventStatus | str | None = None,
        severity: Severity | str | None = None,
        event_type: EventType | str | None = None,
        final_verdict: FinalVerdict | str | None = None,
        keyword: str | None = None,
        occurred_after: datetime | None = None,
        occurred_before: datetime | None = None,
        page: int = 1,
        page_size: int = 20,
        sort_by: str | None = None,
        sort_order: str | None = None,
        probe_scope: tuple[str, frozenset[str]] | None = None,
        source_scope: Scope = None,
        snapshot: AsyncSession | None = None,
    ) -> EventListResult:
        page = max(1, page)
        page_size = min(max(1, page_size), 200)
        filters: list[Any] = []
        if source_scope is not None:
            filters.append(event_filter(source_scope))
        elif probe_scope is not None:
            from app.core.probe_access import event_scope_filter

            filters.append(event_scope_filter(*probe_scope))
        if status is not None:
            filters.append(
                orm.SecurityEvent.status
                == (status.value if isinstance(status, EventStatus) else status)
            )
        if severity is not None:
            filters.append(
                orm.SecurityEvent.severity
                == (severity.value if isinstance(severity, Severity) else severity)
            )
        if event_type is not None:
            filters.append(
                orm.SecurityEvent.event_type
                == (event_type.value if isinstance(event_type, EventType) else event_type)
            )
        if final_verdict is not None:
            filters.append(
                orm.SecurityEvent.final_verdict
                == (
                    final_verdict.value
                    if isinstance(final_verdict, FinalVerdict)
                    else final_verdict
                )
            )
        if keyword:
            like = f"%{keyword}%"
            filters.append(
                or_(
                    orm.SecurityEvent.title.ilike(like),
                    orm.SecurityEvent.description.ilike(like),
                )
            )
        if occurred_after is not None:
            filters.append(orm.SecurityEvent.occurred_at >= occurred_after)
        if occurred_before is not None:
            filters.append(orm.SecurityEvent.occurred_at <= occurred_before)

        # Resolve sort column (whitelist only; default to created_at).
        sort_col = self._SORT_COLUMN_MAP.get(sort_by or "created_at", orm.SecurityEvent.created_at)
        descending = (sort_order or "desc") != "asc"

        async with (
            nullcontext(snapshot) if snapshot is not None else self._session_factory()
        ) as session:
            await session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
            count_stmt = select(func.count()).select_from(orm.SecurityEvent)
            list_stmt = select(orm.SecurityEvent).order_by(
                sort_col.desc() if descending else sort_col.asc(),
                orm.SecurityEvent.event_id,
            )
            if filters:
                count_stmt = count_stmt.where(and_(*filters))
                list_stmt = list_stmt.where(and_(*filters))
            total = int(await session.scalar(count_stmt) or 0)
            rows = (
                await session.scalars(list_stmt.offset((page - 1) * page_size).limit(page_size))
            ).all()
            from app.services.event_context_snapshot_projection import project_snapshot_for_api

            items: list[SecurityEvent] = []
            for row in rows:
                try:
                    event = _security_event_from_row(row)
                except ValidationError:
                    logger.warning(
                        "skipping unlistable event_id=%s due to invalid source reference",
                        row.event_id,
                        exc_info=True,
                    )
                    continue
                # ISSUE-254: list must not return CLOSED full EventContext freezes.
                items.append(
                    event.model_copy(
                        update={
                            "event_context_snapshot": project_snapshot_for_api(
                                event.event_context_snapshot
                                if isinstance(event.event_context_snapshot, dict)
                                else None
                            )
                        }
                    )
                )
        return EventListResult(items=items, total=total, page=page, page_size=page_size)

