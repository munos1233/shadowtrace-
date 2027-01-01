"""Incremental SourceAdapter ingestion with durable watermarks (ISSUE-016)."""

from __future__ import annotations

import asyncio
import logging
from collections import deque
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, cast

from pydantic import BaseModel, ConfigDict, Field, PrivateAttr, field_serializer
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.engine import CursorResult
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.source.base import BaseSourceAdapter, CursorExpiredError
from app.agents.rules.entity_validation import fqdn_if_valid
from app.core.config import Settings, get_settings
from app.core.errors import ValidationError
from app.db import models as orm
from app.ingestion.poll_progress import Scan
from app.ingestion.telemetry_page import TELEMETRY_TYPE, normalize_telemetry
from app.models.enums import (
    ConnectorStatus,
    DispositionPolicy,
    EventType,
    Severity,
    SourceObjectKind,
)
from app.models.ids import canonical_source_identity
from app.models.source import (
    SourceAlert,
    SourceAsset,
    SourceConnector,
    SourceIncident,
    SourceLog,
    SourceReference,
)
from app.services.behavior_observation_projection import BehaviorObservationProjection
from app.services.event_publication import lock_source_families
from app.services.event_service import (
    EventService,
    IngestableSource,
    IngestResult,
    should_apply_source_update,
    stable_source_record_id,
)
from app.services.evidence_projection import EvidenceProjection

logger = logging.getLogger(__name__)


def _schedule_cross_domain(session_factory: async_sessionmaker[AsyncSession]) -> None:
    """Case and baseline work stay outside the source transaction."""
    try:
        from app.services.cross_domain_case import schedule_cross_domain

        schedule_cross_domain(session_factory)
    except Exception:
        logger.exception("跨域案件未能排入，来源提交结果保持不变")


SUPPORTED_SCHEMA_VERSIONS = frozenset({"1"})
_EVENT_SOURCE_TYPES = (SourceIncident, SourceAlert)
_SUPPORTING_SOURCE_TYPES = (SourceAsset, SourceLog)


class _ExtraStream(StrEnum):
    TELEMETRY = "telemetry"
    SNAPSHOT = "evidence_snapshot"


_Stream = SourceObjectKind | _ExtraStream


class StreamSummary(BaseModel):
    model_config = ConfigDict(extra="forbid")

    accepted: int = 0
    duplicate: int = 0
    rejected: int = 0
    pages: int = 0
    pending: bool = False
    watermark_before: dict[str, Any] | None = None
    watermark_after: dict[str, Any] | None = None
    degraded: bool = False
    errors: list[dict[str, Any]] = Field(default_factory=list)

    @field_serializer("watermark_before", "watermark_after", when_used="json")
    def _public_watermark(self, value: dict[str, Any] | None) -> dict[str, Any] | None:
        # Celery 结果只携带已提交时间，续读游标仅供本地轮询进程使用。
        if value is None:
            return None
        return {"updated_after": value.get("updated_after"), "pending": bool(value.get("cursor"))}


class IngestionKindSummary(StreamSummary):
    object_kind: SourceObjectKind


class IngestionSummary(StreamSummary):
    """对象计数保留原口径，遥测独立计数。pages 包括所有尝试。"""

    kind_summaries: dict[str, IngestionKindSummary] = Field(default_factory=dict)
    telemetry: StreamSummary | None = None
    budget_exhausted: bool = False
    deferred_streams: int = 0
    _resume_connector: str | None = PrivateAttr(default=None)


@dataclass(slots=True)
class _CheckpointState:
    watermark: dict[str, Any] | None
    row_version: int | None


class CheckpointConflictError(RuntimeError):
    """A concurrent poll advanced a kind checkpoint first."""


def source_identity(ref: SourceReference) -> str:
    return canonical_source_identity(
        source_product=ref.source_product,
        source_tenant_id=ref.source_tenant_id,
        connector_id=ref.connector_id,
        source_kind=ref.source_kind.value,
        source_object_id=ref.source_object_id,
    )


def source_to_ingestable(
    item: SourceIncident | SourceAlert,
    *,
    source_type: str,
) -> IngestableSource:
    """Project a validated SourceIncident/Alert into EventService input."""
    normalized = item.normalized or {}
    event_type = _event_type(normalized, item)
    severity = _severity(normalized, item)
    title: str | None
    description = str(normalized.get("description") or "")

    if isinstance(item, SourceIncident):
        title = item.title or _optional_text(normalized.get("title"))
        incident_ref = None
        related_alert_refs = list(item.related_alert_refs)
    else:
        title = (
            _optional_text(normalized.get("title"))
            or _optional_text(normalized.get("alert_type"))
            or f"alert:{item.reference.source_object_id}"
        )
        incident_ref = item.incident_ref
        related_alert_refs = []

    return IngestableSource(
        reference=item.reference,
        raw_payload=item.raw_payload,
        normalized=normalized,
        title=title,
        description=description,
        event_type=event_type,
        severity=severity,
        occurred_at=item.reference.source_updated_at,
        incident_ref=incident_ref,
        related_alert_refs=related_alert_refs,
        source_type=source_type,
    )


class SourceIngester:
    """Pull SourceAdapter pages, persist objects, then durably advance watermark."""

    def __init__(
        self,
        event_service: EventService,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        source_mode: str | None = None,
        settings: Settings | None = None,
        supported_schema_versions: frozenset[str] = SUPPORTED_SCHEMA_VERSIONS,
        evidence_projection: EvidenceProjection | None = None,
        behavior_observation_projection: BehaviorObservationProjection | None = None,
    ) -> None:
        self._events = event_service
        self._session_factory = session_factory
        self._settings = settings or get_settings()
        self._source_mode = (source_mode or self._settings.source_mode).strip().lower()
        self._supported_schema_versions = (
            supported_schema_versions | {"2"}
            if self._source_mode == "adapter"
            else supported_schema_versions
        )
        self._evidence_projection = evidence_projection or EvidenceProjection(session_factory)
        if behavior_observation_projection is not None:
            self._behavior_observation = behavior_observation_projection
        elif callable(session_factory):
            self._behavior_observation = BehaviorObservationProjection(session_factory)
        else:
            self._behavior_observation = None

    def _behavior_on_persisted(
        self,
        failures: list[dict[str, Any]] | None = None,
    ) -> Callable[[str], Awaitable[None]] | None:
        if self._behavior_observation is None:
            return None

        async def _callback(source_record_id: str) -> None:
            if not await self._behavior_observation.on_source_record_persisted(source_record_id):
                if failures is not None:
                    failures.append({"source_record_id": source_record_id})

        return _callback

    async def _project_behavior_observation(self, source_record_id: str) -> bool:
        if self._behavior_observation is None:
            return True
        return await self._behavior_observation.on_source_record_persisted(source_record_id)

    def _mark_behavior_projection_failure(
        self,
        summary: IngestionSummary,
        *,
        source_record_id: str,
        detail: dict[str, Any] | None = None,
    ) -> None:
        summary.degraded = True
        payload: dict[str, Any] = {"source_record_id": source_record_id}
        if detail is not None:
            payload.update(detail)
        summary.errors.append(
            {
                "stage": "behavior_observation_projection",
                "error_category": "projection_failed",
                "detail": payload,
            }
        )

    async def poll(
        self,
        adapter: BaseSourceAdapter,
        object_types: Sequence[SourceObjectKind | str],
        batch_size: int,
    ) -> IngestionSummary:
        """Poll each connector/kind stream independently, then project evidence."""
        if batch_size < 1:
            raise ValueError("batch_size must be >= 1")
        self._assert_file_mode(adapter)
        kinds = _normalize_object_kinds(object_types)
        stream_scope = adapter.checkpoint_scope
        aggregate = IngestionSummary()
        clock = asyncio.get_running_loop()
        deadline = clock.time() + self._settings.ingestion_poll_budget_s

        try:
            async with asyncio.timeout_at(deadline):
                health = await adapter.health_check()
        except Exception as exc:  # noqa: BLE001 — health failure is degradation
            aggregate.budget_exhausted = clock.time() >= deadline
            health = ConnectorStatus.OFFLINE
            aggregate.errors.append(
                {
                    "stage": "connector_health",
                    "error_category": "health_check_failed",
                    "detail": {"type": type(exc).__name__, "message": str(exc)},
                }
            )
        if health is not ConnectorStatus.ONLINE:
            aggregate.pending = True
            aggregate.degraded = True
            aggregate.errors.append(
                {
                    "stage": "connector_health",
                    "error_category": "connector_unavailable",
                    "status": health.value,
                }
            )
            await self._mark_adapter_status(
                adapter,
                health,
                error_category="connector_unavailable",
            )
            connector_ids = {row.connector_id for row in await self._adapter_connectors(adapter)}
            unavailable: list[_Stream] = [*kinds]
            if adapter.evidence_mode != "none":
                unavailable.append(
                    _ExtraStream.TELEMETRY
                    if adapter.evidence_mode == "paged"
                    else _ExtraStream.SNAPSHOT
                )
                aggregate.telemetry = StreamSummary(
                    degraded=True, pending=True, errors=list(aggregate.errors)
                )
            for stream in unavailable:
                for connector_id in connector_ids:
                    await self._mark_kind_checkpoint(
                        connector_id,
                        stream,
                        health,
                        stream_scope=stream_scope,
                        error_category="connector_unavailable",
                    )
            for kind in kinds:
                aggregate.kind_summaries[kind.value] = IngestionKindSummary(
                    object_kind=kind,
                    pending=True,
                    degraded=True,
                    errors=list(aggregate.errors),
                )
            return aggregate

        try:
            await self._refresh_adapter_connectors(adapter, deadline=deadline)
        except Exception as exc:  # noqa: BLE001 — connector discovery is transport
            aggregate.pending = True
            aggregate.budget_exhausted = clock.time() >= deadline
            aggregate.degraded = True
            aggregate.errors.append(
                {
                    "stage": "connector_discovery",
                    "error_category": "adapter_unavailable",
                    "detail": {"type": type(exc).__name__, "message": str(exc)},
                }
            )
            await self._mark_adapter_status(
                adapter,
                ConnectorStatus.DEGRADED,
                error_category="adapter_unavailable",
            )
            return aggregate

        await self._mark_adapter_status(
            adapter,
            ConnectorStatus.ONLINE,
            error_category="",
        )
        scope = getattr(adapter, "connector_scope", None)
        connector_ids = (
            {scope}
            if scope
            else {row.connector_id for row in await self._adapter_connectors(adapter)}
        )
        # 先让每条流获得一页，再轮转续页。预算小于流数时，重启后也从最久未尝试的流开始。
        targets: list[str | None] = [*sorted(connector_ids)] or [None]
        jobs: list[tuple[str | None, _Stream]] = [(cid, kind) for kind in kinds for cid in targets]
        mode = adapter.evidence_mode
        if mode == "paged":
            jobs.extend((cid, _ExtraStream.TELEMETRY) for cid in sorted(connector_ids))
            if not connector_ids:
                aggregate.degraded = True
                aggregate.errors.append(
                    {"stage": "evidence_projection", "error_category": "missing_scope"}
                )
        elif mode == "snapshot":
            jobs.append((min(connector_ids, default=None), _ExtraStream.SNAPSHOT))
        if connector_ids and len(jobs) > 1:
            row = orm.SourceCheckpoint
            async with self._session_factory() as session:
                rows = await session.execute(
                    select(row.connector_id, row.object_kind, row.updated_at).where(
                        row.connector_id.in_(connector_ids), row.stream_scope == stream_scope
                    )
                )
                touched = {(cid, code): stamp for cid, code, stamp in rows}
            jobs.sort(key=lambda job: touched.get(job, datetime.min.replace(tzinfo=UTC)))
        queue = deque(jobs)
        aggregate.kind_summaries = {
            kind.value: IngestionKindSummary(object_kind=kind) for kind in kinds
        }
        if mode != "none":
            aggregate.telemetry = StreamSummary()
        while (
            queue
            and aggregate.pages < self._settings.ingestion_max_pages
            and clock.time() < deadline
        ):
            cid, stream = queue.popleft()
            if stream is _ExtraStream.SNAPSHOT:
                result = await self._poll_snapshot(adapter, cid, stream_scope, deadline)
            else:
                result = await self._poll_kind(
                    adapter,
                    stream,
                    batch_size,
                    connector_id=cid,
                    stream_scope=stream_scope,
                    deadline=deadline,
                )
            aggregate.pages += 1
            detail: StreamSummary
            if isinstance(stream, SourceObjectKind):
                detail = aggregate.kind_summaries[stream.value]
                _merge_counts(aggregate, result)
            else:
                assert aggregate.telemetry is not None
                detail = aggregate.telemetry
                aggregate.errors.extend(result.errors)
                aggregate.degraded |= result.degraded
            _merge_counts(detail, result)
            if len(connector_ids) <= 1 or stream is _ExtraStream.SNAPSHOT:
                if not detail.pages:
                    detail.watermark_before = result.watermark_before
                detail.watermark_after = result.watermark_after
            detail.pages += 1
            if result.pending:
                queue.append((result._resume_connector or cid, stream))
            if result.degraded:
                detail.pending = True
            aggregate.budget_exhausted |= result.budget_exhausted
        for _, stream in queue:
            if isinstance(stream, SourceObjectKind):
                aggregate.kind_summaries[stream.value].pending = True
            elif aggregate.telemetry:
                aggregate.telemetry.pending = True
        aggregate.deferred_streams = len(queue)
        aggregate.budget_exhausted |= bool(queue)
        aggregate.pending = bool(queue) or aggregate.degraded
        if len(kinds) == 1:
            only = aggregate.kind_summaries[kinds[0].value]
            aggregate.watermark_before = _copy_watermark(only.watermark_before)
            aggregate.watermark_after = _copy_watermark(only.watermark_after)
        return aggregate

    async def _poll_snapshot(
        self, adapter: BaseSourceAdapter, cid: str | None, scope: str, deadline: float
    ) -> IngestionSummary:
        # 旧版只支持整份快照，不复用对象流下界。只记调度位置，不捏造时间进度。
        summary = IngestionSummary()
        kind = _ExtraStream.SNAPSHOT
        state = await self._load_checkpoint(cid, kind, stream_scope=scope) if cid else None
        await self._project_adapter_evidence(adapter, summary=summary, deadline=deadline)
        if cid and state:
            if summary.degraded:
                await self._mark_kind_checkpoint(
                    cid,
                    kind,
                    ConnectorStatus.DEGRADED,
                    stream_scope=scope,
                    expected_version=state.row_version or 0,
                    error_category="projection_failed",
                )
            else:
                try:
                    await self._commit_checkpoint(
                        connector_id=cid,
                        object_kind=kind,
                        stream_scope=scope,
                        watermark={"cursor": None, "updated_after": None},
                        schema_version="1",
                        expected_watermark=state.watermark,
                        expected_row_version=state.row_version,
                    )
                except CheckpointConflictError:
                    summary.degraded = True
                    summary.errors.append(
                        {"stage": "evidence_projection", "error_category": "checkpoint_conflict"}
                    )
        return summary

    async def _poll_kind(
        self,
        adapter: BaseSourceAdapter,
        object_kind: _Stream,
        batch_size: int,
        *,
        connector_id: str | None,
        stream_scope: str,
        deadline: float,
    ) -> IngestionSummary:
        """每次只申请一页。网络读有截止时间，入库开始后允许本页完整提交。"""
        checkpoint = (
            await self._load_checkpoint(connector_id, object_kind, stream_scope=stream_scope)
            if connector_id is not None
            else _CheckpointState(None, None)
        )
        before = checkpoint.watermark
        summary = IngestionSummary(
            watermark_before=_copy_watermark(before),
            watermark_after=_copy_watermark(before),
        )
        scan = Scan.resume(before, self._settings.ingestion_overlap_s)
        checkpoint_connector_id = connector_id
        try:
            async with asyncio.timeout_at(deadline):
                if object_kind is _ExtraStream.TELEMETRY:
                    assert connector_id is not None
                    telemetry = await adapter.list_evidence_page(
                        connector_id=connector_id,
                        cursor=scan.cursor,
                        updated_after=scan.lower,
                        limit=batch_size,
                    )
                    page = normalize_telemetry(
                        telemetry, connector_id=connector_id, limit=batch_size
                    )
                else:
                    page = await adapter.list_objects(
                        [object_kind],
                        connector_id=connector_id,
                        cursor=scan.cursor,
                        updated_after=scan.lower,
                        limit=batch_size,
                    )
        except Exception as exc:  # noqa: BLE001
            summary.degraded = True
            summary.budget_exhausted = (
                isinstance(exc, TimeoutError) and asyncio.get_running_loop().time() >= deadline
            )
            category = "adapter_unavailable"
            if isinstance(exc, CursorExpiredError) and scan.cursor:
                category = "cursor_expired"
            if category == "cursor_expired":
                summary.watermark_after = scan.reset()
            summary.errors.append(
                {
                    "stage": "adapter_poll",
                    "error_category": category,
                    "detail": {"type": type(exc).__name__, "message": str(exc)},
                }
            )
            await self._record_quality(
                stage="adapter_poll",
                error_category=category,
                detail={"adapter": adapter.name, "type": type(exc).__name__},
            )
            if connector_id is not None:
                await self._mark_kind_checkpoint(
                    connector_id,
                    object_kind,
                    ConnectorStatus.DEGRADED,
                    stream_scope=stream_scope,
                    error_category=category,
                    expected_version=checkpoint.row_version or 0,
                    rewind=scan.reset() if category == "cursor_expired" else None,
                )
            return summary

        page_connector_ids = {
            item_connector
            for item in page.items
            if (item_connector := _connector_id(item)) is not None
        }
        if page.connector_id is not None:
            page_connector_ids.add(page.connector_id)
        if connector_id is not None and page_connector_ids - {connector_id}:
            await self._reject_page(
                summary,
                object_kind,
                "page_connector_mismatch",
                {
                    "expected_connector_id": connector_id,
                    "actual_connector_ids": sorted(page_connector_ids),
                },
                connector_id=connector_id,
                stream_scope=stream_scope,
                expected_version=checkpoint.row_version or 0,
                rejected=max(1, len(page.items)),
            )
            return summary
        if connector_id is None and len(page_connector_ids) > 1:
            await self._reject_page(
                summary,
                object_kind,
                "page_connector_mismatch",
                {"actual_connector_ids": sorted(page_connector_ids)},
                connector_id=None,
                stream_scope=stream_scope,
                expected_version=checkpoint.row_version or 0,
                rejected=max(1, len(page.items)),
            )
            return summary
        if checkpoint_connector_id is None and page_connector_ids:
            checkpoint_connector_id = next(iter(page_connector_ids))

        if isinstance(object_kind, SourceObjectKind) and page.object_kind is not object_kind:
            await self._reject_page(
                summary,
                object_kind,
                "page_kind_mismatch",
                {
                    "expected_kind": object_kind.value,
                    "actual_kind": page.object_kind.value,
                },
                connector_id=checkpoint_connector_id,
                stream_scope=stream_scope,
                expected_version=checkpoint.row_version or 0,
                rejected=max(1, len(page.items)),
            )
            return summary
        if isinstance(object_kind, SourceObjectKind) and any(
            isinstance(ref := getattr(item, "reference", None), SourceReference)
            and ref.source_kind is not object_kind
            for item in page.items
        ):
            await self._reject_page(
                summary,
                object_kind,
                "page_item_kind_mismatch",
                {"expected_kind": object_kind.value},
                connector_id=checkpoint_connector_id,
                stream_scope=stream_scope,
                expected_version=checkpoint.row_version or 0,
                rejected=max(1, len(page.items)),
            )
            return summary
        if page.malformed_items:
            await self._reject_page(
                summary,
                object_kind,
                "malformed_payload",
                {"malformed_items": page.malformed_items},
                connector_id=checkpoint_connector_id,
                stream_scope=stream_scope,
                expected_version=checkpoint.row_version or 0,
                rejected=page.malformed_items,
            )
            return summary
        if page.schema_version not in self._supported_schema_versions:
            await self._reject_page(
                summary,
                object_kind,
                "schema_unsupported",
                {"schema_version": page.schema_version},
                connector_id=checkpoint_connector_id,
                stream_scope=stream_scope,
                expected_version=checkpoint.row_version or 0,
                rejected=max(1, len(page.items)),
            )
            return summary

        try:
            after = scan.advance(page)
        except ValueError as exc:
            await self._reject_page(
                summary,
                object_kind,
                str(exc),
                {},
                connector_id=checkpoint_connector_id,
                stream_scope=stream_scope,
                expected_version=checkpoint.row_version or 0,
                rejected=1,
            )
            return summary

        page_summary, page_connectors = await self.ingest_items(
            page.items,
            source_type=adapter.name,
        )
        _merge_counts(summary, page_summary)
        if checkpoint_connector_id is None and len(page_connectors) == 1:
            checkpoint_connector_id = next(iter(page_connectors))

        if page_summary.rejected or page_summary.degraded:
            summary.degraded = True
            if checkpoint_connector_id is not None:
                await self._mark_kind_checkpoint(
                    checkpoint_connector_id,
                    object_kind,
                    ConnectorStatus.DEGRADED,
                    stream_scope=stream_scope,
                    expected_version=checkpoint.row_version or 0,
                    error_category="object_rejected"
                    if page_summary.rejected
                    else "projection_failed",
                )
            # Accepted objects remain idempotent; no watermark advance means
            # a retry can safely replay the page and recover rejected items.
            return summary

        if checkpoint_connector_id is None:
            # 无归属的空页不能跨连接器保存断点。
            return summary

        try:
            committed = await self._commit_checkpoint(
                connector_id=checkpoint_connector_id,
                object_kind=object_kind,
                stream_scope=stream_scope,
                watermark=after,
                schema_version=page.schema_version,
                expected_watermark=before,
                expected_row_version=checkpoint.row_version,
            )
        except CheckpointConflictError as exc:
            summary.degraded = True
            summary.errors.append(
                {
                    "stage": "checkpoint_commit",
                    "error_category": "checkpoint_conflict",
                    "detail": {"kind": object_kind.value, "message": str(exc)},
                }
            )
            return summary
        summary.watermark_after = _copy_watermark(committed.watermark)
        summary.pending = page.has_more
        summary._resume_connector = checkpoint_connector_id
        return summary

    async def ingest_items(
        self,
        items: list[Any],
        *,
        source_type: str,
    ) -> tuple[IngestionSummary, set[str]]:
        """Process validated Source* items independently (partial acceptance)."""
        summary = IngestionSummary()
        connector_ids: set[str] = set()

        # Incident first gives later linked alerts an existing parent event.
        ordered = sorted(items, key=_source_processing_order)
        for item in ordered:
            connector_id = _connector_id(item)
            if connector_id:
                connector_ids.add(connector_id)
            try:
                idempotent, behavior_failed = await self._ingest_one(
                    item,
                    source_type=source_type,
                )
            except Exception as exc:  # noqa: BLE001 — partial batch acceptance
                summary.rejected += 1
                detail: dict[str, Any] = {
                    "type": type(exc).__name__,
                    "message": str(exc),
                    "connector_id": connector_id,
                }
                error = {
                    "stage": "source_ingest",
                    "error_category": "object_rejected",
                    "detail": detail,
                }
                summary.errors.append(error)
                await self._record_quality(
                    stage="source_ingest",
                    error_category="object_rejected",
                    detail=detail,
                )
                continue

            if behavior_failed:
                summary.degraded = True
                summary.errors.append(
                    {
                        "stage": "behavior_observation_projection",
                        "error_category": "projection_failed",
                        "detail": {"connector_id": connector_id},
                    }
                )

            if idempotent:
                summary.duplicate += 1
            else:
                summary.accepted += 1

        return summary, connector_ids

    async def ingest_telemetry(
        self,
        records_by_source: dict[str, list[dict[str, Any]]],
        *,
        source_type: str,
        connector_id: str | None = None,
        source_tenant_id: str = "local",
        watermark: dict[str, Any] | None = None,
    ) -> tuple[int, bool]:
        """Project telemetry; return inserted row count and behavior-projection degraded flag."""
        behavior_failures: list[dict[str, Any]] = []
        inserted = await self._evidence_projection.ingest_records(
            records_by_source,
            source_product=source_type,
            source_tenant_id=source_tenant_id,
            connector_id=connector_id or f"{source_type}-evidence",
            watermark=watermark,
            on_persisted=self._behavior_on_persisted(behavior_failures),
        )
        return inserted, bool(behavior_failures)

    async def _project_adapter_evidence(
        self,
        adapter: BaseSourceAdapter,
        *,
        summary: IngestionSummary,
        deadline: float | None = None,
    ) -> None:
        behavior_failures: list[dict[str, Any]] = []
        try:
            async with asyncio.timeout_at(deadline):
                page = await adapter.list_evidence_records(updated_after=None)
            if page is not None and (page.has_more or page.next_cursor is not None):
                raise ValueError("snapshot_cannot_paginate")
            if page is None:
                return
            if page.schema_version not in self._supported_schema_versions:
                raise ValueError(f"unsupported evidence schema_version={page.schema_version}")
            inserted = await self._evidence_projection.ingest_records(
                page.records_by_source,
                source_product=page.source_product,
                source_tenant_id=page.source_tenant_id,
                connector_id=page.connector_id,
                schema_version=page.schema_version,
                watermark=None,
                on_persisted=self._behavior_on_persisted(behavior_failures),
            )
            summary.accepted += inserted
            summary.duplicate += (
                sum(len(rows) for rows in page.records_by_source.values()) - inserted
            )
            for failure in behavior_failures:
                self._mark_behavior_projection_failure(
                    summary,
                    source_record_id=str(failure["source_record_id"]),
                )
        except Exception as exc:  # noqa: BLE001 — project gap degrades, never fabricates
            summary.budget_exhausted = (
                isinstance(exc, TimeoutError)
                and deadline is not None
                and asyncio.get_running_loop().time() >= deadline
            )
            summary.degraded = True
            summary.errors.append(
                {
                    "stage": "evidence_projection",
                    "error_category": "projection_failed",
                    "detail": {
                        "adapter": adapter.name,
                        "type": type(exc).__name__,
                        "message": str(exc),
                    },
                }
            )
            await self._record_quality(
                stage="evidence_projection",
                error_category="projection_failed",
                detail={"adapter": adapter.name, "type": type(exc).__name__},
            )

    async def ingest_source_alert(
        self,
        alert: SourceAlert,
        *,
        source_type: str,
    ) -> IngestResult:
        """Canonical single-alert ingest — surfaces EventService typed IngestResult unchanged."""
        result = await self._events.ingest_source_object(
            source_to_ingestable(alert, source_type=source_type),
            fail_soft=True,
        )
        if not result.accepted or not result.source_record_id:
            return result
        if not await self._project_behavior_observation(result.source_record_id):
            logger.warning(
                "behavior observation projection degraded after promotion ingest "
                "source_record_id=%s",
                result.source_record_id,
            )
        elif not result.idempotent:
            _schedule_cross_domain(self._session_factory)
        return result

    async def _ingest_one(self, item: Any, *, source_type: str) -> tuple[bool, bool]:
        behavior_failed = False
        if isinstance(item, _EVENT_SOURCE_TYPES):
            result = await self._events.ingest_source_object(
                source_to_ingestable(item, source_type=source_type)
            )
            if not await self._project_behavior_observation(result.source_record_id):
                behavior_failed = True
            elif not result.idempotent:
                _schedule_cross_domain(self._session_factory)
            return result.idempotent, behavior_failed
        if isinstance(item, _SUPPORTING_SOURCE_TYPES):
            idempotent, supporting_failed = await self._persist_supporting_object(
                item,
                source_type=source_type,
            )
            return idempotent, supporting_failed
        if isinstance(item, SourceConnector):
            return await self._persist_connector(item, adapter_name=source_type), False
        raise TypeError(f"unsupported source object type: {type(item).__name__}")

    async def _persist_supporting_object(
        self,
        item: SourceAsset | SourceLog,
        *,
        source_type: str,
    ) -> tuple[bool, bool]:
        ref = item.reference
        identity = source_identity(ref)
        record_id = stable_source_record_id(identity=identity)
        projected = _supporting_projection(item)
        async with self._session_factory() as session:
            async with session.begin():
                if ref.parent_source_object_id:
                    await lock_source_families(session, ref, ref.parent_source_object_id)
                await self._ensure_connector_for_ref(
                    session,
                    ref,
                    source_type=source_type,
                )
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
                    from app.audit_export.identity import ADAPTER_OBSERVATION

                    record_id = existing.source_record_id
                    if (
                        TELEMETRY_TYPE in (existing.source_object_type, ref.source_object_type)
                        and existing.source_object_type != ref.source_object_type
                    ):
                        raise ValueError("telemetry_type_conflict")
                    if (
                        ADAPTER_OBSERVATION in (existing.source_object_type, ref.source_object_type)
                        and existing.source_object_type != ref.source_object_type
                    ):
                        raise ValueError("adapter_observation_type_conflict")
                    if not should_apply_source_update(
                        stored_updated_at=existing.current_source_updated_at,
                        stored_token=existing.current_concurrency_token,
                        incoming_updated_at=ref.source_updated_at,
                        incoming_token=ref.source_concurrency_token,
                    ):
                        idempotent = True
                    else:
                        # 更正和撤回可以省略父 ID，不能借修订改变原父对象的归属。
                        if existing.parent_source_object_id and ref.parent_source_object_id not in (
                            None,
                            existing.parent_source_object_id,
                        ):
                            raise ValueError("supporting_parent_conflict")
                        existing.parent_source_object_id = (
                            existing.parent_source_object_id or ref.parent_source_object_id
                        )
                        existing.current_source_status_raw = ref.source_status_raw
                        existing.current_source_disposition = ref.source_disposition.value
                        existing.current_concurrency_token = ref.source_concurrency_token
                        existing.current_source_updated_at = ref.source_updated_at
                        existing.current_state_version += 1
                        existing.source_sync_state = "synced"
                        existing.normalized = projected
                        await session.flush()
                        idempotent = False
                else:
                    session.add(
                        orm.SourceObject(
                            source_record_id=record_id,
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
                            normalized=projected,
                            raw_payload=item.raw_payload,
                            current_source_status_raw=ref.source_status_raw,
                            current_source_disposition=ref.source_disposition.value,
                            current_concurrency_token=ref.source_concurrency_token,
                            current_source_updated_at=ref.source_updated_at,
                            current_state_version=1,
                            source_sync_state="synced",
                        )
                    )
                    await session.flush()
                    idempotent = False

                if existing is not None:
                    ref = ref.model_copy(
                        update={"parent_source_object_id": existing.parent_source_object_id}
                    )
                publication = (
                    await self._events.publish_supporting_in_session(session, ref)
                    if ref.parent_source_object_id and not idempotent
                    else None
                )
        if publication is not None:
            await self._events.finish_supporting_publication(publication)
        behavior_failed = not await self._project_behavior_observation(record_id)
        return idempotent, behavior_failed

    async def _persist_connector(
        self,
        item: SourceConnector,
        *,
        adapter_name: str,
    ) -> bool:
        async with self._session_factory() as session:
            async with session.begin():
                existing = await session.get(
                    orm.SourceConnector, item.connector_id, with_for_update=True
                )
                if existing and self._source_mode == "mock_xdr":
                    old = existing.connector_metadata or {}
                    tenant = item.metadata.get("source_tenant_id")
                    if (
                        existing.source_product != item.source_product
                        or old.get("ingestion_adapter") not in (None, adapter_name)
                        or (tenant and old.get("source_tenant_id") not in (None, tenant))
                    ):
                        raise ValueError("mock_connector_conflict")
                    if tenant and not old.get("source_tenant_id"):
                        other = await session.scalar(
                            select(orm.SourceObject.source_record_id)
                            .where(
                                orm.SourceObject.connector_id == item.connector_id,
                                orm.SourceObject.source_tenant_id != tenant,
                            )
                            .limit(1)
                        )
                        if other:
                            raise ValueError("mock_connector_conflict")
                if existing and self._source_mode == "adapter":
                    old = existing.connector_metadata or {}
                    if (
                        existing.source_product != item.source_product
                        or old.get("ingestion_adapter") != adapter_name
                        or old.get("source_tenant_id") != item.metadata.get("source_tenant_id")
                    ):
                        raise ValueError("adapter_connector_conflict")
                duplicate = existing is not None
                row = existing or orm.SourceConnector(
                    connector_id=item.connector_id,
                    source_product=item.source_product,
                    display_name=item.display_name,
                )
                row.source_product = item.source_product
                row.display_name = item.display_name
                row.device_type = item.device_type
                row.status = item.status.value
                row.read_endpoint = item.read_endpoint
                row.disposition_endpoint = item.disposition_endpoint
                row.capabilities = {
                    key.value: value.value for key, value in item.capabilities.items()
                }
                row.disposition_policy_default = (
                    item.disposition_policy_default.value
                    if item.disposition_policy_default is not None
                    else None
                )
                row.last_sync_at = item.last_sync_at
                row.schema_version = item.schema_version
                metadata = dict(row.connector_metadata or {})
                metadata.update(item.metadata)
                metadata["ingestion_adapter"] = adapter_name
                row.connector_metadata = metadata
                if existing is None:
                    session.add(row)
                await session.flush()
                return duplicate

    async def _ensure_connector_for_ref(
        self,
        session: AsyncSession,
        ref: SourceReference,
        *,
        source_type: str,
    ) -> orm.SourceConnector:
        row = await session.get(orm.SourceConnector, ref.connector_id)
        if row is not None:
            metadata = dict(row.connector_metadata or {})
            metadata_tenant = metadata.get("source_tenant_id")
            existing_tenants = (
                {str(metadata_tenant)}
                if metadata_tenant is not None
                else set(
                    (
                        await session.scalars(
                            select(orm.SourceObject.source_tenant_id)
                            .where(orm.SourceObject.connector_id == ref.connector_id)
                            .distinct()
                        )
                    ).all()
                )
            )
            existing_adapter = metadata.get("ingestion_adapter")
            if (
                row.source_product != ref.source_product
                or existing_tenants - {ref.source_tenant_id}
                or existing_adapter not in (None, source_type)
            ):
                raise ValidationError(
                    "connector ownership conflicts with source reference",
                    error_code="adapter_validation_error",
                    details={
                        "connector_id": ref.connector_id,
                        "existing_source_product": row.source_product,
                        "incoming_source_product": ref.source_product,
                        "existing_source_tenant_ids": sorted(existing_tenants),
                        "incoming_source_tenant_id": ref.source_tenant_id,
                        "existing_adapter": existing_adapter,
                        "incoming_adapter": source_type,
                    },
                )
            metadata["source_tenant_id"] = ref.source_tenant_id
            metadata["ingestion_adapter"] = source_type
            row.connector_metadata = metadata
            return row
        row = orm.SourceConnector(
            connector_id=ref.connector_id,
            source_product=ref.source_product,
            display_name=ref.connector_id,
            status=ConnectorStatus.ONLINE.value,
            disposition_policy_default=(
                DispositionPolicy.NOT_REQUIRED.value
                if source_type in {"file", "manual"}
                else DispositionPolicy.REQUIRED.value
                if ref.source_product in {"mock_xdr"}
                else None
            ),
            connector_metadata={
                "ingestion_adapter": source_type,
                "source_tenant_id": ref.source_tenant_id,
            },
        )
        session.add(row)
        await session.flush()
        return row

    async def _load_checkpoint(
        self,
        connector_id: str,
        object_kind: _Stream,
        *,
        stream_scope: str,
    ) -> _CheckpointState:
        async with self._session_factory() as session:
            checkpoint = await session.scalar(
                select(orm.SourceCheckpoint).where(
                    orm.SourceCheckpoint.connector_id == connector_id,
                    orm.SourceCheckpoint.object_kind == object_kind.value,
                    orm.SourceCheckpoint.stream_scope == stream_scope,
                )
            )
        if checkpoint is None:
            # Deliberately ignore SourceConnector.watermark from pre-0004
            # installations. Replaying is safe; translating an opaque global
            # cursor into connector/kind rows is not.
            return _CheckpointState(None, None)
        return _CheckpointState(
            _copy_watermark(checkpoint.watermark),
            checkpoint.row_version,
        )

    async def _commit_checkpoint(
        self,
        *,
        connector_id: str,
        object_kind: _Stream,
        stream_scope: str,
        watermark: dict[str, Any],
        schema_version: str,
        expected_watermark: dict[str, Any] | None,
        expected_row_version: int | None,
    ) -> _CheckpointState:
        if _watermark_is_regression(expected_watermark, watermark):
            raise CheckpointConflictError(
                f"{connector_id}:{object_kind.value} watermark regression"
            )
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            async with session.begin():
                if expected_row_version is None:
                    insert_statement = (
                        pg_insert(orm.SourceCheckpoint)
                        .values(
                            connector_id=connector_id,
                            object_kind=object_kind.value,
                            stream_scope=stream_scope,
                            schema_version=schema_version,
                            cursor=_watermark_cursor(watermark),
                            watermark=dict(watermark),
                            status=ConnectorStatus.ONLINE.value,
                            degraded_reason=None,
                            last_sync_at=now,
                            row_version=1,
                        )
                        .on_conflict_do_nothing(
                            index_elements=[
                                orm.SourceCheckpoint.connector_id,
                                orm.SourceCheckpoint.object_kind,
                                orm.SourceCheckpoint.stream_scope,
                            ]
                        )
                    )
                    result = cast(
                        CursorResult[Any],
                        await session.execute(insert_statement),
                    )
                    if result.rowcount != 1:
                        raise CheckpointConflictError(
                            f"{connector_id}:{object_kind.value} insert conflict"
                        )
                    next_version = 1
                else:
                    next_version = expected_row_version + 1
                    update_statement = (
                        update(orm.SourceCheckpoint)
                        .where(
                            orm.SourceCheckpoint.connector_id == connector_id,
                            orm.SourceCheckpoint.object_kind == object_kind.value,
                            orm.SourceCheckpoint.stream_scope == stream_scope,
                            orm.SourceCheckpoint.row_version == expected_row_version,
                        )
                        .values(
                            schema_version=schema_version,
                            cursor=_watermark_cursor(watermark),
                            watermark=dict(watermark),
                            status=ConnectorStatus.ONLINE.value,
                            degraded_reason=None,
                            last_sync_at=now,
                            row_version=next_version,
                        )
                    )
                    result = cast(
                        CursorResult[Any],
                        await session.execute(update_statement),
                    )
                    if result.rowcount != 1:
                        raise CheckpointConflictError(
                            f"{connector_id}:{object_kind.value} row_version conflict"
                        )
        return _CheckpointState(dict(watermark), next_version)

    async def _mark_adapter_status(
        self,
        adapter: BaseSourceAdapter,
        status: ConnectorStatus,
        *,
        error_category: str,
    ) -> None:
        rows = await self._adapter_connectors(adapter)
        await self._mark_connectors(
            {row.connector_id for row in rows},
            status,
            error_category=error_category,
        )

    async def _mark_connectors(
        self,
        connector_ids: set[str],
        status: ConnectorStatus,
        *,
        error_category: str,
    ) -> None:
        if not connector_ids:
            return
        async with self._session_factory() as session:
            async with session.begin():
                rows = (
                    await session.scalars(
                        select(orm.SourceConnector).where(
                            orm.SourceConnector.connector_id.in_(connector_ids)
                        )
                    )
                ).all()
                for row in rows:
                    metadata = dict(row.connector_metadata or {})
                    if error_category:
                        metadata["last_ingestion_error"] = error_category
                    else:
                        metadata.pop("last_ingestion_error", None)
                    row.connector_metadata = metadata
                    row.status = status.value
                await session.flush()

    async def _mark_kind_checkpoint(
        self,
        connector_id: str,
        object_kind: _Stream,
        status: ConnectorStatus,
        *,
        stream_scope: str,
        error_category: str,
        expected_version: int | None = None,
        rewind: dict[str, Any] | None = None,
    ) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                connector = await session.get(orm.SourceConnector, connector_id)
                if connector is None:
                    return
                if rewind is not None:
                    await session.execute(
                        update(orm.SourceCheckpoint)
                        .where(
                            orm.SourceCheckpoint.connector_id == connector_id,
                            orm.SourceCheckpoint.object_kind == object_kind.value,
                            orm.SourceCheckpoint.stream_scope == stream_scope,
                            orm.SourceCheckpoint.row_version == expected_version,
                        )
                        .values(
                            watermark=rewind,
                            cursor=None,
                            status=status.value,
                            degraded_reason=error_category,
                            row_version=orm.SourceCheckpoint.row_version + 1,
                        )
                    )
                    return
                statement = (
                    pg_insert(orm.SourceCheckpoint)
                    .values(
                        connector_id=connector_id,
                        object_kind=object_kind.value,
                        stream_scope=stream_scope,
                        schema_version=connector.schema_version,
                        status=status.value,
                        degraded_reason=error_category or None,
                        row_version=1,
                    )
                    .on_conflict_do_update(
                        index_elements=[
                            orm.SourceCheckpoint.connector_id,
                            orm.SourceCheckpoint.object_kind,
                            orm.SourceCheckpoint.stream_scope,
                        ],
                        where=orm.SourceCheckpoint.row_version == expected_version
                        if expected_version is not None
                        else None,
                        set_={
                            "status": status.value,
                            "updated_at": func.now(),
                            "degraded_reason": error_category or None,
                            "row_version": orm.SourceCheckpoint.row_version + 1,
                        },
                    )
                )
                await session.execute(statement)

    async def _refresh_adapter_connectors(
        self, adapter: BaseSourceAdapter, *, deadline: float
    ) -> None:
        async with asyncio.timeout_at(deadline):
            connectors = await adapter.list_connectors()
        for connector in connectors:
            if not isinstance(connector, SourceConnector):
                raise TypeError("list_connectors must return SourceConnector items")
            await self._persist_connector(connector, adapter_name=adapter.name)

    async def _adapter_connectors(self, adapter: BaseSourceAdapter) -> list[orm.SourceConnector]:
        # 旧组织或同产品其他实例的健康和断点不能由本次轮询刷新。
        from app.adapters.extension import ScopedSource

        row = orm.SourceConnector
        stmt = select(row).where(row.connector_metadata["ingestion_adapter"].astext == adapter.name)
        if isinstance(adapter, ScopedSource):
            stmt = stmt.where(
                row.connector_id == adapter.scope.connector_id,
                row.source_product == adapter.scope.source_product,
                row.connector_metadata["source_tenant_id"].astext == adapter.scope.source_tenant_id,
            )
        async with self._session_factory() as session:
            return list((await session.scalars(stmt)).all())

    async def _reject_page(
        self,
        summary: IngestionSummary,
        object_kind: _Stream,
        category: str,
        detail: dict[str, Any],
        *,
        connector_id: str | None,
        stream_scope: str,
        rejected: int,
        expected_version: int,
    ) -> None:
        summary.rejected += rejected
        summary.degraded = True
        summary.errors.append(
            {
                "stage": "adapter_page",
                "error_category": category,
                "detail": detail,
            }
        )
        await self._record_quality(
            stage="adapter_page",
            error_category=category,
            detail={"connector_id": connector_id, **detail},
        )
        if connector_id is not None:
            await self._mark_kind_checkpoint(
                connector_id,
                object_kind,
                ConnectorStatus.DEGRADED,
                stream_scope=stream_scope,
                error_category=category,
                expected_version=expected_version,
            )

    async def _record_quality(
        self,
        *,
        stage: str,
        error_category: str,
        detail: dict[str, Any],
        **_: Any,
    ) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                session.add(
                    orm.DataQualityError(
                        event_id=None,
                        stage=stage,
                        error_category=error_category,
                        detail=detail,
                    )
                )

    def _assert_file_mode(self, adapter: BaseSourceAdapter) -> None:
        if adapter.name == "file" and self._source_mode != "file":
            raise RuntimeError(
                "FileSourceAdapter requires explicit SOURCE_MODE=file; "
                "automatic fallback is forbidden"
            )


def _watermark_cursor(watermark: dict[str, Any] | None) -> str | None:
    if not watermark:
        return None
    cursor = watermark.get("cursor")
    return str(cursor) if cursor else None


def _watermark_time(watermark: dict[str, Any] | None) -> datetime | None:
    if not watermark:
        return None
    raw = watermark.get("updated_after")
    if not raw:
        return None
    if isinstance(raw, datetime):
        return raw
    return datetime.fromisoformat(str(raw).replace("Z", "+00:00"))


def _copy_watermark(watermark: dict[str, Any] | None) -> dict[str, Any] | None:
    return dict(watermark) if watermark is not None else None


def _watermark_is_regression(
    current: dict[str, Any] | None,
    incoming: dict[str, Any],
) -> bool:
    current_time = _watermark_time(current)
    incoming_time = _watermark_time(incoming)
    return current_time is not None and incoming_time is not None and incoming_time < current_time


def _normalize_object_kinds(
    object_types: Sequence[SourceObjectKind | str],
) -> list[SourceObjectKind]:
    kinds: list[SourceObjectKind] = []
    seen: set[SourceObjectKind] = set()
    for value in object_types:
        kind = value if isinstance(value, SourceObjectKind) else SourceObjectKind(str(value))
        if kind not in seen:
            seen.add(kind)
            kinds.append(kind)
    if not kinds:
        raise ValueError("object_types must contain at least one kind")
    return kinds


def _merge_counts(target: StreamSummary, source: StreamSummary) -> None:
    target.accepted += source.accepted
    target.duplicate += source.duplicate
    target.rejected += source.rejected
    target.degraded = target.degraded or source.degraded
    target.errors.extend(source.errors)


def _connector_id(item: Any) -> str | None:
    if isinstance(item, SourceConnector):
        return item.connector_id
    ref = getattr(item, "reference", None)
    return ref.connector_id if isinstance(ref, SourceReference) else None


def _source_processing_order(item: Any) -> int:
    if isinstance(item, SourceConnector):
        return 0
    if isinstance(item, SourceIncident):
        return 1
    if isinstance(item, SourceAlert):
        return 2
    if isinstance(item, SourceAsset):
        return 3
    if isinstance(item, SourceLog):
        return 4
    return 99


_RAW_PAYLOAD_NORMALIZED_KEYS = ("domain", "fqdn")


def _projection_key_occupied(value: Any) -> bool:
    """True when a projected domain/fqdn slot already has a non-blank value."""
    if value is None:
        return False
    return bool(str(value).strip())


def _supporting_projection(item: SourceAsset | SourceLog) -> dict[str, Any]:
    """Preserve typed fields and copy validated raw_payload domain/fqdn.

    ISSUE-338: SourceLog has no typed domain field. Promote ``raw_payload.domain``
    / ``fqdn`` into projected normalized when those keys are blank, so the
    enricher (which never reads raw_payload) can seed EntitySet.domains.
    Only FQDNs that pass ``fqdn_if_valid`` are copied — IPs, non-strings, and
    syntax-invalid values stay out of normalized.
    """
    projected = dict(item.normalized)
    typed = item.model_dump(
        mode="json",
        exclude={"reference", "raw_payload", "normalized"},
        exclude_none=True,
    )
    for key, value in typed.items():
        projected.setdefault(key, value)
    raw_payload = item.raw_payload or {}
    for key in _RAW_PAYLOAD_NORMALIZED_KEYS:
        if _projection_key_occupied(projected.get(key)):
            continue
        raw_value = raw_payload.get(key)
        if not isinstance(raw_value, str):
            continue
        fqdn = fqdn_if_valid(raw_value)
        if fqdn:
            projected[key] = fqdn
    if isinstance(item, SourceAsset):
        projected.setdefault("channel", "asset")
    else:
        device_source = str(item.device_source or "").lower()
        channel = {
            "edr": "endpoint",
            "iam": "identity",
            "nfw": "network",
            "proxy": "network",
        }.get(device_source, device_source or "log")
        projected.setdefault("channel", channel)
    return projected


def _event_type(normalized: dict[str, Any], item: SourceIncident | SourceAlert) -> EventType:
    candidates = [
        normalized.get("event_type"),
        normalized.get("alert_type"),
        getattr(item, "gpt_verdict_label", None),
    ]
    for candidate in candidates:
        if not candidate:
            continue
        raw = str(candidate).strip().lower()
        try:
            return EventType(raw)
        except ValueError:
            if "insider" in raw:
                return EventType.INSIDER_THREAT
            if "exfil" in raw:
                return EventType.DATA_EXFILTRATION
            if "domain" in raw:
                return EventType.SUSPICIOUS_DOMAIN
            if "account" in raw or "login" in raw:
                return EventType.ACCOUNT_ANOMALY
            if "lateral" in raw or "pivot" in raw:
                return EventType.LATERAL_MOVEMENT
            if "process" in raw or "malware" in raw:
                return EventType.MALICIOUS_PROCESS
            if "host" in raw or "compromise" in raw:
                return EventType.HOST_COMPROMISE
    return EventType.OTHER


def _severity(normalized: dict[str, Any], item: SourceIncident | SourceAlert) -> Severity:
    candidates = [normalized.get("severity"), getattr(item, "level", None)]
    for candidate in candidates:
        if not candidate:
            continue
        try:
            return Severity(str(candidate).lower())
        except ValueError:
            continue
    return Severity.LOW


def _optional_text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text or None
