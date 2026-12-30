"""Disposition sync service facade class and background outbox worker."""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.disposition.error_classification import (
    DispositionDeliveryErrorKind,
    classify_disposition_delivery_error,
)
from app.adapters.registry import DispositionAdapterRegistry
from app.core.errors import (
    GuardrailViolationError,
    ValidationError,
    WritebackConflictError,
    WritebackUnsupportedError,
)
from app.core.event_bus import EventBus, writeback_payload
from app.core.guardrails import OutboundDispositionGuard
from app.core.metrics import observe_writeback_queue_age
from app.db import models as orm
from app.models.enums import OutboxDeliveryStatus, WritebackStatus
from app.models.workflow import validate_outbox_delivery_transition
from app.services.context_service import EventContextStore
from app.services.disposition.dispatcher import OutboxDispatcherMixin
from app.services.disposition.entity_effects import EntityEffectReconcilerMixin
from app.services.disposition.outbox_store import (
    _DEFAULT_LEASE_SECONDS,
    OutboxStoreMixin,
    ResumeInvestigationHook,
    _mirror_writeback_status_to_action,
    _NullResumeHook,
)
from app.services.disposition.reconciler import DispositionReconcilerMixin
from app.services.disposition_command_factory import DispositionCommandFactory

logger = logging.getLogger(__name__)

class DispositionSyncService(
    OutboxStoreMixin,
    OutboxDispatcherMixin,
    DispositionReconcilerMixin,
    EntityEffectReconcilerMixin,
):
    """Persistent writeback outbox with retries, receipts, and graph resume hooks."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        context_store: EventContextStore,
        adapter_registry: DispositionAdapterRegistry,
        command_factory: DispositionCommandFactory | None = None,
        outbound_guard: OutboundDispositionGuard | None = None,
        event_bus: EventBus | None = None,
        resume_investigation: ResumeInvestigationHook | None = None,
        manual_resolution: Any | None = None,
        worker_id: str = "outbox-worker-1",
    ) -> None:
        self._session_factory = session_factory
        self._context_store = context_store
        self._adapters = adapter_registry
        self._factory = command_factory or DispositionCommandFactory()
        self._guard = outbound_guard or OutboundDispositionGuard()
        self._bus = event_bus
        self._resume = resume_investigation or _NullResumeHook()
        self._manual_resolution = manual_resolution
        self._worker_id = worker_id

    def _adapter_label(self, outbox: orm.DispositionOutbox) -> str:
        try:
            return self._resolve_adapter(outbox).name
        except Exception:
            return "unknown"


class OutboxWorker:
    def __init__(self, service: DispositionSyncService) -> None:
        self._service = service

    async def run_once(self, *, limit: int = 10) -> int:
        await self._service.reconcile_paused_outboxes(limit=limit)
        claimed = await self._claim_batch(limit=limit)
        for outbox_id in claimed:
            try:
                await self._service._deliver_outbox(outbox_id)
            except (
                GuardrailViolationError,
                WritebackConflictError,
                ValidationError,
                WritebackUnsupportedError,
            ) as exc:
                kind, code = classify_disposition_delivery_error(exc)
                if kind is DispositionDeliveryErrorKind.GUARDRAIL:
                    logger.warning("outbox delivery blocked by guard outbox=%s", outbox_id)
                    await self._service._mark_delivery_dead_letter(
                        outbox_id,
                        error_code="guardrail_blocked",
                        error_detail=str(exc),
                    )
                elif kind is DispositionDeliveryErrorKind.CONFLICT:
                    logger.warning(
                        "outbox delivery conflict outbox=%s error_code=%s",
                        outbox_id,
                        code,
                    )
                    await self._service._mark_delivery_conflict(
                        outbox_id,
                        error_code=code or "version_conflict",
                        error_detail=str(exc),
                    )
                elif kind is DispositionDeliveryErrorKind.DETERMINISTIC_REJECTION:
                    logger.warning(
                        "outbox delivery deterministic rejection outbox=%s error_code=%s",
                        outbox_id,
                        code,
                    )
                    await self._service._mark_delivery_deterministic_rejection(
                        outbox_id,
                        error_code=code or "adapter_validation_error",
                        error_detail=str(exc),
                    )
                else:
                    logger.exception(
                        "outbox delivery validation outcome ambiguous; pausing for lookup "
                        "outbox=%s",
                        outbox_id,
                    )
                    await self._service._mark_delivery_paused_unknown(
                        outbox_id,
                        error_code="delivery_outcome_unknown",
                        error_detail=f"{type(exc).__name__}: {exc}",
                    )
            except Exception as exc:
                logger.exception(
                    "outbox delivery outcome ambiguous; pausing for lookup outbox=%s",
                    outbox_id,
                )
                await self._service._mark_delivery_paused_unknown(
                    outbox_id,
                    error_code="delivery_outcome_unknown",
                    error_detail=f"{type(exc).__name__}: {exc}",
                )
        return len(claimed)

    async def _claim_batch(self, *, limit: int) -> list[str]:
        now = datetime.now(UTC)
        claimed: list[str] = []
        paused_updates: list[tuple[str, str, str]] = []
        async with self._service._session_factory() as session:
            async with session.begin():
                rows = (
                    await session.scalars(
                        select(orm.DispositionOutbox)
                        .where(
                            orm.DispositionOutbox.superseded_by_disposition_id.is_(None),
                            or_(
                                and_(
                                    orm.DispositionOutbox.delivery_status
                                    == OutboxDeliveryStatus.READY.value,
                                    or_(
                                        orm.DispositionOutbox.next_retry_at.is_(None),
                                        orm.DispositionOutbox.next_retry_at <= now,
                                    ),
                                ),
                                and_(
                                    orm.DispositionOutbox.delivery_status
                                    == OutboxDeliveryStatus.WAITING_RETRY.value,
                                    orm.DispositionOutbox.next_retry_at.is_not(None),
                                    orm.DispositionOutbox.next_retry_at <= now,
                                ),
                                and_(
                                    orm.DispositionOutbox.delivery_status
                                    == OutboxDeliveryStatus.WAITING_RETRY.value,
                                    orm.DispositionOutbox.next_retry_at.is_(None),
                                ),
                                and_(
                                    orm.DispositionOutbox.delivery_status
                                    == OutboxDeliveryStatus.LEASED.value,
                                    or_(
                                        orm.DispositionOutbox.lease_expires_at.is_(None),
                                        orm.DispositionOutbox.lease_expires_at <= now,
                                    ),
                                ),
                            ),
                        )
                        .order_by(orm.DispositionOutbox.created_at.asc())
                        .limit(limit)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
                for row in rows:
                    if row.superseded_by_disposition_id is not None:
                        continue
                    current = OutboxDeliveryStatus(row.delivery_status)
                    if current is OutboxDeliveryStatus.WAITING_RETRY and row.next_retry_at is None:
                        backoff_attempt = max(1, int(row.attempt) + 1)
                        row.next_retry_at = now + timedelta(
                            seconds=self._service._outbox_retry_backoff_seconds(
                                backoff_attempt,
                            ),
                        )
                        row.updated_at = now
                        continue
                    if current is OutboxDeliveryStatus.LEASED and (
                        row.lease_expires_at is None or row.lease_expires_at <= now
                    ):
                        self._service._release_leased_outbox_after_lease_expiry(
                            row,
                            now=now,
                        )
                        action = await session.get(
                            orm.Action,
                            row.action_id,
                            with_for_update=True,
                        )
                        _mirror_writeback_status_to_action(
                            action,
                            WritebackStatus.UNKNOWN.value,
                        )
                        paused_updates.append((row.event_id, row.disposition_id, row.writeback_id))
                        continue
                    validate_outbox_delivery_transition(
                        current,
                        OutboxDeliveryStatus.LEASED,
                    )
                    row.delivery_status = OutboxDeliveryStatus.LEASED.value
                    row.locked_by = self._service._worker_id
                    row.locked_at = now
                    row.lease_expires_at = now + timedelta(seconds=_DEFAULT_LEASE_SECONDS)
                    if row.created_at is not None:
                        observe_writeback_queue_age((now - row.created_at).total_seconds())
                    claimed.append(row.outbox_id)
        for event_id, disposition_id, writeback_id in paused_updates:
            await self._service._sync_writeback_summary(event_id)
            await self._service._maybe_resume(event_id)
            if self._service._bus is not None:
                await self._service._bus.publish_event(
                    event_id,
                    "writeback_updated",
                    writeback_payload(disposition_id, writeback_id, WritebackStatus.UNKNOWN),
                )
        return claimed
