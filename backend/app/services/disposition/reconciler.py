"""Disposition retry, status lookup, and paused-outbox reconciliation."""

from __future__ import annotations

import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.disposition.base import BaseDispositionAdapter
from app.adapters.disposition.error_classification import is_deterministic_adapter_rejection_code
from app.adapters.registry import DispositionAdapterRegistry
from app.core.errors import EventNotFoundError, ValidationError, WritebackConflictError
from app.core.event_bus import EventBus, writeback_payload
from app.core.guardrails import OutboundDispositionGuard
from app.core.metrics import record_writeback, record_writeback_retry
from app.core.telemetry import disposition_span
from app.db import models as orm
from app.models.disposition import (
    DispositionCommand,
    DispositionOutboxRecord,
    DispositionReceipt,
    EntityEffectCompletion,
)
from app.models.enums import ConfirmationEvidence, OutboxDeliveryStatus, WritebackStatus
from app.models.execution import ActionExecutionJob
from app.models.workflow import (
    delivery_status_eligible_for_operator_retry_pause,
    is_operator_retry_terminal_success,
    operator_retry_writeback_status_blocked,
    validate_outbox_delivery_transition,
    validate_writeback_status_transition,
)
from app.services.context_service import EventContextStore
from app.services.disposition.outbox_store import (
    _DEFAULT_LEASE_SECONDS,
    _OPERATOR_RETRY_OPERATION_ID_RE,
    _OPERATOR_RETRY_REPLAY_PREFIX,
    ResumeInvestigationHook,
    _mirror_writeback_status_to_action,
    _OperatorRetryAction,
    _OperatorRetryDecision,
    _PausedLookupClaim,
    _PausedLookupKind,
    _PausedLookupOutcome,
)
from app.services.disposition_command_factory import DispositionCommandFactory

logger = logging.getLogger(__name__)

class DispositionReconcilerMixin:
    """Operator retry, writeback lookup, and paused-outbox reconciliation mixin."""

    _session_factory: async_sessionmaker[AsyncSession]
    _context_store: EventContextStore
    _adapters: DispositionAdapterRegistry
    _factory: DispositionCommandFactory
    _guard: OutboundDispositionGuard
    _bus: EventBus | None
    _resume: ResumeInvestigationHook
    _manual_resolution: Any | None
    _worker_id: str

    if TYPE_CHECKING:
        def _adapter_label(self, outbox: orm.DispositionOutbox) -> str: ...
        def _resolve_adapter(self, outbox: orm.DispositionOutbox) -> BaseDispositionAdapter: ...
        async def enqueue_command(
            self,
            session: AsyncSession,
            *,
            command: DispositionCommand,
            event_id: str,
            source_record_id: str,
            logical_slot: str = "default",
            guard_context: dict[str, Any] | None = None,
        ) -> DispositionOutboxRecord: ...
        async def get_writeback(
            self,
            writeback_id: str,
        ) -> tuple[DispositionOutboxRecord, DispositionReceipt | None]: ...
        async def _append_receipt(
            self,
            session: AsyncSession,
            outbox: orm.DispositionOutbox,
            *,
            receipt: DispositionReceipt | None = None,
            status: WritebackStatus | None = None,
            confirmation_evidence: ConfirmationEvidence | None = None,
            provider_message: str | None = None,
        ) -> DispositionReceipt: ...
        async def _sync_writeback_summary(self, event_id: str) -> None: ...
        async def _maybe_resume(self, event_id: str) -> None: ...
        async def _maybe_complete_entity_effect(
            self,
            action: orm.Action,
            command: DispositionCommand,
            receipt: DispositionReceipt,
            adapter: BaseDispositionAdapter,
        ) -> EntityEffectCompletion | None: ...
        async def _apply_action_terminal_from_receipt(
            self,
            session: AsyncSession,
            action: orm.Action,
            receipt: DispositionReceipt,
            *,
            adapter_label: str = "unknown",
            resolve_unknown: bool = False,
        ) -> None: ...
        async def _apply_receipt_execution_projection(
            self,
            session: AsyncSession,
            action: orm.Action,
            outbox: orm.DispositionOutbox,
            command: DispositionCommand,
            receipt: DispositionReceipt,
            *,
            adapter_label: str,
        ) -> ActionExecutionJob | None: ...
        async def _persist_execution_job_from_receipt(
            self,
            session: AsyncSession,
            action: orm.Action,
            receipt: DispositionReceipt,
            *,
            command: DispositionCommand,
            outbox: orm.DispositionOutbox,
        ) -> ActionExecutionJob | None: ...
        def _finalize_superseded_head(
            self,
            prior_head: orm.DispositionOutbox,
            *,
            superseded_by_disposition_id: str,
            now: datetime,
        ) -> None: ...
        async def _apply_deterministic_rejection_terminal_state(
            self,
            session: AsyncSession,
            outbox: orm.DispositionOutbox,
            action: orm.Action | None,
            *,
            now: datetime,
            from_status: OutboxDeliveryStatus,
            error_code: str,
            error_detail: str,
            adapter_label: str,
        ) -> DispositionReceipt: ...
        @staticmethod
        def _truncate_error_detail(detail: str) -> str: ...

    async def retry_writeback(
        self,
        writeback_id: str,
        *,
        operator: str,
        operation_id: str | None = None,
        reason: str | None = None,
    ) -> WritebackStatus:
        result: WritebackStatus
        sync_event_id: str | None = None
        blocked_error: WritebackConflictError | None = None
        if operation_id is not None and not _OPERATOR_RETRY_OPERATION_ID_RE.fullmatch(
            operation_id,
        ):
            raise ValidationError(
                "operation_id must be 1-128 chars of [A-Za-z0-9._:-]",
                details={"operation_id": operation_id},
            )
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.writeback_id == writeback_id)
                    .with_for_update()
                )
                if outbox is None:
                    raise EventNotFoundError(
                        f"writeback not found: {writeback_id}",
                        details={"writeback_id": writeback_id},
                    )

                delivery = OutboxDeliveryStatus(outbox.delivery_status)
                latest = (
                    WritebackStatus(outbox.latest_writeback_status)
                    if outbox.latest_writeback_status
                    else None
                )

                # CONFIRMED is forever denied — check before operation replay.
                if operator_retry_writeback_status_blocked(latest):
                    raise WritebackConflictError(
                        "CONFIRMED writeback cannot be retried",
                        details={
                            "writeback_id": writeback_id,
                            "status": latest.value if latest else None,
                        },
                    )

                if outbox.superseded_by_disposition_id is not None:
                    raise WritebackConflictError(
                        "superseded outbox head cannot be retried",
                        details={
                            "writeback_id": writeback_id,
                            "superseded_by_disposition_id": (outbox.superseded_by_disposition_id),
                        },
                    )

                if operation_id is not None:
                    replay_status = await self._find_operator_retry_replay(
                        session,
                        event_id=outbox.event_id,
                        writeback_id=writeback_id,
                        operation_id=operation_id,
                    )
                    if replay_status is not None:
                        return replay_status

                if latest is WritebackStatus.UNKNOWN and delivery is OutboxDeliveryStatus.DELIVERED:
                    raise WritebackConflictError(
                        "UNKNOWN writeback must be verified before retry",
                        details={"writeback_id": writeback_id, "status": latest.value},
                    )

                if delivery in {
                    OutboxDeliveryStatus.LEASED,
                    OutboxDeliveryStatus.WAITING_RETRY,
                }:
                    raise WritebackConflictError(
                        "outbox delivery in progress; operator retry not allowed",
                        details={
                            "writeback_id": writeback_id,
                            "delivery_status": delivery.value,
                        },
                    )

                if delivery is OutboxDeliveryStatus.READY:
                    result = WritebackStatus.PENDING
                    await self._record_operator_retry_audit(
                        session,
                        outbox,
                        operator=operator,
                        operation_id=operation_id,
                        reason=reason,
                        audit_reason="operator_retry:idempotent-ready",
                        from_delivery=delivery.value,
                        to_delivery=delivery.value,
                        result_status=result,
                    )
                    record_writeback_retry(adapter=self._adapter_label(outbox))
                else:
                    if not delivery_status_eligible_for_operator_retry_pause(delivery, latest):
                        raise WritebackConflictError(
                            "illegal outbox state for operator retry",
                            details={
                                "writeback_id": writeback_id,
                                "delivery_status": delivery.value,
                                "writeback_status": latest.value if latest else None,
                            },
                        )

                    paused_from = delivery.value
                    if delivery in {
                        OutboxDeliveryStatus.DEAD_LETTER,
                        OutboxDeliveryStatus.DELIVERED,
                    }:
                        validate_outbox_delivery_transition(
                            delivery,
                            OutboxDeliveryStatus.PAUSED,
                            operator_retry_pause=True,
                        )
                        outbox.delivery_status = OutboxDeliveryStatus.PAUSED.value
                        outbox.locked_by = None
                        outbox.locked_at = None
                        outbox.lease_expires_at = None
                        outbox.next_retry_at = None
                        outbox.updated_at = datetime.now(UTC)
                        session.add(
                            orm.EventAuditLog(
                                event_id=outbox.event_id,
                                from_status=paused_from,
                                to_status=OutboxDeliveryStatus.PAUSED.value,
                                operator=operator,
                                reason=self._operator_retry_pause_reason(reason),
                            )
                        )
                        delivery = OutboxDeliveryStatus.PAUSED

                    decision = await self._evaluate_operator_retry_lookup(session, outbox)
                    if decision.action is _OperatorRetryAction.RECONCILE_TERMINAL:
                        assert decision.target_status is not None
                        assert decision.receipt is not None
                        validate_outbox_delivery_transition(
                            OutboxDeliveryStatus.PAUSED,
                            OutboxDeliveryStatus.DELIVERED,
                            lookup_confirmed_submission=True,
                        )
                        await self._append_receipt(session, outbox, receipt=decision.receipt)
                        outbox.latest_writeback_status = decision.target_status.value
                        outbox.delivery_status = OutboxDeliveryStatus.DELIVERED.value
                        outbox.delivered_at = outbox.delivered_at or datetime.now(UTC)
                        outbox.updated_at = datetime.now(UTC)
                        action = await session.get(
                            orm.Action, outbox.action_id, with_for_update=True
                        )
                        _mirror_writeback_status_to_action(action, decision.target_status.value)
                        await self._record_operator_retry_audit(
                            session,
                            outbox,
                            operator=operator,
                            operation_id=operation_id,
                            reason=reason,
                            audit_reason=(
                                f"operator_retry:reconcile:{decision.target_status.value}"
                            ),
                            from_delivery=OutboxDeliveryStatus.PAUSED.value,
                            to_delivery=OutboxDeliveryStatus.DELIVERED.value,
                            result_status=decision.target_status,
                        )
                        record_writeback(
                            status=decision.target_status.value,
                            adapter=self._adapter_label(outbox),
                        )
                        result = decision.target_status
                        sync_event_id = outbox.event_id
                    elif decision.action is _OperatorRetryAction.BLOCKED:
                        # Commit PAUSED gate + audit, then raise 409 outside the txn.
                        # Do not attach operation_id — a blocked attempt must not replay
                        # as a successful WritebackStatus response.
                        await self._record_operator_retry_audit(
                            session,
                            outbox,
                            operator=operator,
                            operation_id=None,
                            reason=reason,
                            audit_reason=(f"operator_retry:blocked:{decision.reason or 'lookup'}"),
                            from_delivery=OutboxDeliveryStatus.PAUSED.value,
                            to_delivery=OutboxDeliveryStatus.PAUSED.value,
                            result_status=latest or WritebackStatus.FAILED,
                        )
                        blocked_error = WritebackConflictError(
                            decision.reason or "operator retry blocked after lookup",
                            details={
                                "writeback_id": writeback_id,
                                "delivery_status": OutboxDeliveryStatus.PAUSED.value,
                            },
                        )
                        result = latest or WritebackStatus.FAILED
                    else:
                        current_writeback = latest or WritebackStatus.FAILED
                        target_writeback = WritebackStatus.PENDING
                        validate_writeback_status_transition(
                            current_writeback,
                            target_writeback,
                            lookup_never_accepted=decision.lookup_never_accepted,
                            adapter_allows_safe_retry=decision.adapter_allows_safe_retry,
                        )
                        validate_outbox_delivery_transition(
                            OutboxDeliveryStatus.PAUSED,
                            OutboxDeliveryStatus.READY,
                        )
                        outbox.delivery_status = OutboxDeliveryStatus.READY.value
                        outbox.latest_writeback_status = target_writeback.value
                        outbox.attempt = 0
                        outbox.locked_by = None
                        outbox.locked_at = None
                        outbox.lease_expires_at = None
                        outbox.next_retry_at = None
                        outbox.updated_at = datetime.now(UTC)
                        action = await session.get(
                            orm.Action, outbox.action_id, with_for_update=True
                        )
                        _mirror_writeback_status_to_action(action, target_writeback.value)
                        await self._record_operator_retry_audit(
                            session,
                            outbox,
                            operator=operator,
                            operation_id=operation_id,
                            reason=reason,
                            audit_reason="operator_retry:re-enqueued",
                            from_delivery=OutboxDeliveryStatus.PAUSED.value,
                            to_delivery=OutboxDeliveryStatus.READY.value,
                            result_status=target_writeback,
                        )
                        record_writeback_retry(adapter=self._adapter_label(outbox))
                        result = target_writeback

        if blocked_error is not None:
            raise blocked_error
        if sync_event_id is not None:
            await self._sync_writeback_summary(sync_event_id)
            await self._maybe_resume(sync_event_id)
        return result

    async def lookup_writeback_status(self, writeback_id: str) -> WritebackStatus | None:
        """Look up writeback status, preferring provider query when declared.

        Used by WritebackRecoveryHandler (ISSUE-062) when a writeback is in
        UNKNOWN status. When the adapter declares ``supports_status_query`` or
        ``supports_lookup_by_idempotency``, queries the provider inside a
        ``disposition.query_status`` span (ISSUE-092); otherwise returns the
        cached outbox status only (no span).
        """
        async with self._session_factory() as session:
            outbox = await session.scalar(
                select(orm.DispositionOutbox).where(
                    orm.DispositionOutbox.writeback_id == writeback_id
                )
            )
            if outbox is None:
                return None

            adapter = self._resolve_adapter(outbox)
            caps = adapter.capabilities()
            if caps.supports_status_query or caps.supports_lookup_by_idempotency:
                command = DispositionCommand.model_validate(outbox.command_payload)
                latest_receipt = await session.scalar(
                    select(orm.DispositionReceipt)
                    .where(orm.DispositionReceipt.writeback_id == writeback_id)
                    .order_by(orm.DispositionReceipt.sequence.desc())
                    .limit(1)
                )
                provider_job_id = (
                    latest_receipt.provider_job_id if latest_receipt is not None else None
                )
                with disposition_span(
                    "disposition.query_status",
                    event_id=outbox.event_id,
                    action_id=outbox.action_id,
                    disposition_id=outbox.disposition_id,
                    writeback_id=outbox.writeback_id,
                ):
                    receipt: DispositionReceipt | None = None
                    if caps.supports_lookup_by_idempotency:
                        receipt = await adapter.lookup_submission(
                            command.idempotency_key,
                            command.source_locator,
                        )
                    if receipt is None and caps.supports_status_query and provider_job_id:
                        receipt = await adapter.get_status(provider_job_id)
                if receipt is not None:
                    return receipt.status

            if not outbox.latest_writeback_status:
                return None
            try:
                return WritebackStatus(outbox.latest_writeback_status)
            except ValueError:
                logger.warning(
                    "invalid writeback_status in outbox %s: %s",
                    writeback_id,
                    outbox.latest_writeback_status,
                )
                return WritebackStatus.UNKNOWN

    async def update_writeback_status_from_lookup(
        self, writeback_id: str, status: WritebackStatus
    ) -> None:
        """Update outbox writeback status from a provider-side lookup (ISSUE-062).

        This bypasses the :meth:`resolve_writeback` validation gate because
        the status comes from a provider-side query, not a human adjudication.
        Only call this when the provider has confirmed the actual writeback
        status via :meth:`lookup_writeback_status`.

        Should-Fix #1: the previous implementation called ``resolve_writeback``
        with ``resolution="status_queried:..."``, which was always rejected by
        the validation gate (only ``manual_confirmed`` / ``mark_failed`` /
        ``abandon`` are accepted).  This method writes the resolved status
        directly without the adjudication gate.
        """
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.writeback_id == writeback_id)
                    .with_for_update()
                )
                if outbox is None:
                    logger.warning(
                        "update_writeback_status_from_lookup: outbox not found for writeback_id=%s",
                        writeback_id,
                    )
                    return
                # ISSUE-062 Blocker #1 fix: validate the state transition
                # before writing the provider-resolved status.  The lookup
                # result is accepted as evidence_adjudication because it comes
                # from a provider-side query (not a fallible local guess).
                current_status = (
                    WritebackStatus(outbox.latest_writeback_status)
                    if outbox.latest_writeback_status
                    else WritebackStatus.PENDING
                )
                validate_writeback_status_transition(
                    current_status,
                    status,
                    evidence_adjudication=True,
                )
                outbox.latest_writeback_status = status.value
                outbox.updated_at = datetime.now(UTC)
                # Fence undelivered outboxes when provider lookup proves terminal success
                # so a concurrent operator-retry READY claim cannot re-egress (ISSUE-274).
                if is_operator_retry_terminal_success(status):
                    delivery = OutboxDeliveryStatus(outbox.delivery_status)
                    if delivery in {
                        OutboxDeliveryStatus.READY,
                        OutboxDeliveryStatus.PAUSED,
                        OutboxDeliveryStatus.WAITING_RETRY,
                    }:
                        validate_outbox_delivery_transition(
                            delivery,
                            OutboxDeliveryStatus.DELIVERED,
                            lookup_confirmed_submission=True,
                        )
                        outbox.delivery_status = OutboxDeliveryStatus.DELIVERED.value
                        outbox.delivered_at = outbox.delivered_at or datetime.now(UTC)
                        outbox.locked_by = None
                        outbox.locked_at = None
                        outbox.lease_expires_at = None
                        outbox.next_retry_at = None
                    elif delivery is OutboxDeliveryStatus.LEASED:
                        validate_outbox_delivery_transition(
                            delivery,
                            OutboxDeliveryStatus.DELIVERED,
                        )
                        outbox.delivery_status = OutboxDeliveryStatus.DELIVERED.value
                        outbox.delivered_at = outbox.delivered_at or datetime.now(UTC)
                        outbox.locked_by = None
                        outbox.locked_at = None
                        outbox.lease_expires_at = None
                        outbox.next_retry_at = None
                action = await session.get(orm.Action, outbox.action_id, with_for_update=True)
                _mirror_writeback_status_to_action(action, status.value)
                event_id, disposition_id = outbox.event_id, outbox.disposition_id
                adapter_label = self._adapter_label(outbox)
        record_writeback(status=status.value, adapter=adapter_label)
        await self._sync_writeback_summary(event_id)
        await self._maybe_resume(event_id)
        if self._bus is not None:
            await self._bus.publish_event(
                event_id,
                "writeback_updated",
                writeback_payload(disposition_id, writeback_id, status),
            )

    async def resolve_writeback(
        self,
        writeback_id: str,
        resolution: str,
        *,
        principal: str,
        comment: str,
        evidence_ref: str | None = None,
        operation_id: str | None = None,
    ) -> WritebackStatus:
        if resolution not in {"manual_confirmed", "mark_failed", "abandon"}:
            raise ValidationError(
                "unsupported writeback resolution",
                details={"resolution": resolution},
            )
        if resolution == "manual_confirmed" and not evidence_ref:
            raise ValidationError(
                "manual_confirmed requires evidence_ref",
                details={"writeback_id": writeback_id},
            )
        target = (
            WritebackStatus.CONFIRMED
            if resolution == "manual_confirmed"
            else WritebackStatus.FAILED
        )
        should_dispatch = False
        fallthrough_resume = False
        already_terminal = False
        resume_intent_id: str | None = None
        event_id = ""
        adapter_label = "unknown"
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.writeback_id == writeback_id)
                    .with_for_update()
                )
                if outbox is None:
                    raise EventNotFoundError(
                        f"writeback not found: {writeback_id}",
                        details={"writeback_id": writeback_id},
                    )
                current_status = WritebackStatus(
                    outbox.latest_writeback_status or WritebackStatus.UNKNOWN.value
                )
                event_id, disposition_id = outbox.event_id, outbox.disposition_id
                adapter_label = self._adapter_label(outbox)
                # Idempotency guard (ISSUE-064): If the outbox already
                # reached the target terminal status (e.g. CONFIRMED from
                # synchronous delivery in activate_and_submit), the
                # transition is a no-op.  CONFIRMED → CONFIRMED is NOT
                # in the transition matrix because CONFIRMED is terminal;
                # we short-circuit here to keep the resolve call safe.
                # ISSUE-277: still re-dispatch durable resume intents that
                # were committed before a process kill.
                if current_status is target:
                    already_terminal = True
                else:
                    validate_writeback_status_transition(
                        current_status,
                        target,
                        evidence_adjudication=True,
                    )
                    await self._append_receipt(
                        session,
                        outbox,
                        status=target,
                        confirmation_evidence=(
                            ConfirmationEvidence.MANUAL_CONFIRMED
                            if target is WritebackStatus.CONFIRMED
                            else None
                        ),
                        provider_message=comment,
                    )
                    outbox.latest_writeback_status = target.value
                    outbox.delivery_status = OutboxDeliveryStatus.DELIVERED.value
                    action = await session.get(orm.Action, outbox.action_id, with_for_update=True)
                    _mirror_writeback_status_to_action(action, target.value)
                    if self._manual_resolution is not None:
                        from app.core.errors import IdempotencyKeyReuseError
                        from app.services.manual_resolution_service import (
                            RESOLUTION_SOURCE_WRITEBACK_MANUAL,
                            SUBJECT_KIND_WRITEBACK,
                        )

                        try:
                            create_resume = (
                                self._manual_resolution.create_or_replay_resume_intent_in_session
                            )
                            resume_intent = await create_resume(
                                session,
                                event_id,
                                resolution_source=RESOLUTION_SOURCE_WRITEBACK_MANUAL,
                                subject_kind=SUBJECT_KIND_WRITEBACK,
                                subject_id=writeback_id,
                                resolution=resolution,
                                principal=principal,
                                comment=comment,
                                evidence_ref=evidence_ref,
                                operation_id=operation_id,
                            )
                            should_dispatch = True
                            resume_intent_id = resume_intent.intent_id
                        except IdempotencyKeyReuseError:
                            raise
                        except ValidationError:
                            # Non-manual holds fall through to classic _maybe_resume.
                            fallthrough_resume = True
                            logger.info(
                                "resolve_writeback did not enqueue manual resume "
                                "intent writeback=%s",
                                writeback_id,
                                exc_info=True,
                            )
                    else:
                        fallthrough_resume = True
        if already_terminal:
            if self._manual_resolution is not None:
                from app.core.errors import IdempotencyKeyReuseError
                from app.services.manual_resolution_service import (
                    RESOLUTION_SOURCE_WRITEBACK_MANUAL,
                    SUBJECT_KIND_WRITEBACK,
                )

                try:
                    resume_intent = await self._manual_resolution.create_or_replay_resume_intent(
                        event_id,
                        resolution_source=RESOLUTION_SOURCE_WRITEBACK_MANUAL,
                        subject_kind=SUBJECT_KIND_WRITEBACK,
                        subject_id=writeback_id,
                        resolution=resolution,
                        principal=principal,
                        comment=comment,
                        evidence_ref=evidence_ref,
                        operation_id=operation_id,
                    )
                    self._manual_resolution.schedule_dispatch(
                        event_id=event_id,
                        intent_id=resume_intent.intent_id,
                        trigger="resolve_writeback",
                    )
                except IdempotencyKeyReuseError:
                    raise
                except ValidationError:
                    if await self._manual_resolution.has_schedulable_intent(event_id):
                        self._manual_resolution.schedule_dispatch(
                            event_id=event_id,
                            trigger="resolve_writeback_validation",
                        )
            if self._bus is not None:
                await self._bus.publish_event(
                    event_id,
                    "writeback_updated",
                    writeback_payload(disposition_id, writeback_id, target),
                )
            return target
        record_writeback(status=target.value, adapter=adapter_label)
        await self._sync_writeback_summary(event_id)
        if should_dispatch and self._manual_resolution is not None:
            self._manual_resolution.schedule_dispatch(
                event_id=event_id,
                intent_id=resume_intent_id,
                trigger="resolve_writeback",
            )
        elif fallthrough_resume:
            await self._maybe_resume(event_id)
        if self._bus is not None:
            await self._bus.publish_event(
                event_id,
                "writeback_updated",
                writeback_payload(disposition_id, writeback_id, target),
            )
        return target

    @staticmethod
    def _operator_retry_pause_reason(reason: str | None) -> str:
        detail = (reason or "operator-initiated").strip()
        return f"operator_retry:pause:{detail}"

    async def _find_operator_retry_replay(
        self,
        session: AsyncSession,
        *,
        event_id: str,
        writeback_id: str,
        operation_id: str,
    ) -> WritebackStatus | None:
        prefix = f"{_OPERATOR_RETRY_REPLAY_PREFIX}:{writeback_id}:{operation_id}:"
        row = await session.scalar(
            select(orm.EventAuditLog.to_status)
            .where(
                orm.EventAuditLog.event_id == event_id,
                orm.EventAuditLog.reason.like(f"{prefix}%"),
            )
            .order_by(orm.EventAuditLog.id.desc())
            .limit(1)
        )
        if row is None:
            return None
        try:
            return WritebackStatus(row)
        except ValueError:
            logger.warning(
                "invalid operator retry replay status event=%s writeback=%s op=%s status=%s",
                event_id,
                writeback_id,
                operation_id,
                row,
            )
            return None

    async def _record_operator_retry_audit(
        self,
        session: AsyncSession,
        outbox: orm.DispositionOutbox,
        *,
        operator: str,
        operation_id: str | None,
        reason: str | None,
        audit_reason: str,
        from_delivery: str,
        to_delivery: str,
        result_status: WritebackStatus,
    ) -> None:
        note = (reason or "").strip()
        if operation_id is not None:
            replay_reason = (
                f"{_OPERATOR_RETRY_REPLAY_PREFIX}:{outbox.writeback_id}:"
                f"{operation_id}:{result_status.value}"
            )
            if note:
                replay_reason = f"{replay_reason}|note:{note}"
        else:
            replay_reason = audit_reason
            if note and note not in replay_reason:
                replay_reason = f"{replay_reason}|note:{note}"
        session.add(
            orm.EventAuditLog(
                event_id=outbox.event_id,
                from_status=from_delivery,
                to_status=result_status.value,
                operator=operator,
                reason=replay_reason,
            )
        )
        _ = to_delivery

    async def _evaluate_operator_retry_lookup(
        self,
        session: AsyncSession,
        outbox: orm.DispositionOutbox,
    ) -> _OperatorRetryDecision:
        adapter = self._resolve_adapter(outbox)
        caps = adapter.capabilities()
        safe_retry = adapter.allows_safe_retry()
        if not (caps.supports_lookup_by_idempotency or caps.supports_status_query):
            return _OperatorRetryDecision(
                action=_OperatorRetryAction.BLOCKED,
                reason="lookup capability unavailable; cannot prove safe retry",
            )

        if is_deterministic_adapter_rejection_code(getattr(outbox, "last_error_code", None)):
            return _OperatorRetryDecision(
                action=_OperatorRetryAction.BLOCKED,
                reason=(
                    "deterministic adapter rejection is not safely retryable; "
                    f"error_code={outbox.last_error_code}"
                ),
            )

        command = DispositionCommand.model_validate(outbox.command_payload)
        receipt: DispositionReceipt | None = None
        lookup_degraded = False
        idempotency_lookup_done = False
        try:
            if caps.supports_lookup_by_idempotency:
                receipt = await adapter.lookup_submission(
                    command.idempotency_key,
                    command.source_locator,
                )
                idempotency_lookup_done = True
            if receipt is None and caps.supports_status_query:
                latest_receipt = await session.scalar(
                    select(orm.DispositionReceipt)
                    .where(orm.DispositionReceipt.writeback_id == outbox.writeback_id)
                    .order_by(orm.DispositionReceipt.sequence.desc())
                    .limit(1)
                )
                provider_job_id = (
                    latest_receipt.provider_job_id if latest_receipt is not None else None
                )
                if provider_job_id:
                    receipt = await adapter.get_status(provider_job_id)
        except Exception as exc:
            logger.warning(
                "operator retry lookup degraded writeback=%s: %s",
                outbox.writeback_id,
                type(exc).__name__,
            )
            lookup_degraded = True

        if lookup_degraded:
            return _OperatorRetryDecision(
                action=_OperatorRetryAction.BLOCKED,
                reason="lookup degraded; outbox remains PAUSED",
            )

        if receipt is not None:
            if is_operator_retry_terminal_success(receipt.status):
                return _OperatorRetryDecision(
                    action=_OperatorRetryAction.RECONCILE_TERMINAL,
                    target_status=receipt.status,
                    receipt=receipt,
                )
            if receipt.status is WritebackStatus.UNKNOWN:
                return _OperatorRetryDecision(
                    action=_OperatorRetryAction.BLOCKED,
                    reason="lookup still UNKNOWN; manual adjudication required",
                )
            if receipt.status in {WritebackStatus.FAILED, WritebackStatus.PARTIAL}:
                if safe_retry:
                    return _OperatorRetryDecision(
                        action=_OperatorRetryAction.RE_ENQUEUE,
                        adapter_allows_safe_retry=True,
                    )
                return _OperatorRetryDecision(
                    action=_OperatorRetryAction.BLOCKED,
                    reason="adapter does not allow safe retry after failed lookup",
                )
            return _OperatorRetryDecision(
                action=_OperatorRetryAction.BLOCKED,
                reason=f"lookup returned non-retryable status {receipt.status.value}",
            )

        # Never-accepted only when idempotency lookup authoritatively returned None.
        if idempotency_lookup_done:
            if safe_retry:
                return _OperatorRetryDecision(
                    action=_OperatorRetryAction.RE_ENQUEUE,
                    lookup_never_accepted=True,
                    adapter_allows_safe_retry=True,
                )
            return _OperatorRetryDecision(
                action=_OperatorRetryAction.BLOCKED,
                reason="lookup proves never-accepted but adapter lacks safe-retry",
            )
        return _OperatorRetryDecision(
            action=_OperatorRetryAction.BLOCKED,
            reason="cannot prove never-accepted without idempotency lookup",
        )

    async def reconcile_paused_outboxes(self, *, limit: int = 10) -> int:
        """Lookup-first reconciliation with per-row fencing (ISSUE-260)."""
        reconciled = 0
        claims = await self._claim_paused_outboxes(limit=limit)
        for claim in claims:
            outcome = await self._lookup_paused_outbox(claim)
            try:
                applied, event_id, status = await self._apply_paused_lookup_outcome(
                    claim,
                    outcome,
                )
            except Exception as exc:
                logger.warning(
                    "paused outbox reconcile apply failed outbox=%s error=%s",
                    claim.outbox_id,
                    type(exc).__name__,
                    exc_info=True,
                )
                await self._release_paused_lookup_claim(
                    claim,
                    error_code="lookup_apply_failed",
                    detail=f"{type(exc).__name__}: {exc}",
                )
                await self._sync_writeback_summary(claim.event_id)
                await self._maybe_resume(claim.event_id)
                if self._bus is not None:
                    await self._bus.publish_event(
                        claim.event_id,
                        "writeback_updated",
                        writeback_payload(
                            claim.disposition_id, claim.writeback_id, WritebackStatus.UNKNOWN
                        ),
                    )
                continue
            if event_id is not None:
                await self._sync_writeback_summary(event_id)
                await self._maybe_resume(event_id)
                if status is not None and self._bus is not None:
                    await self._bus.publish_event(
                        event_id,
                        "writeback_updated",
                        writeback_payload(claim.disposition_id, claim.writeback_id, status),
                    )
            if applied:
                reconciled += 1
        return reconciled

    async def _claim_paused_outboxes(self, *, limit: int) -> list[_PausedLookupClaim]:
        """Acquire short-lived reconciliation leases without network I/O."""
        now = datetime.now(UTC)
        claims: list[_PausedLookupClaim] = []
        async with self._session_factory() as session:
            async with session.begin():
                rows = (
                    await session.scalars(
                        select(orm.DispositionOutbox)
                        .where(
                            orm.DispositionOutbox.delivery_status
                            == OutboxDeliveryStatus.PAUSED.value,
                            orm.DispositionOutbox.superseded_by_disposition_id.is_(None),
                            or_(
                                orm.DispositionOutbox.locked_by.is_(None),
                                orm.DispositionOutbox.lease_expires_at.is_(None),
                                orm.DispositionOutbox.lease_expires_at <= now,
                            ),
                        )
                        .order_by(orm.DispositionOutbox.updated_at.asc())
                        .limit(limit)
                        .with_for_update(skip_locked=True)
                    )
                ).all()
                for row in rows:
                    try:
                        command = DispositionCommand.model_validate(row.command_payload)
                        adapter = self._resolve_adapter(row)
                    except Exception as exc:
                        row.last_error_code = "lookup_claim_invalid"
                        row.last_error_detail = self._truncate_error_detail(
                            f"{type(exc).__name__}: {exc}"
                        )
                        row.updated_at = now
                        continue
                    latest_receipt = await session.scalar(
                        select(orm.DispositionReceipt)
                        .where(orm.DispositionReceipt.writeback_id == row.writeback_id)
                        .order_by(orm.DispositionReceipt.sequence.desc())
                        .limit(1)
                    )
                    token = f"{self._worker_id}:reconcile:{secrets.token_hex(8)}"
                    row.locked_by = token
                    row.locked_at = now
                    row.lease_expires_at = now + timedelta(seconds=_DEFAULT_LEASE_SECONDS)
                    row.updated_at = now
                    action = await session.get(orm.Action, row.action_id, with_for_update=True)
                    _mirror_writeback_status_to_action(action, WritebackStatus.UNKNOWN.value)
                    claims.append(
                        _PausedLookupClaim(
                            outbox_id=row.outbox_id,
                            token=token,
                            event_id=row.event_id,
                            action_id=row.action_id,
                            disposition_id=row.disposition_id,
                            writeback_id=row.writeback_id,
                            idempotency_key=row.idempotency_key,
                            command_payload_sha256=row.command_payload_sha256,
                            command=command,
                            adapter=adapter,
                            provider_job_id=(
                                latest_receipt.provider_job_id
                                if latest_receipt is not None
                                else None
                            ),
                        )
                    )
        return claims

    async def _lookup_paused_outbox(
        self,
        claim: _PausedLookupClaim,
    ) -> _PausedLookupOutcome:
        """Perform provider lookup outside any database transaction."""
        caps = claim.adapter.capabilities()
        if not (caps.supports_lookup_by_idempotency or caps.supports_status_query):
            return _PausedLookupOutcome(
                kind=_PausedLookupKind.DEGRADED,
                error_code="lookup_unsupported",
                detail="adapter lacks lookup/status capability; manual adjudication required",
            )
        try:
            with disposition_span(
                "disposition.lookup_reconcile",
                event_id=claim.event_id,
                action_id=claim.action_id,
                disposition_id=claim.disposition_id,
                writeback_id=claim.writeback_id,
            ):
                lookup_receipt: DispositionReceipt | None = None
                if caps.supports_lookup_by_idempotency:
                    lookup_receipt = await claim.adapter.lookup_submission(
                        claim.idempotency_key,
                        claim.command.source_locator,
                    )
                if lookup_receipt is None and caps.supports_status_query and claim.provider_job_id:
                    lookup_receipt = await claim.adapter.get_status(claim.provider_job_id)
        except Exception as exc:
            logger.warning(
                "paused outbox lookup degraded outbox=%s error=%s",
                claim.outbox_id,
                type(exc).__name__,
            )
            return _PausedLookupOutcome(
                kind=_PausedLookupKind.DEGRADED,
                error_code="lookup_degraded",
                detail=f"{type(exc).__name__}: {exc}",
            )
        if lookup_receipt is not None:
            return _PausedLookupOutcome(
                kind=_PausedLookupKind.FOUND,
                receipt=lookup_receipt,
            )
        if caps.supports_lookup_by_idempotency:
            return _PausedLookupOutcome(kind=_PausedLookupKind.NOT_FOUND)
        return _PausedLookupOutcome(
            kind=_PausedLookupKind.DEGRADED,
            error_code="lookup_inconclusive",
            detail="status query unavailable without a provider job id",
        )

    async def _apply_paused_lookup_outcome(
        self,
        claim: _PausedLookupClaim,
        outcome: _PausedLookupOutcome,
    ) -> tuple[bool, str | None, WritebackStatus | None]:
        """Apply a lookup result only if the reconciliation lease still matches."""
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.outbox_id == claim.outbox_id)
                    .with_for_update()
                )
                if outbox is None:
                    return False, None, None
                if (
                    OutboxDeliveryStatus(outbox.delivery_status) is not OutboxDeliveryStatus.PAUSED
                    or outbox.locked_by != claim.token
                    or outbox.superseded_by_disposition_id is not None
                    or outbox.idempotency_key != claim.idempotency_key
                    or outbox.command_payload_sha256 != claim.command_payload_sha256
                ):
                    return False, None, None

                outbox.locked_by = None
                outbox.locked_at = None
                outbox.lease_expires_at = None
                outbox.next_retry_at = None
                outbox.updated_at = now
                action = await session.get(orm.Action, outbox.action_id, with_for_update=True)

                if outcome.kind is _PausedLookupKind.DEGRADED:
                    outbox.latest_writeback_status = WritebackStatus.UNKNOWN.value
                    outbox.last_error_code = outcome.error_code or "lookup_degraded"
                    outbox.last_error_detail = self._truncate_error_detail(
                        outcome.detail or "lookup inconclusive; outbox remains paused"
                    )
                    _mirror_writeback_status_to_action(action, WritebackStatus.UNKNOWN.value)
                    return False, outbox.event_id, WritebackStatus.UNKNOWN

                if outcome.kind is _PausedLookupKind.NOT_FOUND:
                    if is_deterministic_adapter_rejection_code(
                        getattr(outbox, "last_error_code", None),
                    ):
                        rejection_code = outbox.last_error_code or "adapter_validation_error"
                        await self._apply_deterministic_rejection_terminal_state(
                            session,
                            outbox,
                            action,
                            now=now,
                            from_status=OutboxDeliveryStatus.PAUSED,
                            error_code=rejection_code,
                            error_detail=(
                                "pre-submit deterministic rejection; lookup retry blocked"
                            ),
                            adapter_label=claim.adapter.name,
                        )
                        return True, outbox.event_id, WritebackStatus.FAILED
                    if not claim.adapter.allows_safe_retry():
                        outbox.latest_writeback_status = WritebackStatus.UNKNOWN.value
                        outbox.last_error_code = "lookup_not_found"
                        outbox.last_error_detail = self._truncate_error_detail(
                            "lookup found no submission and adapter does not allow safe retry"
                        )
                        _mirror_writeback_status_to_action(action, WritebackStatus.UNKNOWN.value)
                        return False, outbox.event_id, WritebackStatus.UNKNOWN
                    current_status = (
                        WritebackStatus(outbox.latest_writeback_status)
                        if outbox.latest_writeback_status
                        else WritebackStatus.UNKNOWN
                    )
                    validate_writeback_status_transition(
                        current_status,
                        WritebackStatus.PENDING,
                        lookup_never_accepted=True,
                        adapter_allows_safe_retry=True,
                    )
                    outbox.latest_writeback_status = WritebackStatus.PENDING.value
                    outbox.last_error_code = "lookup_never_accepted"
                    outbox.last_error_detail = self._truncate_error_detail(
                        "lookup confirmed never-accepted; safe-retry re-enqueued"
                    )
                    validate_outbox_delivery_transition(
                        OutboxDeliveryStatus.PAUSED,
                        OutboxDeliveryStatus.READY,
                    )
                    outbox.delivery_status = OutboxDeliveryStatus.READY.value
                    _mirror_writeback_status_to_action(action, WritebackStatus.PENDING.value)
                    record_writeback_retry(adapter=claim.adapter.name)
                    return True, outbox.event_id, WritebackStatus.PENDING

                lookup_receipt = outcome.receipt
                assert lookup_receipt is not None
                if lookup_receipt.status is WritebackStatus.UNKNOWN:
                    outbox.latest_writeback_status = WritebackStatus.UNKNOWN.value
                    outbox.last_error_code = "lookup_unknown"
                    outbox.last_error_detail = self._truncate_error_detail(
                        "lookup inconclusive; outbox remains paused"
                    )
                    _mirror_writeback_status_to_action(action, WritebackStatus.UNKNOWN.value)
                    return False, outbox.event_id, WritebackStatus.UNKNOWN

                current_status = (
                    WritebackStatus(outbox.latest_writeback_status)
                    if outbox.latest_writeback_status
                    else WritebackStatus.UNKNOWN
                )
                validate_writeback_status_transition(
                    current_status,
                    lookup_receipt.status,
                    evidence_adjudication=True,
                )
                parsed_receipt = await self._append_receipt(
                    session,
                    outbox,
                    receipt=lookup_receipt,
                )
                outbox.latest_writeback_status = parsed_receipt.status.value
                validate_outbox_delivery_transition(
                    OutboxDeliveryStatus.PAUSED,
                    OutboxDeliveryStatus.DELIVERED,
                    lookup_confirmed_submission=True,
                )
                outbox.delivery_status = OutboxDeliveryStatus.DELIVERED.value
                outbox.delivered_at = now
                outbox.last_error_code = None
                outbox.last_error_detail = None
                _mirror_writeback_status_to_action(action, parsed_receipt.status.value)
                if action is not None:
                    await self._apply_receipt_execution_projection(
                        session,
                        action,
                        outbox,
                        claim.command,
                        parsed_receipt,
                        adapter_label=claim.adapter.name,
                    )
                record_writeback(
                    status=parsed_receipt.status.value,
                    adapter=claim.adapter.name,
                )
                return True, outbox.event_id, parsed_receipt.status

    async def _release_paused_lookup_claim(
        self,
        claim: _PausedLookupClaim,
        *,
        error_code: str,
        detail: str,
    ) -> None:
        """Release a failed reconciliation token without exposing the row to delivery."""
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.outbox_id == claim.outbox_id)
                    .with_for_update()
                )
                if (
                    outbox is None
                    or OutboxDeliveryStatus(outbox.delivery_status)
                    is not OutboxDeliveryStatus.PAUSED
                    or outbox.locked_by != claim.token
                ):
                    return
                outbox.locked_by = None
                outbox.locked_at = None
                outbox.lease_expires_at = None
                outbox.last_error_code = error_code
                outbox.last_error_detail = self._truncate_error_detail(detail)
                outbox.updated_at = datetime.now(UTC)
