"""Disposition outbox dispatcher and delivery outcome handling."""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.contracts import get_endpoint_disposition_port
from app.adapters.disposition.base import BaseDispositionAdapter
from app.adapters.registry import DispositionAdapterRegistry
from app.core.config import get_settings
from app.core.errors import AdapterNotFoundError, ValidationError
from app.core.event_bus import EventBus, writeback_payload
from app.core.guardrails import OutboundDispositionGuard
from app.core.metrics import record_writeback, record_writeback_dead_letter, record_writeback_retry
from app.core.telemetry import disposition_span
from app.db import models as orm
from app.models.disposition import (
    DispositionCommand,
    DispositionReceipt,
    EntityEffectCompletion,
)
from app.models.enums import (
    ActionStatus,
    ConfirmationEvidence,
    DispositionIntentKind,
    ExecutionJobStatus,
    ExecutionOwner,
    ExecutionSubstate,
    OutboxDeliveryStatus,
    WritebackStatus,
)
from app.models.execution import ActionExecutionJob
from app.models.workflow import (
    validate_action_status_transition,
    validate_job_status_transition,
    validate_outbox_delivery_transition,
)
from app.services.context_service import EventContextStore
from app.services.disposition.outbox_store import (
    _DELIVERY_APPROVAL_RECHECK_INTENTS,
    _ERROR_DETAIL_MAX_LEN,
    ResumeInvestigationHook,
    _action_still_approved_for_delivery,
    _latest_receipt_sequence,
    _mirror_writeback_status_to_action,
)
from app.services.disposition_command_factory import DispositionCommandFactory
from app.services.writeback_side_effect_fence import (
    WRITEBACK_FENCE_BLOCKED_ERROR_CODE,
    assert_writeback_side_effects_allowed,
)

logger = logging.getLogger(__name__)


async def _expire_undelivered_review(
    session: AsyncSession, row: orm.Action, outbox: orm.DispositionOutbox
) -> str | None:
    """调用方已锁定事件、出站行、任务和动作。仅取消尚未提交的本地任务。"""
    from app.services.action_mapper import action_from_orm
    from app.services.approval_engine import approval_evidence_issue, expire_approval

    if (
        row.execution_owner != ExecutionOwner.XDR_MANAGED.value
        or outbox.delivered_at is not None
        or outbox.latest_writeback_status not in {None, WritebackStatus.PENDING.value}
    ):
        return None
    approval = await get_endpoint_disposition_port().latest_approval(session, row)
    if approval is None:
        return None
    detail = approval.detail or {}
    is_draft = (
        detail.get("manual_draft") is not None
        or str(row.idempotency_key or "").startswith("draft-")
    )
    if (
        not detail.get("expired_at")
        and detail.get("approval_evidence") is None
        and not is_draft
    ):
        return None
    action = action_from_orm(row)
    issue = await approval_evidence_issue(session, action, approval)
    if not issue:
        return None
    if await _latest_receipt_sequence(session, outbox.writeback_id) is not None:
        return None
    now = datetime.now(UTC)
    expire_approval(approval, issue, now)
    row.writeback_block_reason = issue
    if action.status is ActionStatus.EXECUTING and row.execution_job_id:
        job = await session.get(orm.ActionExecutionJob, row.execution_job_id)
        if (
            job is not None
            and job.action_id == row.action_id
            and job.event_id == row.event_id
            and not job.provider_job_id
            and job.status in (ExecutionJobStatus.QUEUED.value, ExecutionJobStatus.RUNNING.value)
        ):
            validate_job_status_transition(
                ExecutionJobStatus(job.status), ExecutionJobStatus.CANCELLED
            )
            validate_action_status_transition(
                action.action_category, action.status, ActionStatus.FAILED
            )
            job.status = ExecutionJobStatus.CANCELLED.value
            job.provider_message = issue
            job.claimed_by = None
            job.lease_expires_at = None
            job.finished_at = job.updated_at = now
            row.status = ActionStatus.FAILED.value
            row.updated_at = now
    return issue


class OutboxDispatcherMixin:
    """Outbox delivery, retry/backoff, and deterministic rejection mixin."""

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
        async def _assert_active_head_for_delivery(
            self,
            session: AsyncSession,
            outbox: orm.DispositionOutbox,
            command: DispositionCommand,
        ) -> bool: ...
        def _block_superseded_outbox(
            self,
            outbox: orm.DispositionOutbox,
            *,
            now: datetime,
        ) -> OutboxDeliveryStatus: ...
        def _finalize_superseded_head(
            self,
            prior_head: orm.DispositionOutbox,
            *,
            superseded_by_disposition_id: str,
            now: datetime,
        ) -> None: ...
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
        @staticmethod
        async def _lock_action_after_execution_job(
            session: AsyncSession,
            action_id: str,
        ) -> orm.Action | None: ...
        async def reconcile_pending_entity_effects(self, *, limit: int = 10) -> int: ...
        async def _maybe_complete_entity_effect(
            self,
            action: orm.Action,
            command: DispositionCommand,
            receipt: DispositionReceipt,
            adapter: BaseDispositionAdapter,
        ) -> EntityEffectCompletion | None: ...
        async def _reconcile_entity_effect_for_outbox(self, outbox_id: str) -> bool: ...
        @staticmethod
        async def _publish_mock_job_projection(projection: ActionExecutionJob) -> None: ...

    async def process_ready_outboxes(self, *, limit: int = 10) -> int:
        from app.services.disposition.service import OutboxWorker

        delivered = await OutboxWorker(self).run_once(limit=limit)  # type: ignore[arg-type]
        await self.reconcile_pending_entity_effects(limit=limit)
        return delivered

    async def deliver_outbox(self, outbox_id: str) -> None:
        """Public entry point for synchronous outbox delivery (ISSUE-064).

        Exists so that EventDispositionService can trigger same-turn
        delivery without reaching into the private ``_deliver_outbox``.

        ISSUE-355: do not wrap this path in ``run_with_db_retry``.  Adapter
        ``submit`` runs inside the delivery transaction; retrying the whole
        method can double-submit after a post-submit deadlock.
        """
        await self._deliver_outbox(outbox_id)

    async def _deliver_outbox(self, outbox_id: str) -> None:
        command: DispositionCommand
        receipt: DispositionReceipt
        event_id: str
        reconcile_entity_effect = False
        receipt_job_projection: ActionExecutionJob | None = None
        probe_wakeup: tuple[str, str, str] | None = None
        async with self._session_factory() as session:
            async with session.begin():
                outbox_event_id = await session.scalar(
                    select(orm.DispositionOutbox.event_id).where(
                        orm.DispositionOutbox.outbox_id == outbox_id
                    )
                )
                if outbox_event_id is not None:
                    await session.get(
                        orm.SecurityEvent,
                        outbox_event_id,
                        with_for_update=True,
                    )
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.outbox_id == outbox_id)
                    .with_for_update()
                )
                if outbox is None:
                    return
                # ISSUE-273: superseded heads are non-deliverable from commit time.
                if outbox.superseded_by_disposition_id is not None:
                    self._block_superseded_outbox(
                        outbox,
                        now=datetime.now(UTC),
                    )
                    return
                delivery_status = OutboxDeliveryStatus(outbox.delivery_status)
                if delivery_status is OutboxDeliveryStatus.PAUSED:
                    logger.info(
                        "outbox delivery skipped: paused pending lookup outbox=%s",
                        outbox_id,
                    )
                    return
                if delivery_status not in {
                    OutboxDeliveryStatus.READY,
                    OutboxDeliveryStatus.LEASED,
                    OutboxDeliveryStatus.WAITING_RETRY,
                }:
                    return
                now = datetime.now(UTC)
                if delivery_status is OutboxDeliveryStatus.LEASED:
                    if outbox.locked_by != self._worker_id:
                        logger.warning(
                            "outbox delivery blocked: lease owner mismatch outbox=%s "
                            "locked_by=%s worker=%s",
                            outbox_id,
                            outbox.locked_by,
                            self._worker_id,
                        )
                        return
                    if outbox.lease_expires_at is None or outbox.lease_expires_at <= now:
                        self._release_leased_outbox_after_lease_expiry(outbox, now=now)
                        return
                # ISSUE-235: lock event, then job, then action for deadlock-free
                # delivery-time approval re-check.
                from app.services.approval_engine import lock_review_event

                await lock_review_event(session, outbox.action_id)
                execution_job_id = await session.scalar(
                    select(orm.Action.execution_job_id).where(
                        orm.Action.action_id == outbox.action_id
                    )
                )
                if execution_job_id:
                    await session.get(
                        orm.ActionExecutionJob,
                        execution_job_id,
                        with_for_update=True,
                    )
                action_row = await session.get(
                    orm.Action,
                    outbox.action_id,
                    with_for_update=True,
                )
                if action_row is None:
                    logger.warning(
                        "outbox delivery blocked: action row missing outbox=%s action_id=%s",
                        outbox_id,
                        outbox.action_id,
                    )
                    self._block_outbox_for_writeback_fence(
                        outbox,
                        now=datetime.now(UTC),
                        error_detail=(
                            f"action row not found for writeback fence: {outbox.action_id}"
                        ),
                    )
                    return
                raw_execution_owner = action_row.execution_owner
                if raw_execution_owner is None:
                    logger.warning(
                        "outbox delivery blocked: missing execution_owner outbox=%s action_id=%s",
                        outbox_id,
                        outbox.action_id,
                    )
                    self._block_outbox_for_writeback_fence(
                        outbox,
                        now=datetime.now(UTC),
                        error_detail=(
                            "action missing execution_owner for writeback fence: "
                            f"{outbox.action_id}"
                        ),
                    )
                    return
                execution_owner = ExecutionOwner(raw_execution_owner)
                try:
                    assert_writeback_side_effects_allowed(
                        action_id=outbox.action_id,
                        execution_owner=execution_owner,
                    )
                except ValidationError as exc:
                    self._block_outbox_for_writeback_fence(
                        outbox,
                        now=datetime.now(UTC),
                        error_detail=str(exc),
                    )
                    return
                command = DispositionCommand.model_validate(outbox.command_payload)
                if not await self._assert_active_head_for_delivery(session, outbox, command):
                    self._block_superseded_outbox(
                        outbox,
                        now=datetime.now(UTC),
                    )
                    return
                current_delivery = OutboxDeliveryStatus(outbox.delivery_status)
                if (
                    current_delivery is OutboxDeliveryStatus.LEASED
                    and outbox.locked_by is not None
                    and outbox.locked_by != self._worker_id
                ):
                    logger.warning(
                        "outbox delivery skipped: lease owned by another worker "
                        "outbox=%s locked_by=%s worker=%s",
                        outbox_id,
                        outbox.locked_by,
                        self._worker_id,
                    )
                    return
                # ISSUE-235 / ISSUE-290 / ISSUE-307 (SUS-301): TOCTOU 纵深防御 —
                # deliver relies on the enqueue-time approved_action_ids snapshot
                # and does not re-derive it; an approval revoked between enqueue
                # and delivery would still go out.  Re-check side-effect intents
                # (entity-class, EXECUTION_RESULT_RECORD, COMPENSATION_RECORD,
                # terminal EVENT_STATUS_UPDATE) right before delivery: the bound
                # action must still be in the effective approved set
                # (APPROVED/EXECUTING/SUCCESS, not superseded).
                # Fail-closed → DEAD_LETTER, never delivered.
                if command.intent_kind in _DELIVERY_APPROVAL_RECHECK_INTENTS:
                    issue = await _expire_undelivered_review(session, action_row, outbox)
                    if issue:
                        self._block_outbox_for_writeback_fence(
                            outbox,
                            now=datetime.now(UTC),
                            error_detail=issue,
                        )
                        outbox.last_error_code = issue
                        return
                    if not _action_still_approved_for_delivery(action_row):
                        logger.warning(
                            "outbox delivery blocked: approval revoked before delivery "
                            "outbox=%s action_id=%s status=%s superseded_by=%s",
                            outbox_id,
                            outbox.action_id,
                            action_row.status,
                            action_row.superseded_by_revision,
                        )
                        self._block_outbox_for_writeback_fence(
                            outbox,
                            now=datetime.now(UTC),
                            error_detail=(
                                "approval revoked before delivery: "
                                f"action status={action_row.status}"
                            ),
                        )
                        return
                # ISSUE-224: enqueue validated against resolve_approved_action_ids;
                # delivery-time guard re-validates source_locator, message_code,
                # and analysis content but does not re-derive the approved list.
                # ISSUE-235/290 adds a separate action-row status/supersede
                # re-check for side-effect intents above.
                await self._guard.validate(
                    command,
                    {
                        "event_id": outbox.event_id,
                        "source_locator": command.source_locator,
                    },
                )
                adapter = self._resolve_adapter(outbox)
                adapter.validate_command(command)
                adapter_label = adapter.name
                existing_status = (
                    WritebackStatus(outbox.latest_writeback_status)
                    if outbox.latest_writeback_status
                    else None
                )
                if existing_status in {
                    WritebackStatus.ACCEPTED,
                    WritebackStatus.CONFIRMED,
                    WritebackStatus.FAILED,
                    WritebackStatus.CONFLICT,
                    WritebackStatus.UNKNOWN,
                }:
                    logger.info(
                        "outbox delivery skipped: writeback already %s outbox=%s",
                        existing_status.value if existing_status else None,
                        outbox_id,
                    )
                    return
                existing_receipt_id = await session.scalar(
                    select(orm.DispositionReceipt.writeback_id)
                    .where(orm.DispositionReceipt.writeback_id == outbox.writeback_id)
                    .limit(1)
                )
                if existing_receipt_id is not None:
                    logger.info(
                        "outbox delivery skipped: receipt already stored outbox=%s",
                        outbox_id,
                    )
                    return
                with disposition_span(
                    "disposition.submit",
                    event_id=outbox.event_id,
                    action_id=outbox.action_id,
                    disposition_id=outbox.disposition_id,
                    writeback_id=outbox.writeback_id,
                ):
                    if adapter.supports_outbox_staging():
                        receipt = adapter.stage_outbox(
                            outbox, command, dict(action_row.parameters or {})
                        )
                        if (
                            outbox.probe_dispatch_state == "queued"
                            and outbox.probe_device_id
                            and outbox.probe_command_id
                        ):
                            probe_wakeup = (
                                str(outbox.probe_device_id),
                                str(outbox.probe_command_id),
                                str(outbox.outbox_id),
                            )
                    else:
                        receipt = await adapter.submit(command)
                parsed_receipt = await self._append_receipt(session, outbox, receipt=receipt)
                receipt = parsed_receipt

                # B1 fix (ISSUE-064): For EVENT_STATUS_UPDATE intents,
                # perform readback confirmation to produce the P0
                # CONFIRMED+readback_verified receipt.  The submit
                # above produces ACCEPTED; the readback converts it to
                # CONFIRMED by verifying the provider-side state
                # transition actually occurred (provider truth).
                if (
                    command.intent_kind == DispositionIntentKind.EVENT_STATUS_UPDATE
                    and adapter.capabilities().supports_readback_confirmation
                ):
                    try:
                        with disposition_span(
                            "disposition.readback",
                            event_id=outbox.event_id,
                            action_id=outbox.action_id,
                            disposition_id=outbox.disposition_id,
                            writeback_id=outbox.writeback_id,
                        ):
                            confirmed = await adapter.confirm_readback(command)
                        if confirmed is not None:
                            receipt = await self._append_receipt(
                                session,
                                outbox,
                                receipt=confirmed,
                            )
                    except Exception as exc:
                        logger.warning(
                            "readback confirmation failed for %s; receipt stays at %s",
                            command.disposition_id,
                            receipt.status.value,
                        )
                        if self._bus is not None:
                            await self._bus.publish_event(
                                outbox.event_id,
                                "writeback_readback_failed",
                                {
                                    "disposition_id": command.disposition_id,
                                    "writeback_id": outbox.writeback_id,
                                    "receipt_status": receipt.status.value,
                                    "error_summary": f"{type(exc).__name__}: {exc}",
                                    "severity": "warn",
                                },
                            )

                outbox.latest_writeback_status = receipt.status.value
                if receipt.status is WritebackStatus.UNKNOWN:
                    self._pause_outbox_after_unknown_submission(
                        outbox,
                        now=datetime.now(UTC),
                        error_code="submission_unknown",
                        error_detail=(
                            "provider submission result unknown; lookup required before retry"
                        ),
                    )
                    event_id = outbox.event_id
                    writeback_id = outbox.writeback_id
                else:
                    outbox.delivery_status = OutboxDeliveryStatus.DELIVERED.value
                    outbox.delivered_at = datetime.now(UTC)
                    record_writeback(status=receipt.status.value, adapter=adapter_label)
                    event_id = outbox.event_id
                    writeback_id = outbox.writeback_id
                action = await session.get(orm.Action, outbox.action_id, with_for_update=True)
                if action is not None:
                    _mirror_writeback_status_to_action(action, receipt.status.value)
                    receipt_job_projection = await self._apply_receipt_execution_projection(
                        session,
                        action,
                        outbox,
                        command,
                        receipt,
                        adapter_label=adapter_label,
                    )
                    reconcile_entity_effect = (
                        command.intent_kind is DispositionIntentKind.ENTITY_ACTION_SUBMIT
                        and receipt.status is WritebackStatus.ACCEPTED
                        and adapter.capabilities().supports_entity_effect_readback
                    )
        if probe_wakeup is not None:
            redis_client = getattr(self._bus, "_redis", None) if self._bus is not None else None
            await get_endpoint_disposition_port().publish_outbox_wakeup(
                redis_client,
                device_id=probe_wakeup[0],
                command_id=probe_wakeup[1],
                outbox_id=probe_wakeup[2],
            )
        if receipt_job_projection is not None and receipt.simulated and not reconcile_entity_effect:
            await self._publish_mock_job_projection(receipt_job_projection)
        if reconcile_entity_effect:
            await self._reconcile_entity_effect_for_outbox(outbox_id)
        await self._sync_writeback_summary(event_id)
        await self._maybe_resume(event_id)
        if self._bus is not None:
            await self._bus.publish_event(
                event_id,
                "disposition_submitted",
                {
                    "disposition_id": command.disposition_id,
                    "intent_kind": command.intent_kind.name,
                },
            )
            await self._bus.publish_event(
                event_id,
                "writeback_updated",
                writeback_payload(command.disposition_id, writeback_id, receipt.status),
            )

    def _resolve_adapter(self, outbox: orm.DispositionOutbox) -> BaseDispositionAdapter:
        payload = outbox.command_payload or {}
        locator = payload.get("source_locator") or {}
        product = str(locator.get("source_product") or "mock_xdr")
        try:
            return self._adapters.get(product)
        except AdapterNotFoundError:
            names = self._adapters.list_names()
            if len(names) == 1:
                return self._adapters.get(names[0])
            raise

    async def _maybe_resume(self, event_id: str) -> None:
        async with self._session_factory() as session:
            substate_raw = await session.scalar(
                select(orm.EventContextJournal.value)
                .where(
                    orm.EventContextJournal.event_id == event_id,
                    orm.EventContextJournal.field_name == "execution_substate",
                )
                .order_by(orm.EventContextJournal.version.desc())
                .limit(1)
            )
        if isinstance(substate_raw, dict) and set(substate_raw) == {"_scalar"}:
            substate_raw = substate_raw["_scalar"]
        should_resume = substate_raw in {
            ExecutionSubstate.WAITING_WRITEBACK.value,
            ExecutionSubstate.WAITING_EXECUTION.value,
        }
        is_manual = substate_raw == ExecutionSubstate.MANUAL_RESOLUTION.value
        if is_manual and self._manual_resolution is not None:
            from app.services.manual_resolution_service import (
                RESOLUTION_SOURCE_WRITEBACK_AUTO,
                SUBJECT_KIND_EVENT,
            )

            try:
                resume_intent = await self._manual_resolution.create_or_replay_resume_intent(
                    event_id,
                    resolution_source=RESOLUTION_SOURCE_WRITEBACK_AUTO,
                    subject_kind=SUBJECT_KIND_EVENT,
                    subject_id=event_id,
                    resolution="writeback_progress",
                    principal="DispositionSyncService",
                )
                raw_intent_id = getattr(resume_intent, "intent_id", None)
                intent_id = raw_intent_id.strip() if isinstance(raw_intent_id, str) else ""
                if not intent_id:
                    raise AttributeError("resume intent missing intent_id")
                self._manual_resolution.schedule_dispatch(
                    event_id=event_id,
                    intent_id=intent_id,
                    trigger="writeback_progress",
                )
            except Exception:
                logger.warning(
                    "failed to enqueue durable graph resume intent event=%s",
                    event_id,
                    exc_info=True,
                )
            return
        if should_resume:
            try:
                await self._resume(event_id)
            except Exception as exc:
                from app.orchestration.graph_resume_observability import GraphResumeFailedError

                if isinstance(exc, GraphResumeFailedError):
                    logger.warning(
                        "resume_investigation hook failed event=%s error_type=%s",
                        event_id,
                        exc.error_type,
                    )
                    return
                logger.warning(
                    "resume_investigation hook failed event=%s",
                    event_id,
                    exc_info=True,
                )

    @staticmethod
    def _truncate_error_detail(detail: str) -> str:
        if len(detail) <= _ERROR_DETAIL_MAX_LEN:
            return detail
        return detail[: _ERROR_DETAIL_MAX_LEN - 3] + "..."

    @staticmethod
    def _outbox_retry_backoff_seconds(attempt: int) -> float:
        settings = get_settings()
        raw = settings.outbox_retry_backoff_seconds * attempt
        return min(raw, settings.outbox_retry_backoff_max_seconds)

    def _release_leased_outbox_after_failure(
        self,
        outbox: orm.DispositionOutbox,
        *,
        now: datetime,
        error_code: str,
        error_detail: str | None = None,
    ) -> OutboxDeliveryStatus:
        """Move a leased outbox to WAITING_RETRY (with backoff) or DEAD_LETTER."""
        current = OutboxDeliveryStatus(outbox.delivery_status)
        if current is not OutboxDeliveryStatus.LEASED:
            return current
        if outbox.lease_expires_at is None or outbox.lease_expires_at <= now:
            return self._release_leased_outbox_after_lease_expiry(outbox, now=now)

        settings = get_settings()
        attempt = int(outbox.attempt) + 1
        outbox.attempt = attempt
        outbox.last_error_code = error_code
        if error_detail is not None:
            outbox.last_error_detail = self._truncate_error_detail(error_detail)
        outbox.locked_by = None
        outbox.locked_at = None
        outbox.lease_expires_at = None
        outbox.updated_at = now

        if attempt >= settings.outbox_max_attempts:
            validate_outbox_delivery_transition(current, OutboxDeliveryStatus.DEAD_LETTER)
            outbox.delivery_status = OutboxDeliveryStatus.DEAD_LETTER.value
            outbox.next_retry_at = None
            record_writeback_dead_letter(
                adapter=self._adapter_label(outbox),
                error_code=error_code,
            )
            return OutboxDeliveryStatus.DEAD_LETTER

        validate_outbox_delivery_transition(
            current,
            OutboxDeliveryStatus.WAITING_RETRY,
            known_pre_egress_failure=True,
        )
        outbox.delivery_status = OutboxDeliveryStatus.WAITING_RETRY.value
        outbox.next_retry_at = now + timedelta(
            seconds=self._outbox_retry_backoff_seconds(attempt),
        )
        record_writeback_retry(adapter=self._adapter_label(outbox))
        return OutboxDeliveryStatus.WAITING_RETRY

    def _release_leased_outbox_after_lease_expiry(
        self,
        outbox: orm.DispositionOutbox,
        *,
        now: datetime,
    ) -> OutboxDeliveryStatus:
        """Pause an expired lease for lookup-first reconciliation (ISSUE-260).

        External submission may have succeeded before the worker crashed;
        never re-queue via WAITING_RETRY (two-hop bypass of PAUSED contract).
        """
        current = OutboxDeliveryStatus(outbox.delivery_status)
        if current is not OutboxDeliveryStatus.LEASED:
            return current

        outbox.last_error_code = "lease_expired"
        outbox.last_error_detail = self._truncate_error_detail(
            "idempotency_key_sha256="
            f"{hashlib.sha256(outbox.idempotency_key.encode()).hexdigest()}; "
            f"locked_by={outbox.locked_by}; attempt={outbox.attempt}"
        )
        outbox.locked_by = None
        outbox.locked_at = None
        outbox.lease_expires_at = None
        outbox.next_retry_at = None
        outbox.updated_at = now
        outbox.latest_writeback_status = WritebackStatus.UNKNOWN.value
        validate_outbox_delivery_transition(
            current,
            OutboxDeliveryStatus.PAUSED,
            lease_expired_resend=True,
        )
        outbox.delivery_status = OutboxDeliveryStatus.PAUSED.value
        return OutboxDeliveryStatus.PAUSED

    def _pause_outbox_after_unknown_submission(
        self,
        outbox: orm.DispositionOutbox,
        *,
        now: datetime,
        error_code: str,
        error_detail: str,
    ) -> OutboxDeliveryStatus:
        """Pause delivery when provider submission result is UNKNOWN."""
        current = OutboxDeliveryStatus(outbox.delivery_status)
        if current not in {
            OutboxDeliveryStatus.READY,
            OutboxDeliveryStatus.LEASED,
            OutboxDeliveryStatus.WAITING_RETRY,
        }:
            return current

        outbox.last_error_code = error_code
        outbox.last_error_detail = self._truncate_error_detail(error_detail)
        outbox.locked_by = None
        outbox.locked_at = None
        outbox.lease_expires_at = None
        outbox.next_retry_at = None
        outbox.updated_at = now
        validate_outbox_delivery_transition(current, OutboxDeliveryStatus.PAUSED)
        outbox.delivery_status = OutboxDeliveryStatus.PAUSED.value
        return OutboxDeliveryStatus.PAUSED

    def _release_leased_outbox_to_dead_letter(
        self,
        outbox: orm.DispositionOutbox,
        *,
        now: datetime,
        error_code: str,
        error_detail: str | None = None,
    ) -> OutboxDeliveryStatus:
        """Terminal outbox state for non-retryable delivery failures (e.g. guardrail)."""
        current = OutboxDeliveryStatus(outbox.delivery_status)
        if current is not OutboxDeliveryStatus.LEASED:
            return current

        outbox.last_error_code = error_code
        if error_detail is not None:
            outbox.last_error_detail = self._truncate_error_detail(error_detail)
        outbox.locked_by = None
        outbox.locked_at = None
        outbox.lease_expires_at = None
        outbox.updated_at = now
        validate_outbox_delivery_transition(current, OutboxDeliveryStatus.DEAD_LETTER)
        outbox.delivery_status = OutboxDeliveryStatus.DEAD_LETTER.value
        outbox.next_retry_at = None
        record_writeback_dead_letter(
            adapter=self._adapter_label(outbox),
            error_code=error_code,
        )
        return OutboxDeliveryStatus.DEAD_LETTER

    def _block_outbox_for_writeback_fence(
        self,
        outbox: orm.DispositionOutbox,
        *,
        now: datetime,
        error_detail: str,
    ) -> OutboxDeliveryStatus:
        """Fail-closed delivery block when live/XDR writeback fences are closed (ISSUE-222)."""
        current = OutboxDeliveryStatus(outbox.delivery_status)
        if current is OutboxDeliveryStatus.LEASED:
            return self._release_leased_outbox_to_dead_letter(
                outbox,
                now=now,
                error_code=WRITEBACK_FENCE_BLOCKED_ERROR_CODE,
                error_detail=error_detail,
            )

        outbox.last_error_code = WRITEBACK_FENCE_BLOCKED_ERROR_CODE
        outbox.last_error_detail = self._truncate_error_detail(error_detail)
        outbox.updated_at = now
        outbox.next_retry_at = None
        validate_outbox_delivery_transition(current, OutboxDeliveryStatus.DEAD_LETTER)
        outbox.delivery_status = OutboxDeliveryStatus.DEAD_LETTER.value
        record_writeback_dead_letter(
            adapter=self._adapter_label(outbox),
            error_code=WRITEBACK_FENCE_BLOCKED_ERROR_CODE,
        )
        return OutboxDeliveryStatus.DEAD_LETTER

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
    ) -> DispositionReceipt:
        """Shared DEAD_LETTER terminalization for definitive adapter rejections (ISSUE-300)."""
        detail = self._truncate_error_detail(error_detail)
        outbox.last_error_code = error_code
        outbox.last_error_detail = detail
        outbox.latest_writeback_status = WritebackStatus.FAILED.value
        outbox.locked_by = None
        outbox.locked_at = None
        outbox.lease_expires_at = None
        outbox.next_retry_at = None
        outbox.updated_at = now
        validate_outbox_delivery_transition(from_status, OutboxDeliveryStatus.DEAD_LETTER)
        outbox.delivery_status = OutboxDeliveryStatus.DEAD_LETTER.value
        receipt = await self._append_receipt(
            session,
            outbox,
            status=WritebackStatus.FAILED,
            provider_message=detail,
        )
        _mirror_writeback_status_to_action(action, WritebackStatus.FAILED.value)
        if action is not None:
            await self._apply_action_terminal_from_receipt(
                session,
                action,
                receipt,
                adapter_label=adapter_label,
            )
            command = DispositionCommand.model_validate(outbox.command_payload)
            await self._persist_execution_job_from_receipt(
                session,
                action,
                receipt,
                command=command,
                outbox=outbox,
            )
        record_writeback(status=WritebackStatus.FAILED.value, adapter=adapter_label)
        record_writeback_dead_letter(adapter=adapter_label, error_code=error_code)
        return receipt

    async def _mark_delivery_deterministic_rejection(
        self,
        outbox_id: str,
        *,
        error_code: str,
        error_detail: str,
    ) -> None:
        """Terminalize a definitive adapter rejection without PAUSED/lookup retry."""
        now = datetime.now(UTC)
        event_id: str | None = None
        writeback_id: str | None = None
        adapter_label = "unknown"
        detail = self._truncate_error_detail(error_detail)
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.outbox_id == outbox_id)
                    .with_for_update()
                )
                if outbox is None:
                    return
                current = OutboxDeliveryStatus(outbox.delivery_status)
                if current is not OutboxDeliveryStatus.LEASED:
                    return
                adapter_label = self._adapter_label(outbox)
                action = await self._lock_action_after_execution_job(
                    session,
                    outbox.action_id,
                )
                await self._apply_deterministic_rejection_terminal_state(
                    session,
                    outbox,
                    action,
                    now=now,
                    from_status=current,
                    error_code=error_code,
                    error_detail=detail,
                    adapter_label=adapter_label,
                )
                event_id = outbox.event_id
                disposition_id, writeback_id = outbox.disposition_id, outbox.writeback_id

        if event_id is None or writeback_id is None:
            return
        await self._sync_writeback_summary(event_id)
        await self._maybe_resume(event_id)
        if self._bus is not None:
            await self._bus.publish_event(
                event_id,
                "writeback_updated",
                writeback_payload(disposition_id, writeback_id, WritebackStatus.FAILED),
            )

    async def _mark_delivery_conflict(
        self,
        outbox_id: str,
        *,
        error_code: str,
        error_detail: str,
    ) -> None:
        """Persist a definitive provider conflict without ambiguous PAUSED recovery."""
        now = datetime.now(UTC)
        event_id: str | None = None
        writeback_id: str | None = None
        adapter_label = "unknown"
        detail = self._truncate_error_detail(error_detail)
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.outbox_id == outbox_id)
                    .with_for_update()
                )
                if outbox is None:
                    return
                current = OutboxDeliveryStatus(outbox.delivery_status)
                if current is not OutboxDeliveryStatus.LEASED:
                    return
                outbox.last_error_code = error_code
                outbox.last_error_detail = detail
                outbox.latest_writeback_status = WritebackStatus.CONFLICT.value
                outbox.locked_by = None
                outbox.locked_at = None
                outbox.lease_expires_at = None
                outbox.next_retry_at = None
                outbox.updated_at = now
                receipt = await self._append_receipt(
                    session,
                    outbox,
                    status=WritebackStatus.CONFLICT,
                    provider_message=detail,
                )
                validate_outbox_delivery_transition(
                    current,
                    OutboxDeliveryStatus.DELIVERED,
                )
                outbox.delivery_status = OutboxDeliveryStatus.DELIVERED.value
                outbox.delivered_at = now
                action = await self._lock_action_after_execution_job(
                    session,
                    outbox.action_id,
                )
                _mirror_writeback_status_to_action(action, WritebackStatus.CONFLICT.value)
                if action is not None:
                    await self._apply_action_terminal_from_receipt(
                        session,
                        action,
                        receipt,
                        adapter_label=self._adapter_label(outbox),
                    )
                    command = DispositionCommand.model_validate(outbox.command_payload)
                    await self._persist_execution_job_from_receipt(
                        session,
                        action,
                        receipt,
                        command=command,
                        outbox=outbox,
                    )
                event_id = outbox.event_id
                disposition_id, writeback_id = outbox.disposition_id, outbox.writeback_id
                adapter_label = self._adapter_label(outbox)

        if event_id is None or writeback_id is None:
            return
        record_writeback(status=WritebackStatus.CONFLICT.value, adapter=adapter_label)
        await self._sync_writeback_summary(event_id)
        await self._maybe_resume(event_id)
        if self._bus is not None:
            await self._bus.publish_event(
                event_id,
                "writeback_updated",
                writeback_payload(disposition_id, writeback_id, WritebackStatus.CONFLICT),
            )

    async def _mark_delivery_paused_unknown(
        self,
        outbox_id: str,
        *,
        error_code: str,
        error_detail: str,
    ) -> None:
        """Persist an ambiguous delivery outcome as UNKNOWN + PAUSED."""
        now = datetime.now(UTC)
        event_id: str | None = None
        writeback_id: str | None = None
        adapter_label = "unknown"
        detail = self._truncate_error_detail(error_detail)
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.outbox_id == outbox_id)
                    .with_for_update()
                )
                if outbox is None:
                    return
                current = OutboxDeliveryStatus(outbox.delivery_status)
                if current is not OutboxDeliveryStatus.LEASED:
                    return
                outbox.latest_writeback_status = WritebackStatus.UNKNOWN.value
                self._pause_outbox_after_unknown_submission(
                    outbox,
                    now=now,
                    error_code=error_code,
                    error_detail=detail,
                )
                await self._append_receipt(
                    session,
                    outbox,
                    status=WritebackStatus.UNKNOWN,
                    provider_message=detail,
                )
                action = await session.get(orm.Action, outbox.action_id, with_for_update=True)
                _mirror_writeback_status_to_action(action, WritebackStatus.UNKNOWN.value)
                event_id = outbox.event_id
                disposition_id, writeback_id = outbox.disposition_id, outbox.writeback_id
                adapter_label = self._adapter_label(outbox)

        if event_id is None or writeback_id is None:
            return
        record_writeback(status=WritebackStatus.UNKNOWN.value, adapter=adapter_label)
        await self._sync_writeback_summary(event_id)
        await self._maybe_resume(event_id)
        if self._bus is not None:
            await self._bus.publish_event(
                event_id,
                "writeback_updated",
                writeback_payload(disposition_id, writeback_id, WritebackStatus.UNKNOWN),
            )

    async def _mark_delivery_waiting_retry(
        self,
        outbox_id: str,
        *,
        error_code: str = "delivery_failed",
        error_detail: str | None = None,
    ) -> None:
        """Release a leased outbox back to the retry queue after a failed delivery attempt."""
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.outbox_id == outbox_id)
                    .with_for_update()
                )
                if outbox is None:
                    return
                self._release_leased_outbox_after_failure(
                    outbox,
                    now=now,
                    error_code=error_code,
                    error_detail=error_detail,
                )

    async def _mark_delivery_dead_letter(
        self,
        outbox_id: str,
        *,
        error_code: str,
        error_detail: str | None = None,
    ) -> None:
        """Move a leased outbox to DEAD_LETTER for non-retryable failures."""
        now = datetime.now(UTC)
        async with self._session_factory() as session:
            async with session.begin():
                outbox = await session.scalar(
                    select(orm.DispositionOutbox)
                    .where(orm.DispositionOutbox.outbox_id == outbox_id)
                    .with_for_update()
                )
                if outbox is None:
                    return
                self._release_leased_outbox_to_dead_letter(
                    outbox,
                    now=now,
                    error_code=error_code,
                    error_detail=error_detail,
                )
