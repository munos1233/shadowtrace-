"""Disposition outbox store, shared types, helpers, and receipt persistence."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from typing import TYPE_CHECKING, Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters._util import sanitize_disposition_receipt
from app.adapters.contracts import get_endpoint_disposition_port
from app.adapters.disposition.base import BaseDispositionAdapter
from app.adapters.registry import DispositionAdapterRegistry
from app.core.errors import EventNotFoundError, ValidationError
from app.core.event_bus import EventBus
from app.core.guardrails import OutboundDispositionGuard
from app.core.metrics import record_action_unknown, record_writeback_dead_letter
from app.db import models as orm
from app.models.disposition import DispositionCommand, DispositionOutboxRecord, DispositionReceipt
from app.models.enums import (
    ActionStatus,
    ConfirmationEvidence,
    DispositionIntentKind,
    ExecutionJobStatus,
    ExecutionOwner,
    OutboxDeliveryStatus,
    WritebackStatus,
)
from app.models.execution import ActionExecutionJob
from app.models.ids import new_writeback_id
from app.models.workflow import validate_job_status_transition, validate_outbox_delivery_transition
from app.orchestration.graph_resume_observability import ResumeStatus
from app.services.context_service import (
    EventContextStore,
    append_context_journal_in_session,
    append_list_context_journal_in_session,
)
from app.services.disposition_command_factory import DispositionCommandFactory
from app.services.disposition_guard_context import resolve_approved_action_ids
from app.services.execution_job_persistence import sync_target_results_in_tx

logger = logging.getLogger(__name__)

_TERMINAL_JOB_STATUSES = frozenset(
    {
        ExecutionJobStatus.PARTIAL_SUCCESS,
        ExecutionJobStatus.SUCCESS,
        ExecutionJobStatus.FAILED,
        ExecutionJobStatus.TIMED_OUT,
        ExecutionJobStatus.CANCELLED,
    }
)

ResumeInvestigationHook = Callable[[str], Awaitable[ResumeStatus | None]]

_DEFAULT_LEASE_SECONDS = 30

_ERROR_DETAIL_MAX_LEN = 500

OUTBOX_SUPERSEDED_ERROR_CODE = "superseded_by_new_head"

_OPERATOR_RETRY_REPLAY_PREFIX = "operator_retry:replay"

_OPERATOR_RETRY_OPERATION_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")

async def _latest_receipt_sequence(session: AsyncSession, writeback_id: str) -> int | None:
    return await session.scalar(
        select(orm.DispositionReceipt.sequence)
        .where(orm.DispositionReceipt.writeback_id == writeback_id)
        .order_by(orm.DispositionReceipt.sequence.desc())
        .limit(1)
    )


class _PausedLookupKind(StrEnum):
    FOUND = "found"
    NOT_FOUND = "not_found"
    DEGRADED = "degraded"

@dataclass(frozen=True)
class _PausedLookupClaim:
    outbox_id: str
    token: str
    event_id: str
    action_id: str
    disposition_id: str
    writeback_id: str
    idempotency_key: str
    command_payload_sha256: str
    command: DispositionCommand
    adapter: BaseDispositionAdapter
    provider_job_id: str | None

@dataclass(frozen=True)
class _PausedLookupOutcome:
    kind: _PausedLookupKind
    receipt: DispositionReceipt | None = None
    error_code: str | None = None
    detail: str | None = None

class _OperatorRetryAction(StrEnum):
    RE_ENQUEUE = "re_enqueue"
    RECONCILE_TERMINAL = "reconcile_terminal"
    BLOCKED = "blocked"

@dataclass(frozen=True)
class _OperatorRetryDecision:
    action: _OperatorRetryAction
    reason: str = ""
    target_status: WritebackStatus | None = None
    receipt: DispositionReceipt | None = None
    lookup_never_accepted: bool = False
    adapter_allows_safe_retry: bool = False

class _NullResumeHook:
    async def __call__(self, event_id: str) -> None:
        return None

def _new_outbox_id() -> str:
    return f"obx-{secrets.token_hex(4)}"

def _payload_sha256(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()

def _mirror_writeback_status_to_action(action: orm.Action | None, status: str) -> None:
    """Denormalize outbox writeback status onto the bound action when allowed.

    ``Action`` forbids ``writeback_status`` when ``writeback_applicable`` is
    false (ISSUE-195). Disposition sync still updates outbox/receipt state for
    entity-action submits bound to non-applicable rows; only the action mirror
    is skipped.
    """
    if action is not None and action.writeback_applicable:
        action.writeback_status = status

_DELIVERY_APPROVAL_RECHECK_INTENTS: frozenset[DispositionIntentKind] = frozenset(
    {
        DispositionIntentKind.ENTITY_ACTION_SUBMIT,
        DispositionIntentKind.EXECUTION_RESULT_RECORD,
        DispositionIntentKind.EVENT_STATUS_UPDATE,
        DispositionIntentKind.COMPENSATION_RECORD,
    }
)

def _action_still_approved_for_delivery(action: orm.Action) -> bool:
    """True when the action row is still in the effective approved set (ISSUE-235).

    Includes post-execution SUCCESS for EXECUTION_RESULT_RECORD and COMPENSATION_RECORD.
    """
    return (
        action.status
        in {
            ActionStatus.APPROVED.value,
            ActionStatus.EXECUTING.value,
            ActionStatus.SUCCESS.value,
            ActionStatus.PARTIAL_SUCCESS.value,
        }
        and action.superseded_by_revision is None
    )


class OutboxStoreMixin:
    """Outbox persistence, receipt recording, and head-fencing mixin."""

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
        async def _maybe_resume(self, event_id: str) -> None: ...
        async def retry_writeback(
            self,
            writeback_id: str,
            *,
            operator: str,
            operation_id: str | None = None,
            reason: str | None = None,
        ) -> WritebackStatus: ...
        @staticmethod
        def _truncate_error_detail(detail: str) -> str: ...
        def _release_leased_outbox_to_dead_letter(
            self,
            outbox: orm.DispositionOutbox,
            *,
            now: datetime,
            error_code: str,
            error_detail: str | None = None,
        ) -> OutboxDeliveryStatus: ...

    async def enqueue_command(
        self,
        session: AsyncSession,
        *,
        command: DispositionCommand,
        event_id: str,
        source_record_id: str,
        logical_slot: str = "default",
        guard_context: dict[str, Any] | None = None,
    ) -> DispositionOutboxRecord:
        ctx = {
            "event_id": event_id,
            "source_locator": command.source_locator,
            **(guard_context or {}),
        }
        if "approved_action_ids" not in ctx:
            ctx["approved_action_ids"] = await resolve_approved_action_ids(
                session,
                event_id=event_id,
                plan_revision=command.closure_cycle,
            )
        await self._guard.validate(command, ctx)

        event_row = await session.get(
            orm.SecurityEvent,
            event_id,
            with_for_update=True,
        )
        if event_row is None:
            raise ValidationError(
                "security_event not found for outbox enqueue",
                details={"event_id": event_id},
            )

        source_row = await session.get(
            orm.SourceObject,
            source_record_id,
            with_for_update=True,
        )
        if source_row is None:
            raise ValidationError(
                "source_record not found for outbox enqueue",
                details={"source_record_id": source_record_id},
            )
        source_row.next_outbox_sequence = int(source_row.next_outbox_sequence or 0) + 1
        source_sequence = int(source_row.next_outbox_sequence)
        await session.flush()

        # ISSUE-219: supersede the existing active EVENT_STATUS_UPDATE head for
        # the same (event_id, closure_cycle, logical_slot) inside this same
        # transaction, before inserting the new head.  FOR UPDATE serializes
        # concurrent prior-head reads; the partial unique index
        # (superseded_by_disposition_id IS NULL) remains the final invariant,
        # so a racing loser surfaces as an IntegrityError for the caller to
        # handle rather than a silent second active head.  Only heads of the
        # same closure_cycle are touched — history heads from earlier cycles
        # are never superseded.
        prior_head: orm.DispositionOutbox | None = None
        if command.intent_kind is DispositionIntentKind.EVENT_STATUS_UPDATE:
            prior_head = await session.scalar(
                select(orm.DispositionOutbox)
                .where(
                    orm.DispositionOutbox.event_id == event_id,
                    orm.DispositionOutbox.closure_cycle == command.closure_cycle,
                    orm.DispositionOutbox.intent_kind == command.intent_kind.value,
                    orm.DispositionOutbox.logical_slot == logical_slot,
                    orm.DispositionOutbox.superseded_by_disposition_id.is_(None),
                )
                .with_for_update()
                .limit(1)
            )
            if prior_head is not None:
                tentative_payload = command.model_dump(mode="json")
                tentative_hash = _payload_sha256(tentative_payload)
                if (
                    prior_head.idempotency_key == command.idempotency_key
                    and prior_head.command_payload_sha256 == tentative_hash
                ):
                    return DispositionOutboxRecord.model_validate(
                        {
                            "outbox_id": prior_head.outbox_id,
                            "writeback_id": prior_head.writeback_id,
                            "disposition_id": prior_head.disposition_id,
                            "action_id": prior_head.action_id,
                            "event_id": prior_head.event_id,
                            "closure_cycle": prior_head.closure_cycle,
                            "source_record_id": prior_head.source_record_id,
                            "source_locator_hash": prior_head.source_locator_hash,
                            "source_sequence": prior_head.source_sequence,
                            "intent_kind": prior_head.intent_kind,
                            "logical_slot": prior_head.logical_slot,
                            "supersedes_disposition_id": prior_head.supersedes_disposition_id,
                            "superseded_by_disposition_id": (
                                prior_head.superseded_by_disposition_id
                            ),
                            "idempotency_key": prior_head.idempotency_key,
                            "command_payload": prior_head.command_payload,
                            "command_payload_sha256": prior_head.command_payload_sha256,
                            "delivery_status": prior_head.delivery_status,
                        }
                    )
                # Propagate lineage onto the wire payload so the adapter / Mock
                # XDR can honor its supersede contract (old head deactivated).
                command = command.model_copy(
                    update={"supersedes_disposition_id": prior_head.disposition_id}
                )

        payload = command.model_dump(mode="json")
        outbox = orm.DispositionOutbox(
            outbox_id=_new_outbox_id(),
            writeback_id=new_writeback_id(),
            disposition_id=command.disposition_id,
            action_id=command.action_id,
            event_id=event_id,
            closure_cycle=command.closure_cycle,
            source_record_id=source_record_id,
            source_locator_hash=self._factory.locator_hash(command.source_locator),
            source_sequence=source_sequence,
            intent_kind=command.intent_kind.value,
            logical_slot=logical_slot,
            supersedes_disposition_id=command.supersedes_disposition_id,
            idempotency_key=command.idempotency_key,
            command_payload=payload,
            command_payload_sha256=_payload_sha256(payload),
            delivery_status=OutboxDeliveryStatus.READY.value,
        )
        if (command.source_locator.source_product in ("ohos_edr_probe", "ohos_probe")
                and command.intent_kind is DispositionIntentKind.ENTITY_ACTION_SUBMIT):
            disposition_port = get_endpoint_disposition_port()
            action = await session.get(orm.Action, command.action_id)
            record = await disposition_port.latest_approval(session, action) if action else None
            outbox.probe_command_body = {"approval": disposition_port.pin_approval(record)}
        if prior_head is not None:
            # Atomic lineage + non-deliverable terminal state for the old head
            # (ISSUE-273): superseded rows must never be claimable or egressed.
            self._finalize_superseded_head(
                prior_head,
                superseded_by_disposition_id=command.disposition_id,
                now=datetime.now(UTC),
            )
        session.add(outbox)
        await session.flush()
        await append_list_context_journal_in_session(
            session,
            event_id,
            "disposition_commands",
            payload,
        )
        return DispositionOutboxRecord.model_validate(
            {
                "outbox_id": outbox.outbox_id,
                "writeback_id": outbox.writeback_id,
                "disposition_id": outbox.disposition_id,
                "action_id": outbox.action_id,
                "event_id": outbox.event_id,
                "closure_cycle": outbox.closure_cycle,
                "source_record_id": outbox.source_record_id,
                "source_locator_hash": outbox.source_locator_hash,
                "source_sequence": outbox.source_sequence,
                "intent_kind": outbox.intent_kind,
                "logical_slot": outbox.logical_slot,
                "supersedes_disposition_id": outbox.supersedes_disposition_id,
                "superseded_by_disposition_id": outbox.superseded_by_disposition_id,
                "idempotency_key": outbox.idempotency_key,
                "command_payload": outbox.command_payload,
                "command_payload_sha256": outbox.command_payload_sha256,
                "delivery_status": outbox.delivery_status,
            }
        )

    async def activate_deferred_disposition(
        self,
        event_id: str,
        *,
        operator: str,
        plan_revision: str | None = None,
    ) -> WritebackStatus:
        """Re-enqueue the deferred disposition writeback for *event_id*.

        Used by ``verify_node`` when ``disposition_only=True`` or
        ``disposition_policy=required`` but no ``verify_agent`` is wired:
        instead of passing an ``event_id`` where a ``writeback_id`` is expected
        (the bug fixed in ISSUE-062 Blocker #1), this method resolves the
        actual ``writeback_id`` from the most recent
        ``intent_kind=EVENT_STATUS_UPDATE`` outbox for the event and then
        delegates to :meth:`retry_writeback`.

        NOTE: The query filters by ``event_id`` and
        ``intent_kind=EVENT_STATUS_UPDATE`` ordered by ``created_at DESC LIMIT 1``.
        In multi-replan scenarios where a single event produces multiple
        ``EVENT_STATUS_UPDATE`` outbox rows across different plan revisions,
        this may resolve to a non-current revision's disposition.  The current
        single-disposition-per-event flow is unaffected.

        TODO(ISSUE-092): persist ``plan_revision`` / ``closure_cycle`` on the
        ``DispositionOutbox`` row so this method can add a WHERE filter on the
        current revision rather than relying on ``created_at DESC LIMIT 1``
        ordering alone.
        """
        if plan_revision is None:
            logger.warning(
                "activate_deferred_disposition: plan_revision not provided "
                "for event=%s — LIMIT 1 query may resolve to a non-current "
                "revision's writeback in multi-replan scenarios; see ISSUE-092",
                event_id,
            )

        async with self._session_factory() as session:
            outbox = await session.scalar(
                select(orm.DispositionOutbox)
                .where(
                    orm.DispositionOutbox.event_id == event_id,
                    orm.DispositionOutbox.intent_kind
                    == DispositionIntentKind.EVENT_STATUS_UPDATE.value,
                )
                .order_by(orm.DispositionOutbox.created_at.desc())
                .limit(1)
            )
            if outbox is None:
                raise EventNotFoundError(
                    f"no disposition outbox found for event: {event_id}",
                    details={"event_id": event_id},
                )
            writeback_id = outbox.writeback_id
            logger.debug(
                "activate_deferred_disposition: resolved event=%s → writeback=%s",
                event_id,
                writeback_id,
            )

        return await self.retry_writeback(writeback_id, operator=operator)

    async def get_writeback(
        self, writeback_id: str
    ) -> tuple[DispositionOutboxRecord, DispositionReceipt | None]:
        async with self._session_factory() as session:
            outbox = await session.scalar(
                select(orm.DispositionOutbox).where(
                    orm.DispositionOutbox.writeback_id == writeback_id
                )
            )
            if outbox is None:
                raise EventNotFoundError(
                    f"writeback not found: {writeback_id}",
                    details={"writeback_id": writeback_id},
                )
            receipt = await session.scalar(
                select(orm.DispositionReceipt)
                .where(orm.DispositionReceipt.writeback_id == writeback_id)
                .order_by(orm.DispositionReceipt.sequence.desc())
                .limit(1)
            )
        record = DispositionOutboxRecord.model_validate(
            {
                "outbox_id": outbox.outbox_id,
                "writeback_id": outbox.writeback_id,
                "disposition_id": outbox.disposition_id,
                "action_id": outbox.action_id,
                "event_id": outbox.event_id,
                "closure_cycle": outbox.closure_cycle,
                "source_record_id": outbox.source_record_id,
                "source_locator_hash": outbox.source_locator_hash,
                "source_sequence": outbox.source_sequence,
                "intent_kind": outbox.intent_kind,
                "logical_slot": outbox.logical_slot,
                "supersedes_disposition_id": outbox.supersedes_disposition_id,
                "superseded_by_disposition_id": outbox.superseded_by_disposition_id,
                "idempotency_key": outbox.idempotency_key,
                "command_payload": outbox.command_payload,
                "command_payload_sha256": outbox.command_payload_sha256,
                "delivery_status": outbox.delivery_status,
                "latest_writeback_status": outbox.latest_writeback_status,
            }
        )
        parsed_receipt = None
        if receipt is not None:
            parsed_receipt = DispositionReceipt.model_validate(
                {
                    "writeback_id": receipt.writeback_id,
                    "sequence": receipt.sequence,
                    "disposition_id": receipt.disposition_id,
                    "action_id": receipt.action_id,
                    "source_record_id": receipt.source_record_id,
                    "status": receipt.status,
                    "confirmation_evidence": receipt.confirmation_evidence,
                    "provider_record_id": receipt.provider_record_id,
                    "provider_job_id": receipt.provider_job_id,
                    "provider_code": receipt.provider_code,
                    "provider_message": receipt.provider_message,
                    "observed_at": receipt.observed_at,
                    "submitted_at": receipt.submitted_at,
                    "confirmed_at": receipt.confirmed_at,
                    "target_results": receipt.target_results or [],
                    "raw_result": receipt.raw_result or {},
                    "truncated": receipt.truncated,
                    "simulated": receipt.simulated,
                }
            )
        return record, parsed_receipt

    async def list_event_dispositions(
        self, event_id: str, *, scope: Any = None
    ) -> list[tuple[DispositionCommand, WritebackStatus | None]]:
        from app.services.business_scope import outbox_filter

        filters = [orm.DispositionOutbox.event_id == event_id]
        if scope is not None:
            filters.append(outbox_filter(scope))
        async with self._session_factory() as session:
            rows = (
                await session.scalars(
                    select(orm.DispositionOutbox)
                    .where(*filters)
                    .order_by(orm.DispositionOutbox.created_at.asc())
                )
            ).all()
        items: list[tuple[DispositionCommand, WritebackStatus | None]] = []
        for row in rows:
            command = DispositionCommand.model_validate(row.command_payload)
            status = (
                WritebackStatus(row.latest_writeback_status)
                if row.latest_writeback_status
                else None
            )
            items.append((command, status))
        return items

    async def get_disposition(
        self, disposition_id: str
    ) -> tuple[DispositionCommand, WritebackStatus | None]:
        async with self._session_factory() as session:
            outbox = await session.scalar(
                select(orm.DispositionOutbox).where(
                    orm.DispositionOutbox.disposition_id == disposition_id
                )
            )
        if outbox is None:
            raise EventNotFoundError(
                f"disposition not found: {disposition_id}",
                details={"disposition_id": disposition_id},
            )
        command = DispositionCommand.model_validate(outbox.command_payload)
        status = (
            WritebackStatus(outbox.latest_writeback_status)
            if outbox.latest_writeback_status
            else None
        )
        return command, status

    async def _append_receipt(
        self,
        session: AsyncSession,
        outbox: orm.DispositionOutbox,
        *,
        receipt: DispositionReceipt | None = None,
        status: WritebackStatus | None = None,
        confirmation_evidence: ConfirmationEvidence | None = None,
        provider_message: str | None = None,
    ) -> DispositionReceipt:
        seq_row = await session.scalar(
            select(orm.DispositionReceipt.sequence)
            .where(orm.DispositionReceipt.writeback_id == outbox.writeback_id)
            .order_by(orm.DispositionReceipt.sequence.desc())
            .limit(1)
        )
        sequence = int(seq_row or 0) + 1
        if receipt is not None:
            provider_writeback_id = receipt.writeback_id
            parsed = receipt.model_copy(
                update={
                    "sequence": sequence,
                    "writeback_id": outbox.writeback_id,
                    "disposition_id": outbox.disposition_id,
                    "action_id": outbox.action_id,
                    "source_record_id": outbox.source_record_id,
                    "raw_result": {
                        **dict(receipt.raw_result or {}),
                        "provider_writeback_id": provider_writeback_id,
                    },
                }
            )
        else:
            assert status is not None
            now = datetime.now(UTC)
            parsed = DispositionReceipt(
                writeback_id=outbox.writeback_id,
                sequence=sequence,
                disposition_id=outbox.disposition_id,
                action_id=outbox.action_id,
                source_record_id=outbox.source_record_id,
                status=status,
                confirmation_evidence=confirmation_evidence,
                provider_message=provider_message,
                observed_at=now,
                submitted_at=now,
                confirmed_at=now if status is WritebackStatus.CONFIRMED else None,
            )
        parsed = sanitize_disposition_receipt(parsed)
        session.add(
            orm.DispositionReceipt(
                writeback_id=parsed.writeback_id,
                sequence=sequence,
                disposition_id=parsed.disposition_id,
                action_id=parsed.action_id,
                source_record_id=parsed.source_record_id,
                status=parsed.status.value,
                confirmation_evidence=(
                    parsed.confirmation_evidence.value
                    if parsed.confirmation_evidence is not None
                    else None
                ),
                provider_record_id=parsed.provider_record_id,
                provider_job_id=parsed.provider_job_id,
                provider_code=parsed.provider_code,
                provider_message=parsed.provider_message,
                observed_at=parsed.observed_at,
                submitted_at=parsed.submitted_at,
                confirmed_at=parsed.confirmed_at,
                target_results=[item.model_dump(mode="json") for item in parsed.target_results],
                raw_result=parsed.raw_result,
                truncated=parsed.truncated,
                simulated=parsed.simulated,
            )
        )
        await append_list_context_journal_in_session(
            session,
            outbox.event_id,
            "disposition_receipts",
            parsed.model_dump(mode="json"),
        )
        return parsed

    async def _apply_action_terminal_from_receipt(
        self,
        session: AsyncSession,
        action: orm.Action,
        receipt: DispositionReceipt,
        *,
        adapter_label: str = "unknown",
        resolve_unknown: bool = False,
    ) -> None:
        from app.models.enums import ActionCategory, ActionStatus
        from app.models.workflow import validate_action_status_transition

        current = ActionStatus(action.status)
        if current is not ActionStatus.EXECUTING and not (
            resolve_unknown
            and current is ActionStatus.UNKNOWN
            and receipt.status is not WritebackStatus.UNKNOWN
        ):
            return
        if receipt.status is WritebackStatus.ACCEPTED:
            # ACCEPTED is not a confirmed terminal writeback; stay EXECUTING.
            return
        if receipt.status is WritebackStatus.CONFIRMED:
            target = ActionStatus.SUCCESS
        elif receipt.status is WritebackStatus.PARTIAL:
            target = ActionStatus.PARTIAL_SUCCESS
        elif receipt.status is WritebackStatus.UNKNOWN:
            target = ActionStatus.UNKNOWN
            record_action_unknown(adapter=adapter_label)
        else:
            target = ActionStatus.FAILED
        validate_action_status_transition(
            ActionCategory(action.action_category),
            current,
            target,
        )
        action.status = target.value
        action.executed_at = datetime.now(UTC)

    async def _apply_receipt_execution_projection(
        self,
        session: AsyncSession,
        action: orm.Action,
        outbox: orm.DispositionOutbox,
        command: DispositionCommand,
        receipt: DispositionReceipt,
        *,
        adapter_label: str,
    ) -> ActionExecutionJob | None:
        entity_effect_pending = (
            command.intent_kind is DispositionIntentKind.ENTITY_ACTION_SUBMIT
            and receipt.status is WritebackStatus.ACCEPTED
            and bool(action.execution_job_id)
        )
        if not entity_effect_pending:
            await self._apply_action_terminal_from_receipt(
                session,
                action,
                receipt,
                adapter_label=adapter_label,
            )
        return await self._persist_execution_job_from_receipt(
            session,
            action,
            receipt,
            command=command,
            outbox=outbox,
        )

    async def _persist_execution_job_from_receipt(
        self,
        session: AsyncSession,
        action: orm.Action,
        receipt: DispositionReceipt,
        *,
        command: DispositionCommand,
        outbox: orm.DispositionOutbox,
    ) -> ActionExecutionJob | None:
        if (
            action.execution_owner is None
            or ExecutionOwner(action.execution_owner) is not ExecutionOwner.XDR_MANAGED
        ):
            return None
        job_id = action.execution_job_id
        if not job_id:
            return None
        row = await session.get(orm.ActionExecutionJob, job_id, with_for_update=True)
        if row is None:
            return None
        from app.providers.tools.mock_provider import map_disposition_receipt_to_job
        from app.services.action_execution_service import _apply_job_row

        current = ExecutionJobStatus(row.status)
        mapped = map_disposition_receipt_to_job(
            receipt,
            event_id=outbox.event_id,
            idempotency_key=row.idempotency_key,
            job_id=job_id,
            action_id=action.action_id,
        ).model_copy(
            update={
                "attempt": row.attempt,
                "claimed_by": row.claimed_by,
                "lease_expires_at": row.lease_expires_at,
                "poll_after_ms": row.poll_after_ms,
                "provider_name": row.provider_name,
            }
        )
        if (
            (
                current is ExecutionJobStatus.RUNNING
                or (
                    current is ExecutionJobStatus.QUEUED
                    and command.intent_kind is DispositionIntentKind.ENTITY_ACTION_SUBMIT
                )
            )
            and receipt.status is WritebackStatus.ACCEPTED
            and mapped.status is ExecutionJobStatus.QUEUED
        ):
            mapped = mapped.model_copy(update={"status": ExecutionJobStatus.RUNNING})
        if mapped.status is not current:
            validate_job_status_transition(
                current,
                mapped.status,
                provider_confirmed_terminal=receipt.status is WritebackStatus.CONFIRMED,
            )
        if mapped.target_results:
            synced = await sync_target_results_in_tx(
                session,
                job_id=job_id,
                attempt=row.attempt,
                targets=mapped.target_results,
            )
            if not synced:
                logger.warning(
                    "execution job target sync failed event=%s job=%s writeback=%s",
                    outbox.event_id,
                    job_id,
                    receipt.writeback_id,
                )
        _apply_job_row(row, mapped)
        _ = command  # correlation for future live adapters
        return mapped

    async def _sync_writeback_summary(self, event_id: str) -> None:
        summary_payload: dict[str, Any] | None = None
        async with self._session_factory() as session:
            async with session.begin():
                se = await session.get(orm.SecurityEvent, event_id)
                if se is None:
                    return
                summary = await self._context_store._merge_writeback_summary(session, se)
                if summary is not None:
                    summary_payload = summary.model_dump(mode="json")
                    await append_context_journal_in_session(
                        session,
                        event_id,
                        "writeback_summary",
                        summary_payload,
                    )
        if summary_payload is not None:
            await self._context_store.set(event_id, "writeback_summary", summary_payload)

    def _finalize_superseded_head(
        self,
        prior_head: orm.DispositionOutbox,
        *,
        superseded_by_disposition_id: str,
        now: datetime,
    ) -> None:
        """Write lineage and terminate undelivered delivery for a superseded head (ISSUE-273)."""
        prior_head.superseded_by_disposition_id = superseded_by_disposition_id
        raw_status = prior_head.delivery_status or OutboxDeliveryStatus.READY.value
        current = OutboxDeliveryStatus(raw_status)
        if current in {OutboxDeliveryStatus.DELIVERED, OutboxDeliveryStatus.DEAD_LETTER}:
            return
        prior_head.last_error_code = OUTBOX_SUPERSEDED_ERROR_CODE
        prior_head.last_error_detail = self._truncate_error_detail(
            f"superseded by disposition {superseded_by_disposition_id}",
        )
        prior_head.locked_by = None
        prior_head.locked_at = None
        prior_head.lease_expires_at = None
        prior_head.next_retry_at = None
        prior_head.updated_at = now
        validate_outbox_delivery_transition(current, OutboxDeliveryStatus.DEAD_LETTER)
        prior_head.delivery_status = OutboxDeliveryStatus.DEAD_LETTER.value
        record_writeback_dead_letter(
            adapter=self._adapter_label(prior_head),
            error_code=OUTBOX_SUPERSEDED_ERROR_CODE,
        )

    def _block_superseded_outbox(
        self,
        outbox: orm.DispositionOutbox,
        *,
        now: datetime,
    ) -> OutboxDeliveryStatus:
        """Fail-closed pre-egress block for superseded or stale active heads (ISSUE-273)."""
        current = OutboxDeliveryStatus(outbox.delivery_status)
        if current is OutboxDeliveryStatus.LEASED:
            return self._release_leased_outbox_to_dead_letter(
                outbox,
                now=now,
                error_code=OUTBOX_SUPERSEDED_ERROR_CODE,
                error_detail="superseded outbox head cannot egress",
            )

        outbox.last_error_code = OUTBOX_SUPERSEDED_ERROR_CODE
        outbox.last_error_detail = self._truncate_error_detail(
            "superseded outbox head cannot egress",
        )
        outbox.updated_at = now
        outbox.next_retry_at = None
        if current is not OutboxDeliveryStatus.DEAD_LETTER:
            validate_outbox_delivery_transition(current, OutboxDeliveryStatus.DEAD_LETTER)
            outbox.delivery_status = OutboxDeliveryStatus.DEAD_LETTER.value
            record_writeback_dead_letter(
                adapter=self._adapter_label(outbox),
                error_code=OUTBOX_SUPERSEDED_ERROR_CODE,
            )
        return OutboxDeliveryStatus.DEAD_LETTER

    async def _assert_active_head_for_delivery(
        self,
        session: AsyncSession,
        outbox: orm.DispositionOutbox,
        command: DispositionCommand,
    ) -> bool:
        """Pre-egress CAS: only the current active head may egress (ISSUE-273)."""
        if command.intent_kind is not DispositionIntentKind.EVENT_STATUS_UPDATE:
            return True
        active_head_id = await session.scalar(
            select(orm.DispositionOutbox.disposition_id)
            .where(
                orm.DispositionOutbox.event_id == outbox.event_id,
                orm.DispositionOutbox.closure_cycle == outbox.closure_cycle,
                orm.DispositionOutbox.intent_kind == command.intent_kind.value,
                orm.DispositionOutbox.logical_slot == outbox.logical_slot,
                orm.DispositionOutbox.superseded_by_disposition_id.is_(None),
            )
            .order_by(orm.DispositionOutbox.created_at.desc())
            .limit(1)
        )
        return active_head_id == outbox.disposition_id

    @staticmethod
    async def _lock_action_after_execution_job(
        session: AsyncSession,
        action_id: str,
    ) -> orm.Action | None:
        execution_job_id = await session.scalar(
            select(orm.Action.execution_job_id).where(orm.Action.action_id == action_id)
        )
        if execution_job_id:
            await session.get(
                orm.ActionExecutionJob,
                execution_job_id,
                with_for_update=True,
            )
        return await session.get(orm.Action, action_id, with_for_update=True)
