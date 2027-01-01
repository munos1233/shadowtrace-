"""Post-execution entity effect readback and verification."""

from __future__ import annotations

import asyncio
import logging
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters._util import sanitize_raw_result
from app.adapters.disposition.base import BaseDispositionAdapter
from app.adapters.registry import DispositionAdapterRegistry
from app.core.config import get_settings
from app.core.errors import DependencyUnavailableError
from app.core.event_bus import EventBus
from app.core.guardrails import OutboundDispositionGuard
from app.db import models as orm
from app.models.disposition import (
    DispositionCommand,
    DispositionReceipt,
    EntityEffectCompletion,
    parse_entity_effect_target,
)
from app.models.enums import (
    ActionStatus,
    ConfirmationEvidence,
    DispositionIntentKind,
    ExecutionJobStatus,
    ExecutionOwner,
    OutboxDeliveryStatus,
    TargetExecutionStatus,
    WritebackStatus,
)
from app.models.execution import ActionExecutionJob, TargetExecutionResult
from app.models.workflow import validate_job_status_transition
from app.services.context_service import EventContextStore
from app.services.disposition.outbox_store import (
    _TERMINAL_JOB_STATUSES,
    ResumeInvestigationHook,
    _latest_receipt_sequence,
    _payload_sha256,
)
from app.services.disposition_command_factory import DispositionCommandFactory
from app.services.effect_review import EFFECT_TIMEOUT, mark_overdue, waiting_for_effect
from app.services.execution_job_persistence import (
    job_from_row,
    load_target_results_for_job,
    sync_target_results_in_tx,
)

logger = logging.getLogger(__name__)


def verified_entity_effect(
    action: Any, job: ActionExecutionJob | None, outboxes: list[Any]
) -> bool | None:
    """只认独立读回后持久化的非模拟执行证据（不依赖 SDK v1 配置）。"""
    if (
        action.execution_owner is not ExecutionOwner.XDR_MANAGED
        or action.action_category.value != "response"
    ):
        return None
    source = action.disposition_source_ref
    if (
        source is None
        or not action.execution_job_id
        or action.status is not ActionStatus.SUCCESS
        or action.superseded_by_revision is not None
        or job is None
        or job.job_id != action.execution_job_id
        or job.action_id != action.action_id
        or job.event_id != action.event_id
        or job.status is not ExecutionJobStatus.SUCCESS
        or job.provider_name != action.provider_name
        or job.raw_result.get("simulated") is not False
        or len(job.target_results) != 1
    ):
        return False
    active = [
        row
        for row in outboxes
        if row.intent_kind == DispositionIntentKind.ENTITY_ACTION_SUBMIT.value
        and not row.superseded_by_disposition_id
    ]
    if len(active) != 1:
        return False
    row = active[0]
    target = job.target_results[0]
    try:
        effect = EntityEffectCompletion.model_validate(
            job.raw_result.get("effect_completion"), strict=True
        )
        command = DispositionCommand.model_validate(row.command_payload)
        kind, subject, applied = parse_entity_effect_target(
            effect.entity_action_code, effect.canonical_target
        )
    except (ValueError, TypeError):
        return False
    return bool(
        effect.verified
        and row.delivery_status == OutboxDeliveryStatus.DELIVERED.value
        and row.latest_writeback_status == WritebackStatus.ACCEPTED.value
        and row.command_payload_sha256 == _payload_sha256(row.command_payload)
        and command.intent_kind is DispositionIntentKind.ENTITY_ACTION_SUBMIT
        and command.execution_owner is ExecutionOwner.XDR_MANAGED
        and command.source_locator == source
        and row.event_id == action.event_id
        and row.action_id == action.action_id == command.action_id == effect.action_id
        and row.disposition_id == command.disposition_id == effect.disposition_id
        and row.writeback_id == job.raw_result.get("writeback_id") == effect.writeback_id
        and effect.provider_writeback_id == job.raw_result.get("provider_writeback_id")
        and action.tool_name
        == effect.entity_action_code
        == getattr(command.operation_params, "entity_action_code", None)
        and effect.target_type == action.target_type == kind
        and effect.target == action.target == subject
        and effect.applied_status == applied
        and target.status is TargetExecutionStatus.SUCCESS
        and target.canonical_target
        == effect.canonical_target
        == getattr(command.operation_params, "canonical_target", None)
        and target.artifact_id == effect.provider_record_id
        and type(target.raw_result.get("observed_version")) is int
        and target.raw_result.get("observed_version") == effect.observed_version
        and target.raw_result.get("disposition_id") == row.disposition_id
        and target.raw_result.get("writeback_id") == row.writeback_id
    )


verified_sdk_effect = verified_entity_effect


class EntityEffectReconcilerMixin:
    """Post-execution entity effect readback and completion verification mixin."""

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
        def _resolve_adapter(self, outbox: orm.DispositionOutbox) -> BaseDispositionAdapter: ...
        async def _maybe_resume(self, event_id: str) -> None: ...
        async def _sync_writeback_summary(self, event_id: str) -> None: ...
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

    @staticmethod
    def _entity_effect_readback_enabled(
        adapter: BaseDispositionAdapter,
        receipt: DispositionReceipt,
    ) -> bool:
        """Call ``read_entity_effect_completion`` when the adapter declares it.

        Layer 6a: live_xdr / SIMULATION_ENABLED=false must still invoke Sangfor
        (and any other adapter that sets the flag). Mock-only job finishing stays
        inside MockXDRDispositionAdapter.read_entity_effect_completion.
        ``receipt`` is unused; kept so call sites stay stable.
        """
        _ = receipt
        return adapter.capabilities().supports_entity_effect_readback is True

    async def reconcile_pending_entity_effects(self, *, limit: int = 10) -> int:
        """Poll independently-applied provider effects for delivered entity commands."""
        now = datetime.now(UTC)
        timeout = timedelta(seconds=get_settings().entity_effect_timeout_seconds)
        async with self._session_factory() as session, session.begin():
            pending_projection = orm.ActionExecutionJob.raw_result[
                "effect_projection_pending"
            ].as_boolean()
            rows = list(
                await session.execute(
                    select(
                        orm.DispositionOutbox,
                        orm.ActionExecutionJob.job_id,
                        orm.ActionExecutionJob.status,
                    )
                    .select_from(orm.DispositionOutbox)
                    .join(
                        orm.Action,
                        orm.Action.action_id == orm.DispositionOutbox.action_id,
                    )
                    .join(
                        orm.ActionExecutionJob,
                        orm.ActionExecutionJob.job_id == orm.Action.execution_job_id,
                    )
                    .where(
                        orm.DispositionOutbox.intent_kind
                        == DispositionIntentKind.ENTITY_ACTION_SUBMIT.value,
                        orm.DispositionOutbox.delivery_status
                        == OutboxDeliveryStatus.DELIVERED.value,
                        orm.DispositionOutbox.latest_writeback_status
                        == WritebackStatus.ACCEPTED.value,
                        orm.DispositionOutbox.superseded_by_disposition_id.is_(None),
                        or_(
                            orm.ActionExecutionJob.status.in_(
                                [
                                    ExecutionJobStatus.QUEUED.value,
                                    ExecutionJobStatus.RUNNING.value,
                                ]
                            ),
                            pending_projection.is_(True),
                            waiting_for_effect(),
                        ),
                    )
                    .order_by(orm.DispositionOutbox.updated_at, orm.DispositionOutbox.outbox_id)
                    .limit(limit)
                    .with_for_update(of=orm.DispositionOutbox, skip_locked=True)
                )
            )
            # 一批长期离线的目标不能阻塞其余已受理动作的读回。
            outbox_ids = [row.outbox_id for row, _, _ in rows]
            overdue = [
                (row.outbox_id, row.action_id, job_id)
                for row, job_id, status in rows
                if status in {ExecutionJobStatus.RUNNING.value, ExecutionJobStatus.QUEUED.value}
                and (row.delivered_at or row.created_at) + timeout <= now
            ]
            for row, _, _ in rows:
                row.updated_at = now
        # 先释放批量轮询锁，再按作业、动作、发件箱的顺序锁定并复核。
        for outbox_id, action_id, job_id in overdue:
            try:
                async with self._session_factory() as session, session.begin():
                    await mark_overdue(
                        session, outbox_id, action_id, job_id, now=now, timeout=timeout
                    )
            except Exception:
                logger.exception("failed to mark overdue effect outbox=%s", outbox_id)
        reconciled = 0
        for outbox_id in outbox_ids:
            try:
                if await self._reconcile_entity_effect_for_outbox(outbox_id):
                    reconciled += 1
            except Exception:
                logger.exception(
                    "entity effect reconcile skipped for durable retry outbox=%s",
                    outbox_id,
                )
        return reconciled

    async def _reconcile_entity_effect_for_outbox(self, outbox_id: str) -> bool:
        async with self._session_factory() as session:
            outbox = await session.get(orm.DispositionOutbox, outbox_id)
            if outbox is None:
                return False
            action = await session.get(orm.Action, outbox.action_id)
            receipt_row = await session.scalar(
                select(orm.DispositionReceipt)
                .where(orm.DispositionReceipt.writeback_id == outbox.writeback_id)
                .order_by(orm.DispositionReceipt.sequence.desc())
                .limit(1)
            )
            if action is None or receipt_row is None:
                return False
            command = DispositionCommand.model_validate(outbox.command_payload)
            receipt = DispositionReceipt.model_validate(
                {
                    "writeback_id": receipt_row.writeback_id,
                    "sequence": receipt_row.sequence,
                    "disposition_id": receipt_row.disposition_id,
                    "action_id": receipt_row.action_id,
                    "source_record_id": receipt_row.source_record_id,
                    "status": receipt_row.status,
                    "confirmation_evidence": receipt_row.confirmation_evidence,
                    "provider_record_id": receipt_row.provider_record_id,
                    "provider_job_id": receipt_row.provider_job_id,
                    "provider_code": receipt_row.provider_code,
                    "provider_message": receipt_row.provider_message,
                    "observed_at": receipt_row.observed_at,
                    "submitted_at": receipt_row.submitted_at,
                    "confirmed_at": receipt_row.confirmed_at,
                    "target_results": receipt_row.target_results or [],
                    "raw_result": receipt_row.raw_result or {},
                    "truncated": receipt_row.truncated,
                    "simulated": receipt_row.simulated,
                }
            )
            adapter = self._resolve_adapter(outbox)
            action_id = action.action_id
            job_id = action.execution_job_id
        try:
            async with asyncio.timeout(min(30, get_settings().entity_effect_timeout_seconds)):
                completion = await self._maybe_complete_entity_effect(
                    action,
                    command,
                    receipt,
                    adapter,
                )
        except (DependencyUnavailableError, TimeoutError, OSError, ValueError) as exc:
            logger.warning(
                "entity effect readback unavailable; will retry outbox=%s error=%s",
                outbox_id,
                type(exc).__name__,
            )
            return False
        if completion is None:
            return False
        if not completion.verified and completion.provider_code == "effect_not_applied":
            return False
        if completion.verified and not self._entity_effect_completion_matches(
            action,
            command,
            receipt,
            completion,
        ):
            completion = completion.model_copy(
                update={
                    "verified": False,
                    "provider_code": "effect_correlation_mismatch",
                    "provider_message": "entity effect completion correlation mismatch",
                }
            )
        projection: ActionExecutionJob | None = None
        async with self._session_factory() as session:
            async with session.begin():
                locked_job = None
                if job_id:
                    locked_job = await session.get(
                        orm.ActionExecutionJob,
                        job_id,
                        with_for_update=True,
                    )
                locked_action = await session.get(
                    orm.Action,
                    action_id,
                    with_for_update=True,
                )
                locked_outbox = await session.get(
                    orm.DispositionOutbox,
                    outbox_id,
                    with_for_update=True,
                )
                if (
                    locked_action is None
                    or locked_outbox is None
                    or locked_job is None
                    or locked_job.action_id != action_id
                    or locked_job.event_id != locked_action.event_id
                    or locked_action.execution_job_id != job_id
                    or locked_outbox.writeback_id != receipt.writeback_id
                    or locked_outbox.delivery_status != OutboxDeliveryStatus.DELIVERED.value
                    or locked_outbox.latest_writeback_status != WritebackStatus.ACCEPTED.value
                    or locked_outbox.command_payload != outbox.command_payload
                    or await _latest_receipt_sequence(session, receipt.writeback_id)
                    != receipt.sequence
                ):
                    return False
                replay = locked_job.status in _TERMINAL_JOB_STATUSES
                if locked_job.status == ExecutionJobStatus.UNKNOWN.value and (
                    locked_job.provider_code != EFFECT_TIMEOUT
                    or locked_action.status != ActionStatus.UNKNOWN.value
                ):
                    return False
                if completion.verified:
                    projection = await self._finalize_entity_effect_completion(
                        session,
                        locked_action,
                        locked_outbox,
                        receipt,
                        completion,
                    )
                else:
                    projection = await self._mark_entity_effect_unverified(
                        session,
                        locked_action,
                        locked_outbox,
                        receipt,
                        completion,
                    )
        if projection is None:
            return False
        try:
            await self._publish_entity_effect_projection(
                projection,
                command,
                completion,
            )
            async with self._session_factory() as session:
                async with session.begin():
                    row = await session.get(
                        orm.ActionExecutionJob,
                        projection.job_id,
                        with_for_update=True,
                    )
                    if (
                        row is not None
                        and row.status == projection.status.value
                        and row.attempt == projection.attempt
                    ):
                        raw_result = dict(row.raw_result or {})
                        raw_result["effect_projection_pending"] = False
                        row.raw_result = sanitize_raw_result(raw_result)
        except Exception:
            logger.exception(
                "entity effect projection deferred for durable retry outbox=%s job=%s",
                outbox_id,
                projection.job_id,
            )
            return False
        return completion.verified and not replay

    async def _publish_entity_effect_projection(
        self,
        projection: ActionExecutionJob,
        command: DispositionCommand,
        completion: EntityEffectCompletion,
    ) -> None:
        settings = get_settings()
        if (
            not settings.simulation_enabled
            or settings.disposition_mode.strip().lower() != "mock_xdr"
            or projection.provider_name != "mock_xdr"
        ):
            return
        from app.providers.tools.mock_provider import (
            get_mock_tool_provider,
            write_xdr_entity_effect_observation,
        )

        provider_state = get_mock_tool_provider().state
        await provider_state.set_job(
            projection.job_id,
            projection.model_dump(mode="json"),
        )
        if completion.verified:
            await write_xdr_entity_effect_observation(
                provider_state,
                entity_action_code=completion.entity_action_code,
                target_type=completion.target_type,
                target=completion.target,
                applied_status=completion.applied_status,
                job_id=projection.job_id,
                action_id=projection.action_id,
                writeback_id=completion.writeback_id,
                provider_record_id=completion.provider_record_id,
                observed_version=completion.observed_version,
                connector=command.source_locator.connector_id,
            )

    @staticmethod
    async def _publish_mock_job_projection(projection: ActionExecutionJob) -> None:
        settings = get_settings()
        if (
            not settings.simulation_enabled
            or settings.disposition_mode.strip().lower() != "mock_xdr"
            or projection.provider_name != "mock_xdr"
        ):
            return
        from app.providers.tools.mock_provider import get_mock_tool_provider

        await get_mock_tool_provider().state.set_job(
            projection.job_id,
            projection.model_dump(mode="json"),
        )

    async def _maybe_complete_entity_effect(
        self,
        action: orm.Action,
        command: DispositionCommand,
        receipt: DispositionReceipt,
        adapter: BaseDispositionAdapter,
    ) -> EntityEffectCompletion | None:
        if command.intent_kind is not DispositionIntentKind.ENTITY_ACTION_SUBMIT:
            return None
        if receipt.status is not WritebackStatus.ACCEPTED:
            return None
        if not self._entity_effect_readback_enabled(adapter, receipt):
            return None
        completion = await adapter.read_entity_effect_completion(command, receipt)
        return completion

    @staticmethod
    def _entity_effect_completion_matches(
        action: orm.Action,
        command: DispositionCommand,
        receipt: DispositionReceipt,
        completion: EntityEffectCompletion,
    ) -> bool:
        params = command.operation_params
        entity_action_code = getattr(params, "entity_action_code", None)
        canonical_target = getattr(params, "canonical_target", None)
        if not isinstance(entity_action_code, str) or not isinstance(canonical_target, str):
            return False
        try:
            expected_type, expected_target, expected_status = parse_entity_effect_target(
                entity_action_code,
                canonical_target,
            )
        except ValueError:
            return False
        provider_writeback_id = receipt.raw_result.get("provider_writeback_id")
        if not isinstance(provider_writeback_id, str) or not provider_writeback_id:
            provider_writeback_id = receipt.writeback_id
        return (
            completion.disposition_id == command.disposition_id
            and completion.action_id == action.action_id == command.action_id
            and completion.writeback_id == receipt.writeback_id
            and completion.provider_writeback_id == provider_writeback_id
            and completion.entity_action_code == entity_action_code
            and completion.canonical_target == canonical_target
            and completion.target_type == expected_type
            and completion.target == expected_target
            and completion.applied_status == expected_status
            and bool(completion.provider_record_id)
            and completion.observed_version > 0
        )

    async def _mark_entity_effect_unverified(
        self,
        session: AsyncSession,
        action: orm.Action,
        outbox: orm.DispositionOutbox,
        receipt: DispositionReceipt,
        completion: EntityEffectCompletion | None,
    ) -> ActionExecutionJob | None:
        job_id = action.execution_job_id
        if not job_id:
            return None
        row = await session.get(orm.ActionExecutionJob, job_id, with_for_update=True)
        if row is None:
            return None
        current = ExecutionJobStatus(row.status)
        if current in _TERMINAL_JOB_STATUSES or current is ExecutionJobStatus.UNKNOWN:
            return None
        validate_job_status_transition(
            current,
            ExecutionJobStatus.UNKNOWN,
            provider_confirmed_terminal=False,
        )
        now = datetime.now(UTC)
        canonical_target = (
            completion.canonical_target
            if completion is not None and completion.canonical_target
            else (
                f"{action.target_type}:{action.target}"
                if action.target_type and action.target
                else (action.target or "")
            )
        )
        target_result = TargetExecutionResult(
            canonical_target=canonical_target,
            status=TargetExecutionStatus.UNKNOWN,
            code=(
                completion.provider_code
                if completion is not None and completion.provider_code
                else "effect_readback_unavailable"
            ),
            message=completion.provider_message if completion is not None else None,
            raw_result={"writeback_id": receipt.writeback_id},
        )
        await sync_target_results_in_tx(
            session,
            job_id=job_id,
            attempt=row.attempt,
            targets=[target_result],
        )
        row.status = ExecutionJobStatus.UNKNOWN.value
        if ActionStatus(action.status) is ActionStatus.EXECUTING:
            from app.models.enums import ActionCategory
            from app.models.workflow import validate_action_status_transition

            validate_action_status_transition(
                ActionCategory(action.action_category),
                ActionStatus.EXECUTING,
                ActionStatus.UNKNOWN,
            )
            action.status = ActionStatus.UNKNOWN.value
            action.effect_verification_status = "unverifiable"
            action.updated_at = now
        row.claimed_by = None
        row.lease_expires_at = None
        row.updated_at = now
        row.provider_code = target_result.code
        row.provider_message = target_result.message
        row.raw_result = sanitize_raw_result(
            {
                **dict(row.raw_result or {}),
                "effect_completion": (
                    completion.model_dump(mode="json") if completion is not None else None
                ),
                "writeback_id": receipt.writeback_id,
                "effect_projection_pending": True,
                "simulated": receipt.simulated,
            }
        )
        job_projection = ActionExecutionJob(
            job_id=job_id,
            event_id=outbox.event_id,
            action_id=action.action_id,
            provider_name=row.provider_name,
            idempotency_key=row.idempotency_key,
            provider_job_id=row.provider_job_id,
            status=ExecutionJobStatus.UNKNOWN,
            claimed_by=None,
            lease_expires_at=None,
            created_at=row.created_at,
            updated_at=now,
            started_at=row.started_at,
            finished_at=None,
            poll_after_ms=row.poll_after_ms,
            attempt=row.attempt,
            target_results=[target_result],
            provider_code=row.provider_code,
            provider_message=row.provider_message,
            raw_result=dict(row.raw_result or {}),
        )
        return job_projection

    async def _finalize_entity_effect_completion(
        self,
        session: AsyncSession,
        action: orm.Action,
        outbox: orm.DispositionOutbox,
        receipt: DispositionReceipt,
        completion: EntityEffectCompletion,
    ) -> ActionExecutionJob | None:
        job_id = action.execution_job_id
        if not job_id:
            return None
        row = await session.get(orm.ActionExecutionJob, job_id, with_for_update=True)
        if row is None:
            return None
        current = ExecutionJobStatus(row.status)
        if current in _TERMINAL_JOB_STATUSES:
            if current is ExecutionJobStatus.SUCCESS and bool(
                (row.raw_result or {}).get("effect_projection_pending")
            ):
                targets = await load_target_results_for_job(
                    session,
                    job_id,
                    row.attempt,
                )
                return job_from_row(row, target_results=targets)
            return None
        prior = ActionStatus(action.status)
        if prior is ActionStatus.UNKNOWN:
            if current is not ExecutionJobStatus.UNKNOWN or row.provider_code != EFFECT_TIMEOUT:
                return None
        elif prior is not ActionStatus.EXECUTING:
            return None
        now = datetime.now(UTC)
        target_result = TargetExecutionResult(
            canonical_target=completion.canonical_target,
            status=TargetExecutionStatus.SUCCESS,
            code=completion.provider_code or "effect_readback_verified",
            message=completion.provider_message,
            artifact_id=completion.provider_record_id or None,
            raw_result={
                "writeback_id": completion.writeback_id,
                "disposition_id": completion.disposition_id,
                "observed_version": completion.observed_version,
                "entity_action_code": completion.entity_action_code,
            },
        )
        validate_job_status_transition(
            current,
            ExecutionJobStatus.SUCCESS,
            provider_confirmed_terminal=True,
        )
        synced = await sync_target_results_in_tx(
            session,
            job_id=job_id,
            attempt=row.attempt,
            targets=[target_result],
        )
        if not synced:
            logger.warning(
                "entity effect target sync failed event=%s job=%s writeback=%s",
                outbox.event_id,
                job_id,
                completion.writeback_id,
            )
            return None
        row.status = ExecutionJobStatus.SUCCESS.value
        row.claimed_by = None
        row.lease_expires_at = None
        row.finished_at = now
        row.updated_at = now
        row.provider_code = completion.provider_code
        row.provider_message = completion.provider_message
        evidence = {
            "effect_completion": completion.model_dump(mode="json"),
            "writeback_id": receipt.writeback_id,
            "provider_writeback_id": completion.provider_writeback_id,
            "effect_projection_pending": True,
            "simulated": receipt.simulated,
        }
        combined = sanitize_raw_result({**dict(row.raw_result or {}), **evidence})
        # 超长原始响应已单独留在回执中，优先保留读回证据和关联键。
        row.raw_result = (
            combined if "effect_completion" in combined else sanitize_raw_result(evidence)
        )
        from app.models.enums import ActionCategory
        from app.models.workflow import validate_action_status_transition

        validate_action_status_transition(
            ActionCategory(action.action_category), prior, ActionStatus.SUCCESS
        )
        action.status = ActionStatus.SUCCESS.value
        action.executed_at = now
        action.updated_at = now
        action.effect_verification_status = "verified"
        if prior is ActionStatus.UNKNOWN:
            session.add(
                orm.EventAuditLog(
                    event_id=action.event_id,
                    from_status=prior.value,
                    to_status=action.status,
                    operator="DispositionSyncService",
                    reason=f"late_effect_verified:{action.action_id}:{job_id}",
                )
            )
        job_projection = ActionExecutionJob(
            job_id=job_id,
            event_id=outbox.event_id,
            action_id=action.action_id,
            provider_name=row.provider_name,
            idempotency_key=row.idempotency_key,
            provider_job_id=row.provider_job_id,
            status=ExecutionJobStatus.SUCCESS,
            claimed_by=None,
            lease_expires_at=None,
            created_at=row.created_at,
            updated_at=now,
            started_at=row.started_at,
            finished_at=now,
            poll_after_ms=row.poll_after_ms,
            attempt=row.attempt,
            target_results=[target_result],
            provider_code=row.provider_code,
            provider_message=row.provider_message,
            raw_result=dict(row.raw_result or {}),
        )
        return job_projection
