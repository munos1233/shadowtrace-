"""Action execution and writeback dispatch orchestration (ISSUE-059)."""

from __future__ import annotations

import logging
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from celery.exceptions import SoftTimeLimitExceeded
from sqlalchemy import ColumnElement, and_, exists, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import InstrumentedAttribute

from app.adapters.factory import MOCK_TOOL_PROVIDER, disposition_provider_name
from app.core.config import get_settings, is_mock_tool_mode
from app.core.errors import EventNotFoundError, InvalidStateTransitionError, ValidationError
from app.core.event_bus import EventBus
from app.db import models as orm
from app.models.action import TERMINAL_DISPOSITION_TOOL, Action
from app.models.approval import ApprovalDecisionKind
from app.models.disposition import SourceObjectLocator
from app.models.enums import (
    ActionCategory,
    ActionExecutionPhase,
    ActionLevel,
    ActionStatus,
    DispositionIntentKind,
    EventStatus,
    ExecutionJobStatus,
    ExecutionOwner,
    ExecutionSubstate,
    OutboxDeliveryStatus,
    WritebackReadiness,
    WritebackStatus,
)
from app.models.execution import ActionExecutionJob, ExecutionActionView, ExecutionSummary
from app.models.ids import new_disposition_id, new_job_id
from app.models.workflow import (
    AUTO_APPROVABLE_ACTION_LEVELS,
    validate_action_status_transition,
    validate_job_status_transition,
)
from app.services.context_service import EventContextStore
from app.services.disposition_command_factory import (
    DispositionCommandFactory,
    entity_action_code_for,
)
from app.services.disposition_guard_context import resolve_approved_action_ids
from app.services.disposition_sync_service import DispositionSyncService
from app.services.effect_review import waiting_for_effect
from app.services.execution_job_persistence import (
    job_from_row,
    load_target_results_by_job_ids,
    load_target_results_for_job,
    sync_target_results_in_tx,
)
from app.services.playbook_approval_binding import validate_approval_binding
from app.services.state_machine_service import StateMachineService
from app.services.writeback_side_effect_fence import (
    assert_action_execution_not_frozen,
    assert_writeback_side_effects_allowed,
)
from app.tools.executor import ToolExecutor, ensure_executor_job_store

logger = logging.getLogger(__name__)

_EXECUTION_OPERATOR = "ActionExecutionService"
_ACTIVE_OUTBOX_DELIVERY = frozenset(
    {
        OutboxDeliveryStatus.READY.value,
        OutboxDeliveryStatus.LEASED.value,
        OutboxDeliveryStatus.WAITING_RETRY.value,
        OutboxDeliveryStatus.PAUSED.value,
    }
)
_RECLAIMABLE_ACTION_CATEGORIES = (
    ActionCategory.RESPONSE.value,
    ActionCategory.ROLLBACK.value,
)


def _outbox_barrier(
    action_id: str | InstrumentedAttribute[str],
    *,
    include_readback: bool = True,
) -> ColumnElement[bool]:
    outbox = orm.DispositionOutbox
    blocked = or_(
        outbox.delivery_status.in_(tuple(_ACTIVE_OUTBOX_DELIVERY)),
        # 互斥回执已终止投递，但不能释放执行任务，也不能投影先前的成功。
        outbox.last_error_code == "conflicting_receipts",
    )
    if include_readback:
        # 只认持久化的受理事实。进程重启后当前适配器配置可能已经改变。
        blocked = or_(
            blocked,
            and_(
                outbox.intent_kind == DispositionIntentKind.ENTITY_ACTION_SUBMIT.value,
                outbox.delivery_status == OutboxDeliveryStatus.DELIVERED.value,
                outbox.latest_writeback_status == WritebackStatus.ACCEPTED.value,
            ),
        )
    return select(outbox.action_id).where(outbox.action_id == action_id, blocked).exists()


async def _has_active_outbox(
    session: AsyncSession, action_id: str, *, include_readback: bool = False
) -> bool:
    return bool(
        await session.scalar(select(_outbox_barrier(action_id, include_readback=include_readback)))
    )


def _action_from_row(row: orm.Action) -> Action:
    return Action.model_validate(
        {
            "action_id": row.action_id,
            "event_id": row.event_id,
            "plan_revision": row.plan_revision,
            "action_fingerprint": row.action_fingerprint,
            "action_category": row.action_category,
            "action_name": row.action_name,
            "tool_name": row.tool_name,
            "action_level": row.action_level,
            "execution_phase": row.execution_phase,
            "activation_condition": row.activation_condition,
            "approved_operation_template_hash": row.approved_operation_template_hash,
            "approved_terminal_dispositions": row.approved_terminal_dispositions or [],
            "target_type": row.target_type,
            "target": row.target,
            "parameters": row.parameters or {},
            "status": row.status,
            "auto_execute": row.auto_execute,
            "reason": row.reason,
            "impact_assessment": row.impact_assessment,
            "playbook_id": row.playbook_id,
            "playbook_ref": row.playbook_ref,
            "action_template_snapshot": row.action_template_snapshot,
            "provider_name": row.provider_name,
            "execution_owner": row.execution_owner,
            "execution_job_id": row.execution_job_id,
            "tool_call_id": row.tool_call_id,
            "idempotency_key": row.idempotency_key,
            "writeback_required": row.writeback_required,
            "writeback_applicable": row.writeback_applicable,
            "writeback_readiness": row.writeback_readiness,
            "writeback_block_reason": row.writeback_block_reason,
            "writeback_status": row.writeback_status,
            "disposition_source_ref": row.disposition_source_ref,
            "superseded_by_revision": row.superseded_by_revision,
            "executed_at": row.executed_at,
            "effect_verification_status": row.effect_verification_status,
            "rollback_status": row.rollback_status,
            "source_action_id": row.source_action_id,
            "updated_at": row.updated_at,
        }
    )


class DbExecutionJobStore:
    def __init__(self, session_factory: async_sessionmaker[AsyncSession]) -> None:
        self._session_factory = session_factory

    async def get_job(self, job_id: str) -> ActionExecutionJob | None:
        async with self._session_factory() as session:
            row = await session.get(orm.ActionExecutionJob, job_id)
            if row is None:
                return None
            targets = await load_target_results_for_job(session, job_id, row.attempt)
            return job_from_row(row, target_results=targets)

    async def cas_update_job(
        self,
        job_id: str,
        updated: ActionExecutionJob,
        *,
        expected_status: ExecutionJobStatus,
    ) -> bool:
        async with self._session_factory() as session:
            async with session.begin():
                row = await session.get(orm.ActionExecutionJob, job_id, with_for_update=True)
                if row is None or ExecutionJobStatus(row.status) is not expected_status:
                    return False
                if updated.target_results:
                    synced = await sync_target_results_in_tx(
                        session,
                        job_id=job_id,
                        attempt=updated.attempt,
                        targets=updated.target_results,
                    )
                    if not synced:
                        return False
                _apply_job_row(row, updated)
                return True


def _apply_job_row(row: orm.ActionExecutionJob, job: ActionExecutionJob) -> None:
    row.status = job.status.value
    row.provider_name = job.provider_name
    row.provider_job_id = job.provider_job_id
    row.provider_code = job.provider_code
    row.provider_message = job.provider_message
    row.raw_result = job.raw_result
    row.claimed_by = job.claimed_by
    row.lease_expires_at = job.lease_expires_at
    row.poll_after_ms = job.poll_after_ms
    row.attempt = job.attempt
    row.updated_at = datetime.now(UTC)
    row.started_at = job.started_at
    row.finished_at = job.finished_at


class ActionExecutionService:
    """Execute approved IMMEDIATE actions and maintain execution_summary."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        disposition_sync: DispositionSyncService,
        tool_executor: ToolExecutor,
        state_machine: StateMachineService,
        context_store: EventContextStore,
        command_factory: DispositionCommandFactory | None = None,
        event_bus: EventBus | None = None,
        workflow_runtime: Any | None = None,
        manual_resolution: Any | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._sync = disposition_sync
        self._executor = tool_executor
        self._state_machine = state_machine
        self._context_store = context_store
        self._factory = command_factory or DispositionCommandFactory()
        self._bus = event_bus
        self._workflow_runtime = workflow_runtime
        self._manual_resolution = manual_resolution
        self._job_store = DbExecutionJobStore(session_factory)
        # ISSUE-322: attach on inner executor when wrapped so DIRECT_TOOL pre-create
        # and _assert_precreated_job share the same store as AES Db persistence.
        ensure_executor_job_store(self._executor, self._job_store)

    def _xdr_job_provider_name(self) -> str:
        return disposition_provider_name(get_settings())

    def _direct_tool_job_provider_name(self, action: Action) -> str:
        settings = get_settings()
        if is_mock_tool_mode(settings.tool_mode):
            return MOCK_TOOL_PROVIDER
        registry = getattr(self._executor, "registry", None)
        if registry is None or action.execution_owner is None:
            raise ValidationError(
                "live Direct Tool execution requires a ToolRegistry binding",
                details={"tool_name": action.tool_name},
            )
        binding = registry.resolve_binding(action.tool_name, action.execution_owner, [])
        return str(binding.provider_name)

    async def get_actions_by_event(self, event_id: str) -> list[Action]:
        async with self._session_factory() as session:
            rows = (
                await session.scalars(
                    select(orm.Action)
                    .where(orm.Action.event_id == event_id)
                    .order_by(orm.Action.plan_revision.asc(), orm.Action.action_id.asc())
                )
            ).all()
        return [_action_from_row(row) for row in rows]

    async def execute_plan(
        self,
        event_id: str,
        *,
        plan_revision: int | None = None,
        operator: str = _EXECUTION_OPERATOR,
    ) -> ExecutionSummary:
        assert_action_execution_not_frozen()
        await self.reconcile_stale_executions(limit=20, event_id=event_id)
        revision = plan_revision or await self._current_revision(event_id)
        immediate = await self._load_claimable_actions(event_id, revision)
        if not immediate:
            await self._state_machine.transition(
                event_id,
                EventStatus.VERIFYING,
                operator=operator,
                reason="execute_plan:no_immediate_actions",
            )
            return await self._build_summary(event_id, revision)

        for action in immediate:
            try:
                await self.execute_action(action.action_id, operator=operator)
            except SoftTimeLimitExceeded:
                # ISSUE-314: task/intent owns soft-limit terminal outcome; do not
                # continue sibling actions or outbox writeback after soft-limit.
                raise
            except Exception:
                logger.exception(
                    "execute_plan action failed event=%s action=%s",
                    event_id,
                    action.action_id,
                )
        await self._sync.process_ready_outboxes(limit=len(immediate) + 1)
        return await self._build_summary(event_id, revision)

    async def execute_action(
        self, action_id: str, *, operator: str = _EXECUTION_OPERATOR
    ) -> Action:
        current = await self._load_action(action_id)
        if current.execution_owner is None:
            return current
        claimed = await self._claim_action(action_id)
        await self._sync_execution_substate(
            claimed.event_id,
            ExecutionSubstate.WAITING_EXECUTION,
        )
        try:
            if claimed.execution_owner is None:
                await self._restore_approved_ownerless(action_id)
            elif claimed.execution_owner is ExecutionOwner.XDR_MANAGED:
                await self._execute_xdr_managed(claimed, operator=operator)
            elif claimed.execution_owner is ExecutionOwner.DIRECT_TOOL:
                await self._execute_direct_tool(claimed, operator=operator)
            else:
                raise ValidationError(
                    "action missing execution_owner",
                    details={"action_id": action_id},
                )
        except SoftTimeLimitExceeded:
            # Preserve ambiguous/in-flight action state for the task owner.
            raise
        except Exception:
            await self._fail_executing_action(action_id)
            raise
        finally:
            await self._sync_execution_substate(claimed.event_id, ExecutionSubstate.NONE)
        async with self._session_factory() as session:
            row = await session.get(orm.Action, action_id)
            assert row is not None
            return _action_from_row(row)

    async def resolve_unknown(
        self,
        action_id: str,
        resolution: str,
        *,
        principal: str,
        comment: str,
        evidence_ref: str | None = None,
        operation_id: str | None = None,
    ) -> Action:
        mapping = {
            "mark_success": ActionStatus.SUCCESS,
            "manual_confirmed": ActionStatus.SUCCESS,
            "mark_failed": ActionStatus.FAILED,
            "success": ActionStatus.SUCCESS,
            "partial_success": ActionStatus.PARTIAL_SUCCESS,
            "failed": ActionStatus.FAILED,
        }
        if resolution not in mapping:
            raise ValidationError(
                "unsupported action resolution",
                details={"resolution": resolution},
            )
        target = mapping[resolution]
        event_id: str
        should_dispatch = False
        resume_intent_id: str | None = None
        already_resolved = False
        async with self._session_factory() as session:
            async with session.begin():
                row = await session.get(orm.Action, action_id, with_for_update=True)
                if row is None:
                    raise EventNotFoundError(
                        f"action not found: {action_id}",
                        details={"action_id": action_id},
                    )
                current = ActionStatus(row.status)
                event_id = row.event_id
                if current is ActionStatus.UNKNOWN and row.execution_job_id:
                    pending = await session.scalar(
                        select(
                            select(orm.Action.action_id)
                            .where(orm.Action.action_id == action_id, waiting_for_effect())
                            .exists()
                        )
                    )
                    if pending:
                        raise ValidationError(
                            "该命令已受理且效果读回超期，须等待独立查单，不能手工替代执行证据"
                        )
                if current is not ActionStatus.UNKNOWN:
                    # ISSUE-277: idempotent replay of a completed adjudication may
                    # still need to re-schedule a durable resume intent.
                    if current is target:
                        already_resolved = True
                    else:
                        raise InvalidStateTransitionError(
                            "resolve_unknown requires UNKNOWN action",
                            current=current,
                            target=target,
                        )
                else:
                    validate_action_status_transition(
                        ActionCategory(row.action_category),
                        current,
                        target,
                    )
                    row.status = target.value
                    row.executed_at = datetime.now(UTC)
                    row.updated_at = datetime.now(UTC)
                    session.add(
                        orm.EventAuditLog(
                            event_id=row.event_id,
                            from_status=current.value,
                            to_status=target.value,
                            operator=principal,
                            reason=f"resolve_unknown:{resolution}:{comment}",
                        )
                    )
                    if self._manual_resolution is not None:
                        from app.services.manual_resolution_service import (
                            RESOLUTION_SOURCE_ACTION_UNKNOWN,
                            SUBJECT_KIND_ACTION,
                        )

                        try:
                            create_resume = (
                                self._manual_resolution.create_or_replay_resume_intent_in_session
                            )
                            resume_intent = await create_resume(
                                session,
                                event_id,
                                resolution_source=RESOLUTION_SOURCE_ACTION_UNKNOWN,
                                subject_kind=SUBJECT_KIND_ACTION,
                                subject_id=action_id,
                                resolution=resolution,
                                principal=principal,
                                comment=comment,
                                evidence_ref=evidence_ref,
                                operation_id=operation_id,
                            )
                            should_dispatch = True
                            resume_intent_id = resume_intent.intent_id
                        except ValidationError as exc:
                            # Not on MANUAL_RESOLUTION hold — adjudication still succeeds.
                            logger.info(
                                "resolve_unknown skipped resume intent action=%s: %s",
                                action_id,
                                exc,
                            )
        if already_resolved and self._manual_resolution is not None:
            from app.core.errors import IdempotencyKeyReuseError
            from app.services.manual_resolution_service import (
                RESOLUTION_SOURCE_ACTION_UNKNOWN,
                SUBJECT_KIND_ACTION,
            )

            try:
                resume_intent = await self._manual_resolution.create_or_replay_resume_intent(
                    event_id,
                    resolution_source=RESOLUTION_SOURCE_ACTION_UNKNOWN,
                    subject_kind=SUBJECT_KIND_ACTION,
                    subject_id=action_id,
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
                resume_intent_id = None
                if await self._manual_resolution.has_schedulable_intent(event_id):
                    should_dispatch = True
        if should_dispatch and self._manual_resolution is not None:
            self._manual_resolution.schedule_dispatch(
                event_id=event_id,
                intent_id=resume_intent_id,
                trigger="resolve_action_unknown",
            )
        async with self._session_factory() as session:
            row = await session.get(orm.Action, action_id)
            assert row is not None
            return _action_from_row(row)

    async def _attach_existing_job(
        self,
        session: AsyncSession,
        action: Action,
        job_row: orm.ActionExecutionJob,
        *,
        now: datetime,
        operator: str = _EXECUTION_OPERATOR,
    ) -> None:
        """ISSUE-220: a job already exists for this idempotency_key — attach it
        instead of creating a duplicate job or re-invoking the Provider.

        Terminal jobs drive the action to the mapped status.  Non-terminal
        (QUEUED/RUNNING, e.g. after lease reclaim) jobs cannot prove whether
        the Provider already produced a side-effect, so the action is moved to
        UNKNOWN for human confirmation instead of blindly re-executing.
        """
        action_row = await session.get(orm.Action, action.action_id, with_for_update=True)
        locked_job = await session.get(
            orm.ActionExecutionJob, job_row.job_id, with_for_update=True, populate_existing=True
        )
        if (
            action_row is None
            or locked_job is None
            or locked_job.event_id != action_row.event_id
            or locked_job.action_id != action_row.action_id
            or action_row.event_id != action.event_id
            or action_row.execution_job_id not in {None, locked_job.job_id}
            or action_row.idempotency_key not in {None, locked_job.idempotency_key}
            or (
                action_row.execution_owner == ExecutionOwner.XDR_MANAGED.value
                and locked_job.idempotency_key
                != (action_row.idempotency_key or f"{action_row.action_id}:xdr")
            )
            or action_row.provider_name not in {None, locked_job.provider_name}
            or (
                get_settings().disposition_adapter_kind.strip().lower() == "adapter"
                and locked_job.provider_name != action.provider_name
            )
        ):
            raise ValidationError("幂等键已被其他事件、动作或适配器占用")
        job_row = locked_job
        action_row.execution_job_id = job_row.job_id
        if await _has_active_outbox(session, action_row.action_id, include_readback=True):
            return
        current = ActionStatus(action_row.status)
        job_status = ExecutionJobStatus(job_row.status)
        if job_status is ExecutionJobStatus.UNKNOWN or job_status not in {
            ExecutionJobStatus.QUEUED,
            ExecutionJobStatus.RUNNING,
        }:
            target = _map_job_to_action_status(job_status)
            if target is not current:
                validate_action_status_transition(
                    ActionCategory(action_row.action_category),
                    current,
                    target,
                )
                action_row.status = target.value
                action_row.executed_at = now
                action_row.updated_at = now
                session.add(
                    orm.EventAuditLog(
                        event_id=action_row.event_id,
                        from_status=current.value,
                        to_status=target.value,
                        operator=operator,
                        reason="duplicate_idempotency_key_reclaim:attached_terminal_job",
                    )
                )
            return
        # QUEUED / RUNNING: cannot safely re-execute — require human resolution.
        validate_action_status_transition(
            ActionCategory(action_row.action_category),
            current,
            ActionStatus.UNKNOWN,
        )
        action_row.status = ActionStatus.UNKNOWN.value
        action_row.updated_at = now
        session.add(
            orm.EventAuditLog(
                event_id=action_row.event_id,
                from_status=current.value,
                to_status=ActionStatus.UNKNOWN.value,
                operator=operator,
                reason="duplicate_idempotency_key_reclaim:attached_existing_job",
            )
        )

    async def _execute_xdr_managed(self, action: Action, *, operator: str) -> None:
        from app.services.approval_engine import has_registered_provider

        job_id = new_job_id()
        settings = get_settings()
        provider = self._xdr_job_provider_name()
        if (
            settings.disposition_adapter_kind.strip().lower() == "adapter"
            or has_registered_provider(action)
        ) and action.provider_name != provider:
            raise ValidationError("已批准的执行方与当前适配器不一致")
        lease_seconds = settings.action_execution_lease_seconds
        now = datetime.now(UTC)
        locator, source_record_id = await self._resolve_source(action)
        command = self._factory.build_entity_action_submit(
            action,
            source_locator=locator,
            source_concurrency_token=await self._current_concurrency_token(source_record_id),
            operator_id=operator,
            disposition_id=new_disposition_id(),
            writeback_id="pending",
            # ISSUE-231: align with EventDispositionService — the guard resolves
            # approved_action_ids by plan_revision (= closure_cycle); hardcoding
            # 1 broke replan (rev>=2) enqueues (fail-closed reject).
            closure_cycle=int(action.plan_revision),
            entity_action_code=entity_action_code_for(action),
        )
        idempotency_key = action.idempotency_key or f"{action.action_id}:xdr"
        async with self._session_factory() as session:
            async with session.begin():
                existing_job = await session.scalar(
                    select(orm.ActionExecutionJob).where(
                        orm.ActionExecutionJob.idempotency_key == idempotency_key
                    )
                )
                if existing_job is not None:
                    # ISSUE-220: one authoritative job per idempotency_key —
                    # attach the existing job instead of enqueuing a duplicate
                    # command / invoking the Provider a second time.
                    await self._attach_existing_job(
                        session, action, existing_job, now=now, operator=operator
                    )
                    return
                # ISSUE-220: a concurrent activation of a *different* action
                # sharing this idempotency_key may insert first; ON CONFLICT
                # makes the loser re-attach instead of surfacing an
                # IntegrityError / FAILED action.
                stmt = (
                    pg_insert(orm.ActionExecutionJob)
                    .values(
                        job_id=job_id,
                        event_id=action.event_id,
                        action_id=action.action_id,
                        provider_name=provider,
                        idempotency_key=idempotency_key,
                        status=ExecutionJobStatus.RUNNING.value,
                        claimed_by=operator,
                        lease_expires_at=now + timedelta(seconds=lease_seconds),
                        attempt=1,
                        started_at=now,
                    )
                    .on_conflict_do_nothing(index_elements=["idempotency_key"])
                    .returning(orm.ActionExecutionJob.job_id)
                )
                inserted_job_id = (await session.execute(stmt)).scalar_one_or_none()
                if inserted_job_id is None:
                    existing = await session.scalar(
                        select(orm.ActionExecutionJob).where(
                            orm.ActionExecutionJob.idempotency_key == idempotency_key
                        )
                    )
                    assert existing is not None
                    await self._attach_existing_job(
                        session, action, existing, now=now, operator=operator
                    )
                    return
                action_row = await session.get(orm.Action, action.action_id, with_for_update=True)
                assert action_row is not None
                action_row.execution_job_id = job_id
                await self._sync.enqueue_command(
                    session,
                    command=command,
                    event_id=action.event_id,
                    source_record_id=source_record_id,
                )

    async def _execute_direct_tool(self, action: Action, *, operator: str) -> None:
        # Contract: Job is created as RUNNING + lease (not QUEUED-first).
        # Doc: models/execution.py module docstring.
        # Crash recovery: lease reclaim (ISSUE-173) + idempotency.
        # Verified by: tests/test_services/test_action_execution_lease_reclaim_unit.py
        #              tests/test_services/test_action_execution.py
        # Do NOT change back to QUEUED without updating reclaim state set & recovery matrix.
        job_id = new_job_id()
        idempotency_key = action.idempotency_key or f"{action.action_id}:direct"
        settings = get_settings()
        lease_seconds = settings.action_execution_lease_seconds
        now = datetime.now(UTC)
        # ISSUE-231/SUS-304: execution_result_record is enqueued only after the
        # action has reached SUCCESS, by which time resolve_approved_action_ids
        # (APPROVED|EXECUTING) returns an empty set.  Resolve the approved
        # snapshot up front — the action is still EXECUTING here, so the
        # snapshot legitimately includes it via the active set — and pass it
        # explicitly at enqueue time instead of re-resolving.
        approved_snapshot: list[str] | None = None
        if action.writeback_applicable:
            async with self._session_factory() as snapshot_session:
                approved_snapshot = await resolve_approved_action_ids(
                    snapshot_session,
                    event_id=action.event_id,
                    plan_revision=int(action.plan_revision),
                )
        async with self._session_factory() as session:
            async with session.begin():
                existing_job = await session.scalar(
                    select(orm.ActionExecutionJob).where(
                        orm.ActionExecutionJob.idempotency_key == idempotency_key
                    )
                )
                if existing_job is not None:
                    # ISSUE-220: one authoritative job per idempotency_key —
                    # attach the existing job and never re-invoke the Provider
                    # (the Provider may already have produced a side-effect).
                    await self._attach_existing_job(
                        session, action, existing_job, now=now, operator=operator
                    )
                    return
                # ISSUE-220: concurrent loser (different action, same key)
                # re-attaches instead of hitting an IntegrityError / FAILED.
                stmt = (
                    pg_insert(orm.ActionExecutionJob)
                    .values(
                        job_id=job_id,
                        event_id=action.event_id,
                        action_id=action.action_id,
                        provider_name=self._direct_tool_job_provider_name(action),
                        idempotency_key=idempotency_key,
                        status=ExecutionJobStatus.RUNNING.value,
                        claimed_by=operator,
                        lease_expires_at=now + timedelta(seconds=lease_seconds),
                        attempt=1,
                        started_at=now,
                    )
                    .on_conflict_do_nothing(index_elements=["idempotency_key"])
                    .returning(orm.ActionExecutionJob.job_id)
                )
                inserted_job_id = (await session.execute(stmt)).scalar_one_or_none()
                if inserted_job_id is None:
                    existing = await session.scalar(
                        select(orm.ActionExecutionJob).where(
                            orm.ActionExecutionJob.idempotency_key == idempotency_key
                        )
                    )
                    assert existing is not None
                    await self._attach_existing_job(
                        session, action, existing, now=now, operator=operator
                    )
                    return
                action_row = await session.get(orm.Action, action.action_id, with_for_update=True)
                assert action_row is not None
                action_row.execution_job_id = job_id
        await self._executor.call(
            action.tool_name,
            dict(action.parameters or {}),
            action.event_id,
            action_id=action.action_id,
            execution_job_id=job_id,
            idempotency_key=idempotency_key,
            execution_owner=ExecutionOwner.DIRECT_TOOL,
        )
        job = await self._finalize_mock_direct_tool_job(job_id)
        if job is None:
            return
        terminal = job.status
        async with self._session_factory() as session:
            async with session.begin():
                action_row = await session.get(orm.Action, action.action_id, with_for_update=True)
                assert action_row is not None
                current = ActionStatus(action_row.status)
                target = _map_job_to_action_status(terminal)
                if target is not current:
                    validate_action_status_transition(
                        ActionCategory(action_row.action_category),
                        current,
                        target,
                    )
                    action_row.status = target.value
                    action_row.executed_at = datetime.now(UTC)
        if action.writeback_applicable and terminal in {
            ExecutionJobStatus.SUCCESS,
            ExecutionJobStatus.PARTIAL_SUCCESS,
        }:
            locator, source_record_id = await self._resolve_source(action)
            command = self._factory.build_execution_result_record(
                action,
                job,
                source_locator=locator,
                source_concurrency_token=await self._current_concurrency_token(source_record_id),
                operator_id=operator,
                disposition_id=new_disposition_id(),
                # ISSUE-231: align with EventDispositionService — the guard
                # resolves approved_action_ids by plan_revision; hardcoding 1
                # broke replan (rev>=2) execution-result enqueues.
                closure_cycle=int(action.plan_revision),
            )
            async with self._session_factory() as session:
                async with session.begin():
                    await self._sync.enqueue_command(
                        session,
                        command=command,
                        event_id=action.event_id,
                        source_record_id=source_record_id,
                        # SUS-304: the action is already SUCCESS here, so pass
                        # the approved snapshot resolved while it was EXECUTING
                        # instead of letting the guard resolve an empty set.
                        guard_context=(
                            {"approved_action_ids": approved_snapshot}
                            if approved_snapshot is not None
                            else None
                        ),
                    )

    async def _finalize_mock_direct_tool_job(self, job_id: str) -> ActionExecutionJob | None:
        """Run mock async Provider jobs to terminal before writeback enqueue (ISSUE-059 P0)."""
        job = await self._job_store.get_job(job_id)
        if job is None:
            return None
        if job.status not in {ExecutionJobStatus.QUEUED, ExecutionJobStatus.RUNNING}:
            return job
        settings = get_settings()
        if not is_mock_tool_mode(settings.tool_mode) or not settings.simulation_enabled:
            return job
        from app.providers.tools.mock_provider import get_mock_tool_provider

        completed = await get_mock_tool_provider().run_job(job_id)
        await self._job_store.cas_update_job(job_id, completed, expected_status=job.status)
        return completed

    async def _claim_action(self, action_id: str) -> Action:
        from app.services.approval_engine import (
            _latest_approval,
            approval_evidence_issue,
            approved_for_dispatch,
            expire_approval,
            lock_review_event,
        )

        async with self._session_factory() as session:
            async with session.begin():
                await lock_review_event(session, action_id)
                row = await session.get(orm.Action, action_id, with_for_update=True)
                if row is None:
                    raise EventNotFoundError(
                        f"action not found: {action_id}",
                        details={"action_id": action_id},
                    )
                action = _action_from_row(row)

                approval = await _latest_approval(session, row)
                if not approved_for_dispatch(action, approval):
                    raise ValidationError("执行缺少有效的当前适配器审批")
                approval_detail = approval.detail if approval and approval.decided_at else None
                validate_approval_binding(action, approval_detail)
                if action.status is not ActionStatus.APPROVED:
                    raise InvalidStateTransitionError(
                        "action is not claimable",
                        current=action.status,
                        target=ActionStatus.EXECUTING,
                    )
                if action.execution_phase is ActionExecutionPhase.POST_VERIFY:
                    raise ValidationError(
                        "POST_VERIFY actions must remain APPROVED until ISSUE-059A",
                        details={
                            "action_id": action_id,
                            "execution_phase": action.execution_phase.value,
                        },
                    )
                if action.tool_name == TERMINAL_DISPOSITION_TOOL:
                    raise ValidationError(
                        "POST_VERIFY deferred actions are not executed by execute_plan",
                        details={"action_id": action_id},
                    )
                if action.execution_phase is not ActionExecutionPhase.IMMEDIATE:
                    raise ValidationError(
                        "only IMMEDIATE actions are claimable in execute_plan",
                        details={"action_id": action_id},
                    )
                if action.superseded_by_revision is not None:
                    raise ValidationError(
                        "superseded action cannot be claimed",
                        details={"action_id": action_id},
                    )
                if action.action_category not in {
                    ActionCategory.RESPONSE,
                    ActionCategory.ROLLBACK,
                }:
                    raise ValidationError(
                        "only response/rollback actions are executable",
                        details={"action_id": action_id},
                    )
                if action.writeback_applicable and (
                    action.writeback_readiness is not WritebackReadiness.READY
                    or action.disposition_source_ref is None
                ):
                    raise ValidationError(
                        "action writeback readiness blocks execution",
                        details={
                            "action_id": action_id,
                            "writeback_readiness": action.writeback_readiness.value,
                        },
                    )
                issue = (
                    await approval_evidence_issue(session, action, approval)
                    if approval is not None
                    else None
                )
                if issue and approval is not None:
                    # 只撤销尚无任务的批准。已经出站或租约恢复的命令不得改写已受理事实。
                    used = await session.scalar(
                        select(
                            exists().where(orm.ActionExecutionJob.action_id == action_id)
                            | exists().where(orm.DispositionOutbox.action_id == action_id)
                        )
                    )
                    if row.execution_job_id is None and not used:
                        now = datetime.now(UTC)
                        expire_approval(approval, issue, now)
                        validate_action_status_transition(
                            action.action_category, action.status, ActionStatus.SUPERSEDED
                        )
                        row.status = ActionStatus.SUPERSEDED.value
                        row.writeback_block_reason = issue
                        row.updated_at = now
                else:
                    await self._validate_claim_preconditions(session, action)
                    validate_action_status_transition(
                        action.action_category,
                        ActionStatus.APPROVED,
                        ActionStatus.EXECUTING,
                    )
                    row.status = ActionStatus.EXECUTING.value
                    row.updated_at = datetime.now(UTC)
                    return _action_from_row(row)

        raise ValidationError("审批证据已变化，须重新预览", details={"reason": issue})

    async def _load_claimable_actions(self, event_id: str, revision: int) -> list[Action]:
        async with self._session_factory() as session:
            rows = (
                await session.scalars(
                    select(orm.Action).where(
                        orm.Action.event_id == event_id,
                        orm.Action.plan_revision == revision,
                        orm.Action.status == ActionStatus.APPROVED.value,
                        orm.Action.execution_phase == ActionExecutionPhase.IMMEDIATE.value,
                        orm.Action.superseded_by_revision.is_(None),
                        orm.Action.action_category.in_(
                            (
                                ActionCategory.RESPONSE.value,
                                ActionCategory.ROLLBACK.value,
                            )
                        ),
                        orm.Action.execution_owner.is_not(None),
                    )
                )
            ).all()
        return [_action_from_row(row) for row in rows]

    async def _load_action(self, action_id: str) -> Action:
        async with self._session_factory() as session:
            row = await session.get(orm.Action, action_id)
            if row is None:
                raise EventNotFoundError(
                    f"action not found: {action_id}",
                    details={"action_id": action_id},
                )
            return _action_from_row(row)

    async def _restore_approved_ownerless(self, action_id: str) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                row = await session.get(orm.Action, action_id, with_for_update=True)
                if row is None:
                    return
                current = ActionStatus(row.status)
                if current is not ActionStatus.EXECUTING:
                    return
                validate_action_status_transition(
                    ActionCategory(row.action_category),
                    current,
                    ActionStatus.APPROVED,
                    action_level=ActionLevel(row.action_level),
                    has_approval_evidence=True,
                    lease_expired_reclaim=True,
                )
                row.status = ActionStatus.APPROVED.value
                row.updated_at = datetime.now(UTC)

    async def _current_revision(self, event_id: str) -> int:
        async with self._session_factory() as session:
            value = await session.scalar(
                select(func.max(orm.Action.plan_revision)).where(orm.Action.event_id == event_id)
            )
        return int(value or 1)

    async def _validate_claim_preconditions(
        self,
        session: AsyncSession,
        action: Action,
    ) -> None:
        assert_writeback_side_effects_allowed(
            action_id=action.action_id,
            execution_owner=action.execution_owner,
        )
        if action.disposition_source_ref is None:
            if action.writeback_applicable or action.execution_owner is ExecutionOwner.XDR_MANAGED:
                raise ValidationError(
                    "action missing disposition_source_ref at claim time",
                    details={"action_id": action.action_id},
                )
            return
        locator = SourceObjectLocator.model_validate(action.disposition_source_ref)
        source = await session.scalar(
            select(orm.SourceObject).where(
                orm.SourceObject.source_product == locator.source_product,
                orm.SourceObject.source_tenant_id == locator.source_tenant_id,
                orm.SourceObject.connector_id == locator.connector_id,
                orm.SourceObject.source_kind == locator.source_kind.value,
                orm.SourceObject.source_object_id == locator.source_object_id,
            )
        )
        if source is None:
            raise ValidationError(
                "source object not found at claim time",
                details={"action_id": action.action_id},
            )

    async def _resolve_source(self, action: Action) -> tuple[SourceObjectLocator, str]:
        if action.disposition_source_ref is None:
            raise ValidationError(
                "action missing disposition_source_ref",
                details={"action_id": action.action_id},
            )
        locator = SourceObjectLocator.model_validate(action.disposition_source_ref)
        async with self._session_factory() as session:
            row = await session.scalar(
                select(orm.SourceObject.source_record_id).where(
                    orm.SourceObject.source_product == locator.source_product,
                    orm.SourceObject.source_tenant_id == locator.source_tenant_id,
                    orm.SourceObject.connector_id == locator.connector_id,
                    orm.SourceObject.source_kind == locator.source_kind.value,
                    orm.SourceObject.source_object_id == locator.source_object_id,
                )
            )
        if row is None:
            raise ValidationError(
                "source object not found for action",
                details={"action_id": action.action_id},
            )
        return locator, str(row)

    async def _current_concurrency_token(self, source_record_id: str) -> str | None:
        async with self._session_factory() as session:
            row = await session.get(orm.SourceObject, source_record_id)
        return row.current_concurrency_token if row is not None else None

    async def _sync_execution_substate(
        self,
        event_id: str,
        substate: ExecutionSubstate,
    ) -> None:
        if self._workflow_runtime is None:
            return
        async with self._session_factory() as session:
            row = await session.get(orm.SecurityEvent, event_id)
            if row is None:
                return
            event_status = EventStatus(row.status)
        await self._workflow_runtime.set_execution_substate(
            event_id,
            substate,
            event_status=event_status,
        )

    async def _fail_executing_action(self, action_id: str) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                row = await session.get(orm.Action, action_id, with_for_update=True)
                if row is None:
                    return
                current = ActionStatus(row.status)
                if current is not ActionStatus.EXECUTING:
                    return
                validate_action_status_transition(
                    ActionCategory(row.action_category),
                    current,
                    ActionStatus.FAILED,
                )
                row.status = ActionStatus.FAILED.value
                row.executed_at = datetime.now(UTC)
                row.updated_at = datetime.now(UTC)

    async def reconcile_stale_executions(
        self,
        *,
        limit: int = 20,
        event_id: str | None = None,
    ) -> int:
        """Reclaim lease-expired execution jobs and stale EXECUTING actions (ISSUE-173)."""
        return await reconcile_stale_executions_for_event(
            self._session_factory,
            event_id=event_id,
            limit=limit,
        )

    async def _reclaim_stale_job_row(
        self,
        session: AsyncSession,
        job_row: orm.ActionExecutionJob,
        *,
        now: datetime,
        max_attempts: int,
    ) -> bool:
        return await _reclaim_stale_job_row(
            session,
            job_row,
            now=now,
            max_attempts=max_attempts,
        )

    async def _reclaim_stale_executing_action(
        self,
        session: AsyncSession,
        action_row: orm.Action,
        *,
        now: datetime,
        lease_seconds: float,
        max_attempts: int,
    ) -> bool:
        return await _reclaim_stale_executing_action(
            session,
            action_row,
            now=now,
            lease_seconds=lease_seconds,
            max_attempts=max_attempts,
        )

    async def _build_summary(self, event_id: str, plan_revision: int) -> ExecutionSummary:
        async with self._session_factory() as session:
            actions = (
                await session.scalars(
                    select(orm.Action).where(
                        orm.Action.event_id == event_id,
                        orm.Action.plan_revision == plan_revision,
                    )
                )
            ).all()
            jobs = (
                await session.scalars(
                    select(orm.ActionExecutionJob).where(
                        orm.ActionExecutionJob.event_id == event_id
                    )
                )
            ).all()
            outboxes = (
                await session.scalars(
                    select(orm.DispositionOutbox).where(orm.DispositionOutbox.event_id == event_id)
                )
            ).all()
            targets_by_job = await load_target_results_by_job_ids(session, list(jobs))
            writeback_summary = await self._context_store.get(event_id, "writeback_summary")
        writeback_counts: Counter[str] = Counter()
        writeback_ids: list[str] = []
        for outbox in outboxes:
            writeback_ids.append(outbox.writeback_id)
            if outbox.latest_writeback_status:
                writeback_counts[outbox.latest_writeback_status] += 1
        counts = Counter(ActionStatus(row.status).value for row in actions)
        domain_jobs = [
            job_from_row(job, target_results=targets_by_job.get(job.job_id, [])) for job in jobs
        ]
        jobs_by_action = {job.action_id: job for job in domain_jobs}
        action_views = [
            ExecutionActionView(
                action_id=row.action_id,
                action_status=ActionStatus(row.status),
                execution_phase=ActionExecutionPhase(row.execution_phase),
                writeback_required=bool(row.writeback_required),
                writeback_applicable=bool(row.writeback_applicable),
                writeback_readiness=WritebackReadiness(row.writeback_readiness),
                writeback_status=(
                    WritebackStatus(row.writeback_status) if row.writeback_status else None
                ),
                target_results=(
                    jobs_by_action[row.action_id].target_results
                    if row.action_id in jobs_by_action
                    else []
                ),
            )
            for row in actions
        ]
        summary = ExecutionSummary(
            event_id=event_id,
            plan_revision=plan_revision,
            action_counts=dict(counts),
            jobs=domain_jobs,
            actions=action_views,
            writeback_counts=dict(writeback_counts),
            writeback_ids=writeback_ids,
            writeback_summary=writeback_summary,
            updated_at=datetime.now(UTC),
        )
        await self._context_store.set(
            event_id,
            "execution_summary",
            summary.model_dump(mode="json"),
        )
        return summary


def _reclaimable_action() -> ColumnElement[bool]:
    action = orm.Action
    return and_(
        action.status == ActionStatus.EXECUTING.value,
        action.execution_phase == ActionExecutionPhase.IMMEDIATE.value,
        action.action_category.in_(_RECLAIMABLE_ACTION_CATEGORIES),
        action.action_level.in_([level.value for level in ActionLevel]),
        action.superseded_by_revision.is_(None),
        ~_outbox_barrier(action.action_id),
    )


def _execution_binding() -> ColumnElement[bool]:
    # 两张表各有事件外键，单独按 job_id 或 action_id 查找不能证明关联正确。
    action, job = orm.Action, orm.ActionExecutionJob
    return and_(
        job.job_id == action.execution_job_id,
        job.event_id == action.event_id,
        job.action_id == action.action_id,
        or_(action.provider_name.is_(None), action.provider_name == job.provider_name),
        or_(
            action.idempotency_key == job.idempotency_key,
            and_(
                action.idempotency_key.is_(None),
                or_(
                    action.execution_owner.is_distinct_from(ExecutionOwner.XDR_MANAGED.value),
                    job.idempotency_key == action.action_id + ":xdr",
                ),
            ),
        ),
    )


async def reconcile_stale_executions_for_event(
    session_factory: async_sessionmaker[AsyncSession],
    *,
    event_id: str | None = None,
    limit: int = 20,
    force: bool = False,
) -> int:
    """在同一事务内按原审批、回执、租约和作业绑定恢复执行状态。"""
    settings = get_settings()
    if limit <= 0 or (not force and not settings.action_execution_reconcile_enabled):
        return 0
    now = datetime.now(UTC)
    lease_seconds = settings.action_execution_lease_seconds
    stale_before = now - timedelta(seconds=lease_seconds)
    action, job = orm.Action, orm.ActionExecutionJob
    eligible = _reclaimable_action()
    if event_id is not None:
        eligible = and_(eligible, action.event_id == event_id)
    active = (ExecutionJobStatus.QUEUED.value, ExecutionJobStatus.RUNNING.value)
    results = tuple(status.value for status in ExecutionJobStatus if status.value not in active)
    # 先过滤阻塞项再限量，避免前一页待回执任务长期占满回收名额。
    # 内连接只锁定身份吻合的作业和动作，未创建作业的领取空窗另行处理。
    linked = (
        select(action, job)
        .join(job, _execution_binding())
        .where(
            eligible,
            or_(
                job.status.in_(results),
                and_(
                    job.status.in_(active),
                    or_(
                        job.lease_expires_at < now,
                        and_(
                            job.lease_expires_at.is_(None),
                            job.updated_at <= stale_before,
                            action.updated_at <= stale_before,
                        ),
                    ),
                ),
            ),
        )
        .order_by(job.updated_at, job.job_id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    unlinked = (
        select(action)
        .where(
            eligible,
            action.execution_job_id.is_(None),
            action.updated_at <= stale_before,
            ~select(job.job_id).where(job.action_id == action.action_id).exists(),
        )
        .order_by(action.updated_at, action.action_id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    reconciled = 0
    async with session_factory() as session, session.begin():
        for action_row, job_row in (await session.execute(linked)).all():
            if await _reclaim_stale_executing_action(
                session,
                action_row,
                now=now,
                lease_seconds=lease_seconds,
                max_attempts=settings.action_execution_max_attempts,
                job_row=job_row,
            ):
                reconciled += 1
        for unbound in (await session.scalars(unlinked)).all():
            if await _reclaim_stale_executing_action(
                session,
                unbound,
                now=now,
                lease_seconds=lease_seconds,
                max_attempts=settings.action_execution_max_attempts,
            ):
                reconciled += 1
    if reconciled:
        logger.info("reconcile_stale_executions reclaimed=%s event_id=%s", reconciled, event_id)
    return reconciled


async def _reclaim_stale_job_row(
    session: AsyncSession,
    job_row: orm.ActionExecutionJob,
    *,
    now: datetime,
    max_attempts: int,
) -> bool:
    if job_row.lease_expires_at is None or job_row.lease_expires_at >= now:
        return False
    action = await session.scalar(
        select(orm.Action)
        .join(orm.ActionExecutionJob, _execution_binding())
        .where(_reclaimable_action(), orm.ActionExecutionJob.job_id == job_row.job_id)
        .with_for_update(skip_locked=True)
    )
    if action is None:
        return False
    return await _reclaim_stale_executing_action(
        session,
        action,
        job_row=job_row,
        now=now,
        max_attempts=max_attempts,
        lease_seconds=get_settings().action_execution_lease_seconds,
    )


def _reclaim_job(
    job: orm.ActionExecutionJob, *, now: datetime, max_attempts: int, retry_allowed: bool
) -> ActionStatus:
    current = ExecutionJobStatus(job.status)
    if current not in {ExecutionJobStatus.QUEUED, ExecutionJobStatus.RUNNING}:
        return _map_job_to_action_status(current)
    # 先判断旧次数，再分配下一次。不能把刚分配的最后一次误算成已耗尽。
    if job.attempt >= max_attempts:
        target = ExecutionJobStatus.TIMED_OUT
        validate_job_status_transition(
            current, target, lease_expired_reclaim=current is ExecutionJobStatus.QUEUED
        )
        job.status = target.value
        job.provider_message = "lease_expired_max_attempts"
        job.finished_at = now
        result = ActionStatus.FAILED
    elif not retry_allowed:
        # 失去审批依据的执行不能重新入队。运行中任务结果不明，未启动任务取消领取。
        target = (
            ExecutionJobStatus.UNKNOWN
            if current is ExecutionJobStatus.RUNNING
            else ExecutionJobStatus.CANCELLED
        )
        validate_job_status_transition(current, target)
        job.status = target.value
        job.provider_message = "lease_expired_approval_unavailable"
        if target is ExecutionJobStatus.CANCELLED:
            job.finished_at = now
        result = ActionStatus.UNKNOWN
    else:
        if current is ExecutionJobStatus.RUNNING:
            validate_job_status_transition(
                current, ExecutionJobStatus.QUEUED, lease_expired_reclaim=True
            )
            job.status = ExecutionJobStatus.QUEUED.value
        job.attempt += 1
        result = ActionStatus.APPROVED
    job.claimed_by = None
    job.lease_expires_at = None
    job.updated_at = now
    return result


async def _retry_approval_current(session: AsyncSession, row: orm.Action) -> bool:
    from app.services.approval_engine import _latest_approval, approved_for_dispatch

    record = await _latest_approval(session, row)
    if record is None:
        return False
    vote = (record.detail or {}).get("idempotency")
    return bool(
        record.decided_at
        and record.operator
        and record.decision == ApprovalDecisionKind.REQUIRE_APPROVAL.value
        and record.required_level == row.action_level
        and record.event_id == row.event_id
        and record.plan_revision == row.plan_revision
        and isinstance(vote, dict)
        and vote.get("operation") == "approve"
        and approved_for_dispatch(_action_from_row(row), record)
    )


async def _reclaim_stale_executing_action(
    session: AsyncSession,
    action_row: orm.Action,
    *,
    now: datetime,
    lease_seconds: float,
    max_attempts: int,
    job_row: orm.ActionExecutionJob | None = None,
) -> bool:
    from app.services.approval_engine import has_registered_provider

    if (
        action_row.status != ActionStatus.EXECUTING.value
        or action_row.action_category not in _RECLAIMABLE_ACTION_CATEGORIES
        or action_row.execution_phase != ActionExecutionPhase.IMMEDIATE.value
        or action_row.superseded_by_revision is not None
    ):
        return False

    cutoff = now - timedelta(seconds=lease_seconds)
    if action_row.execution_job_id is not None:
        if job_row is None:
            job_row = await session.scalar(
                select(orm.ActionExecutionJob)
                .join(orm.Action, _execution_binding())
                .where(orm.Action.action_id == action_row.action_id)
                .with_for_update(skip_locked=True)
            )
        if job_row is None:
            return False
        if job_row.status in {ExecutionJobStatus.QUEUED.value, ExecutionJobStatus.RUNNING.value}:
            if job_row.lease_expires_at is None:
                if max(action_row.updated_at, job_row.updated_at) > cutoff:
                    return False
            elif job_row.lease_expires_at >= now:
                return False
    elif action_row.updated_at > cutoff or await session.scalar(
        select(orm.ActionExecutionJob.job_id)
        .where(orm.ActionExecutionJob.action_id == action_row.action_id)
        .limit(1)
    ):
        return False

    # 行锁获取后使用新的语句快照再查一遍，覆盖候选查询期间刚归档的回执。
    if await _has_active_outbox(session, action_row.action_id, include_readback=True):
        return False

    level = ActionLevel(action_row.action_level)
    may_retry = job_row is None or (
        job_row.status in {ExecutionJobStatus.QUEUED.value, ExecutionJobStatus.RUNNING.value}
        and job_row.attempt < max_attempts
    )
    requires_approval = level not in AUTO_APPROVABLE_ACTION_LEVELS or (
        action_row.execution_owner == ExecutionOwner.XDR_MANAGED.value
        and (
            get_settings().disposition_adapter_kind.strip().lower() == "adapter"
            or has_registered_provider(action_row)
        )
    )
    approved = (
        may_retry and requires_approval and await _retry_approval_current(session, action_row)
    )
    retry_allowed = not requires_approval or approved
    if job_row is None:
        target = ActionStatus.APPROVED if retry_allowed else ActionStatus.UNKNOWN
    else:
        target = _reclaim_job(
            job_row, now=now, max_attempts=max_attempts, retry_allowed=retry_allowed
        )

    validate_action_status_transition(
        ActionCategory(action_row.action_category),
        ActionStatus.EXECUTING,
        target,
        action_level=level,
        has_approval_evidence=approved,
        lease_expired_reclaim=target is ActionStatus.APPROVED,
    )
    action_row.status = target.value
    action_row.updated_at = now
    if target is ActionStatus.APPROVED:
        action_row.execution_job_id = None
    elif target is not ActionStatus.UNKNOWN:
        action_row.executed_at = (job_row.finished_at if job_row else None) or now
    return True


def _map_job_to_action_status(status: ExecutionJobStatus) -> ActionStatus:
    if status is ExecutionJobStatus.SUCCESS:
        return ActionStatus.SUCCESS
    if status is ExecutionJobStatus.PARTIAL_SUCCESS:
        return ActionStatus.PARTIAL_SUCCESS
    if status in {
        ExecutionJobStatus.FAILED,
        ExecutionJobStatus.TIMED_OUT,
        ExecutionJobStatus.CANCELLED,
    }:
        return ActionStatus.FAILED
    if status is ExecutionJobStatus.UNKNOWN:
        return ActionStatus.UNKNOWN
    return ActionStatus.EXECUTING


__all__ = ["ActionExecutionService", "DbExecutionJobStore", "reconcile_stale_executions_for_event"]
