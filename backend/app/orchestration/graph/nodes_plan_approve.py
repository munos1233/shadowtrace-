"""Response planning, approval, and approval-wait LangGraph node factories."""

from __future__ import annotations

import logging
from collections.abc import Callable, Coroutine, Mapping
from typing import Any

from app.agents.response_agent import compute_template_hash, generate_response_plan_id
from app.core.errors import ValidationError
from app.models.action import TERMINAL_DISPOSITION_TOOL
from app.models.agent_io import (
    EvidenceOutput,
    ResponseAgentInput,
    ResponsePlan,
    ResponsePlanGeneratedBy,
    RiskAssessment,
)
from app.models.enums import (
    ActionCategory,
    ActionExecutionPhase,
    ActionLevel,
    ActionStatus,
    DispositionPolicy,
    EventStatus,
    ExecutionOwner,
    ExecutionSubstate,
    FinalVerdict,
    SourceDisposition,
    WritebackReadiness,
)
from app.models.workflow import TransitionContext
from app.orchestration.graph.state import (
    NODE_APPROVAL,
    NODE_APPROVAL_WAIT,
    NODE_RESPONSE,
    GraphDeps,
    _patch_state,
    _persist_degraded_flag,
    _plan_revision_from_state,
    _read_db_event_status,
    _trace,
    _transition_status,
)
from app.orchestration.graph_state import InvestigationState
from app.services.action_mapper import action_from_orm
from app.services.agent_task_coordinator import run_response_plan_with_ledger
from app.services.report_input_builder import refresh_response_plan_snapshot
from app.services.tenant_resolution import resolve_tenant_id

logger = logging.getLogger(__name__)


async def _load_prebuilt_disposition_response_plan(
    session_factory: Any,
    event_id: str,
) -> tuple[ResponsePlan, int] | None:
    """Project the APPROVED deferred terminal Action from ``begin_disposition_only``.

    Returns ``None`` when the trusted prebuilt action is missing or ambiguous.
    """
    from sqlalchemy import select

    from app.db import models as orm

    async with session_factory() as session:
        rows = (
            await session.scalars(
                select(orm.Action).where(
                    orm.Action.event_id == event_id,
                    orm.Action.action_category == ActionCategory.RESPONSE.value,
                    orm.Action.execution_phase == ActionExecutionPhase.POST_VERIFY.value,
                    orm.Action.tool_name == TERMINAL_DISPOSITION_TOOL,
                    orm.Action.status == ActionStatus.APPROVED.value,
                    orm.Action.superseded_by_revision.is_(None),
                )
            )
        ).all()
    if len(rows) != 1:
        return None
    action = action_from_orm(rows[0])
    approved_dispositions = [SourceDisposition.IGNORED]
    if not (
        action.event_id == event_id
        and action.plan_revision == 1
        and action.action_fingerprint == f"fp-disposition-only-{event_id}"
        and action.action_category is ActionCategory.RESPONSE
        and action.action_name == TERMINAL_DISPOSITION_TOOL
        and action.tool_name == TERMINAL_DISPOSITION_TOOL
        and action.action_level is ActionLevel.L2
        and action.execution_phase is ActionExecutionPhase.POST_VERIFY
        and action.activation_condition == "after_effect_resolution"
        and action.approved_operation_template_hash == compute_template_hash(approved_dispositions)
        and action.approved_terminal_dispositions == approved_dispositions
        and action.status is ActionStatus.APPROVED
        and action.execution_owner is ExecutionOwner.XDR_MANAGED
        and action.writeback_required
        and action.writeback_applicable
        and action.writeback_readiness is WritebackReadiness.READY
        and action.disposition_source_ref is not None
        and action.superseded_by_revision is None
    ):
        return None
    plan_revision = int(action.plan_revision)
    plan = ResponsePlan(
        plan_id=generate_response_plan_id(event_id, plan_revision),
        actions=[action],
        strategy_summary="disposition-only: prebuilt deferred terminal writeback",
        generated_by=ResponsePlanGeneratedBy.TEMPLATE,
    )
    return plan, plan_revision


async def _project_disposition_only_response_plan(
    services: dict[str, Any],
    state: InvestigationState,
) -> tuple[ResponsePlan, int] | None:
    """Project the canonical prebuilt plan from the authoritative Action row."""
    session_factory = services.get("session_factory")
    if session_factory is None:
        return None
    return await _load_prebuilt_disposition_response_plan(session_factory, state["event_id"])


async def _refresh_response_plan_from_orm(
    state: InvestigationState,
    services: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Align state response_plan action statuses with Action rows (ISSUE-329).

    Best-effort: a read-path failure must not fail execute/verify after
    ``execute_plan`` has already committed Action rows.
    """
    plan_raw = state.get("response_plan")
    if plan_raw is None:
        return None
    session_factory = services.get("session_factory")
    if session_factory is None:
        return None
    try:
        return await refresh_response_plan_snapshot(
            state["event_id"],
            plan_raw=plan_raw,
            session_factory=session_factory,
        )
    except Exception:
        logger.warning(
            "response_plan refresh failed event=%s",
            state.get("event_id"),
            exc_info=True,
        )
        return None


def make_response_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    response_agent = deps.response_agent
    degraded_flags = deps.degraded_flags

    async def response_node(state: InvestigationState) -> InvestigationState:
        if state.get("disposition_only_intent"):
            loaded = await _project_disposition_only_response_plan(services, state)
            if loaded is None:
                flags = await _persist_degraded_flag(
                    state,
                    "disposition_only_missing_prebuilt_action",
                    event_id=state["event_id"],
                    degraded_flags=degraded_flags,
                )
                status = await _transition_status(
                    services,
                    state,
                    EventStatus.FAILED,
                    context=TransitionContext(
                        disposition_only_intent=True,
                        final_verdict=FinalVerdict(
                            state.get("final_verdict") or FinalVerdict.FALSE_POSITIVE.value
                        ),
                        disposition_policy=DispositionPolicy.REQUIRED,
                    ),
                    reason="investigation:disposition_only_missing_prebuilt_action",
                )
                return _patch_state(
                    _trace(NODE_RESPONSE),
                    status,
                    {"halted": True, "degraded_flags": flags},
                )
            plan, plan_revision = loaded
            transition_context = TransitionContext(
                disposition_only_intent=True,
                final_verdict=FinalVerdict(
                    state.get("final_verdict") or FinalVerdict.FALSE_POSITIVE.value
                ),
                disposition_policy=DispositionPolicy.REQUIRED,
                response_actions_are_disposition_only=True,
            )
            status = await _transition_status(
                services,
                state,
                EventStatus.WAITING_APPROVAL,
                context=transition_context,
                reason="investigation:disposition_only_prebuilt_plan",
            )
            return _patch_state(
                _trace(NODE_RESPONSE),
                status,
                {
                    "response_plan": plan.model_dump(mode="json"),
                    "plan_revision": plan_revision,
                    "halted": False,
                    "needs_approval_wait": False,
                },
            )
        plan_revision = _plan_revision_from_state(state)
        response_update: dict[str, Any] = {"plan_revision": plan_revision}
        if response_agent is not None:
            risk = RiskAssessment.model_validate(state["risk_assessment"])
            evidence = (
                EvidenceOutput.model_validate(state["evidence_output"])
                if state.get("evidence_output") is not None
                else None
            )

            async def _execute_response() -> ResponsePlan:
                result = await response_agent.execute(
                    ResponseAgentInput(
                        event_id=state["event_id"],
                        risk_assessment=risk,
                        evidence_output=evidence,
                    )
                )
                if not isinstance(result, ResponsePlan):
                    raise TypeError("response_agent must return ResponsePlan")
                return result

            tenant_id = resolve_tenant_id(state.get("source_snapshot"))
            if tenant_id is None:
                context_store = services.get("context_store")
                if context_store is not None:
                    try:
                        source_snapshot = await context_store.get(
                            state["event_id"], "source_snapshot"
                        )
                        tenant_id = resolve_tenant_id(source_snapshot)
                    except Exception:
                        logger.debug(
                            "response_node tenant resolution failed for event=%s",
                            state["event_id"],
                            exc_info=True,
                        )

            if tenant_id:
                projection_fields: dict[str, Any] = {
                    "risk_assessment": state["risk_assessment"],
                }
                if state.get("evidence_output") is not None:
                    projection_fields["evidence_output"] = state["evidence_output"]
                result = await run_response_plan_with_ledger(
                    services.get("agent_task_service"),
                    services.get("agent_artifact_service"),
                    event_id=state["event_id"],
                    tenant_id=tenant_id,
                    worker_principal="investigation:workflow_graph",
                    idempotency_key=f"response-plan:{state['event_id']}:{plan_revision}",
                    plan_revision=plan_revision,
                    content_projection_service=services.get("content_projection_service"),
                    projection_fields=projection_fields,
                    execute=_execute_response,
                )
            elif services.get("agent_task_service") is not None:
                # Ledger is wired: refuse unscoped execute that would skip immutable refs.
                raise ValidationError(
                    "response_plan ledger requires tenant_id",
                    error_code="validation_error",
                    details={
                        "event_id": state["event_id"],
                        "reason": "tenant_missing",
                    },
                )
            else:
                result = await _execute_response()
            response_update["response_plan"] = result.model_dump(mode="json")
        verdict_raw = state.get("final_verdict")
        transition_context = TransitionContext(
            disposition_only_intent=bool(state.get("disposition_only_intent")),
            final_verdict=FinalVerdict(verdict_raw) if verdict_raw else None,
        )
        if response_agent is None:
            # ISSUE-218: DI missing — fail closed instead of advancing to
            # WAITING_APPROVAL on a stub.  Persist a degraded flag, transition
            # to FAILED (legal edge) and halt the graph.
            flags = await _persist_degraded_flag(
                state,
                "response_agent_miswired",
                event_id=state["event_id"],
                degraded_flags=degraded_flags,
            )
            status = await _transition_status(
                services,
                state,
                EventStatus.FAILED,
                context=transition_context,
                reason="investigation:response_stub_miswired",
            )
            return _patch_state(
                _trace(NODE_RESPONSE),
                status,
                {"halted": True, "degraded_flags": flags, **response_update},
            )
        status = await _transition_status(
            services,
            state,
            EventStatus.WAITING_APPROVAL,
            context=transition_context,
            reason="investigation:response_plan",
        )
        return _patch_state(_trace(NODE_RESPONSE), status, response_update)

    return response_node


def make_approval_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    runtime = deps.runtime
    degraded_flags = deps.degraded_flags

    async def approval_node(state: InvestigationState) -> InvestigationState:
        async def _enter_execution(plan_revision: int, *, reason: str) -> InvestigationState:
            event_id = state["event_id"]
            current = EventStatus(state.get("event_status", EventStatus.WAITING_APPROVAL.value))
            db_status = await _read_db_event_status(services, event_id)
            # L0/L1-only plans: ApprovalEngine.plan_fully_decided may already
            # have moved the host to EXECUTING_RESPONSE / REPORTING while
            # graph state still holds WAITING_APPROVAL.
            if db_status in {
                EventStatus.EXECUTING_RESPONSE,
                EventStatus.REPORTING,
            }:
                current = db_status
            await runtime.set_execution_substate(
                event_id,
                ExecutionSubstate.NONE,
                event_status=current,
            )
            update: dict[str, Any] = {
                "execution_substate": ExecutionSubstate.NONE.value,
                "needs_approval_wait": False,
                "plan_revision": plan_revision,
                "event_status": current.value,
            }
            if current is EventStatus.REPORTING:
                return _patch_state(_trace(NODE_APPROVAL), update)
            if current is not EventStatus.EXECUTING_RESPONSE:
                status = await _transition_status(
                    services,
                    state,
                    EventStatus.EXECUTING_RESPONSE,
                    reason=reason,
                )
                update.update(status)
            return _patch_state(_trace(NODE_APPROVAL), update)

        approval_engine = services.get("approval_engine")
        if approval_engine is not None:
            plan_revision = _plan_revision_from_state(state)
            if state.get("disposition_only_intent"):
                loaded = await _project_disposition_only_response_plan(services, state)
                if loaded is None:
                    flags = await _persist_degraded_flag(
                        state,
                        "disposition_only_preapproval_invalid",
                        event_id=state["event_id"],
                        degraded_flags=degraded_flags,
                    )
                    status = await _transition_status(
                        services,
                        state,
                        EventStatus.FAILED,
                        reason="investigation:disposition_only_preapproval_invalid",
                    )
                    return _patch_state(
                        _trace(NODE_APPROVAL),
                        status,
                        {"halted": True, "degraded_flags": flags},
                    )
                _, plan_revision = loaded
                return await _enter_execution(
                    plan_revision,
                    reason="investigation:disposition_only_preapproved",
                )
            risk = (
                RiskAssessment.model_validate(state["risk_assessment"])
                if state.get("risk_assessment") is not None
                else None
            )
            result = await approval_engine.evaluate_plan(
                state["event_id"],
                plan_revision,
                risk,
                disposition_confidence=state.get("confidence"),
            )
            if result.needs_wait:
                await runtime.set_execution_substate(
                    state["event_id"],
                    ExecutionSubstate.WAITING_APPROVAL,
                    event_status=EventStatus.WAITING_APPROVAL,
                )
                return _patch_state(
                    _trace(NODE_APPROVAL),
                    {
                        "execution_substate": ExecutionSubstate.WAITING_APPROVAL.value,
                        "needs_approval_wait": True,
                        "plan_revision": plan_revision,
                    },
                )
            if result.evaluated_count > 0:
                return await _enter_execution(
                    plan_revision,
                    reason="investigation:approval_decided",
                )
        else:
            # ISSUE-218: approval_engine missing — fail closed instead of
            # faking an approval decision.  Persist a degraded flag, transition
            # to FAILED (legal edge) and halt the graph.
            flags = await _persist_degraded_flag(
                state,
                "approval_engine_miswired",
                event_id=state["event_id"],
                degraded_flags=degraded_flags,
            )
            status = await _transition_status(
                services,
                state,
                EventStatus.FAILED,
                reason="investigation:approval_stub_miswired",
            )
            return _patch_state(
                _trace(NODE_APPROVAL),
                status,
                {
                    "halted": True,
                    "degraded_flags": flags,
                    "execution_substate": ExecutionSubstate.NONE.value,
                },
            )
        if state.get("needs_approval_wait"):
            await runtime.set_execution_substate(
                state["event_id"],
                ExecutionSubstate.WAITING_APPROVAL,
                event_status=EventStatus.WAITING_APPROVAL,
            )
            return _patch_state(
                _trace(NODE_APPROVAL),
                {"execution_substate": ExecutionSubstate.WAITING_APPROVAL.value},
            )
        await runtime.set_execution_substate(
            state["event_id"],
            ExecutionSubstate.NONE,
            event_status=EventStatus.WAITING_APPROVAL,
        )
        status = await _transition_status(
            services,
            state,
            EventStatus.EXECUTING_RESPONSE,
            reason="investigation:approval_cleared",
        )
        return _patch_state(
            _trace(NODE_APPROVAL),
            status,
            {"execution_substate": ExecutionSubstate.NONE.value},
        )

    return approval_node


def make_approval_wait_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    runtime = deps.runtime

    async def approval_wait_node(state: InvestigationState) -> InvestigationState:
        # Persist WAITING_APPROVAL substate and pause graph execution.
        # The graph halts here; resume_investigation() is called after
        # approve/reject API endpoints complete their decision cycle.
        # If HTTP approve already advanced the host status, WAITING_APPROVAL
        # is illegal under EXECUTING_RESPONSE — persist NONE and still halt
        # so same-lease catchup / approval_plan_resume can continue.
        event_id = state["event_id"]
        db_status = await _read_db_event_status(services, event_id)
        already_advanced = db_status in {
            EventStatus.EXECUTING_RESPONSE,
            EventStatus.REPORTING,
        }
        if already_advanced:
            assert db_status is not None
            await runtime.set_execution_substate(
                event_id,
                ExecutionSubstate.NONE,
                event_status=db_status,
            )
            logger.info(
                "approval_wait: event=%s already %s; halt for catchup",
                event_id,
                db_status.value,
            )
            return _patch_state(
                _trace(NODE_APPROVAL_WAIT),
                {
                    "halted": True,
                    "execution_substate": ExecutionSubstate.NONE.value,
                    "needs_approval_wait": False,
                    "event_status": db_status.value,
                },
            )
        await runtime.set_execution_substate(
            event_id,
            ExecutionSubstate.WAITING_APPROVAL,
            event_status=EventStatus.WAITING_APPROVAL,
        )
        logger.info(
            "approval_wait: event=%s paused for human approval",
            event_id,
        )
        return _patch_state(
            _trace(NODE_APPROVAL_WAIT),
            {
                "halted": True,
                "execution_substate": ExecutionSubstate.WAITING_APPROVAL.value,
            },
        )

    return approval_wait_node

