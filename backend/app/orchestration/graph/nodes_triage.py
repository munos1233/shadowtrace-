"""Triage, disposition-only entry, and planner LangGraph node factories."""

from __future__ import annotations

import logging
from collections.abc import Callable, Coroutine
from typing import Any, cast

from celery.exceptions import SoftTimeLimitExceeded

from app.agents.planner_agent import PlannerAgent
from app.core.errors import InvalidStateTransitionError
from app.models.agent_io import (
    ExecutionPlan,
    PlannerAgentInput,
    TriageResult,
)
from app.models.context import EventContext
from app.models.enums import (
    DispositionPolicy,
    EventStatus,
    EventType,
    FinalVerdict,
    Severity,
)
from app.models.workflow import TransitionContext
from app.orchestration.graph.state import (
    NODE_BEGIN_DISPOSITION_ONLY,
    NODE_PLANNER,
    NODE_TRIAGE,
    GraphDeps,
    _event_context_from_state,
    _event_type_from_mapping,
    _hydrate_context,
    _patch_state,
    _trace,
    _transition_status,
)
from app.orchestration.graph_state import InvestigationState
from app.orchestration.triage_input_builder import build_triage_agent_input

logger = logging.getLogger(__name__)


def _synthesized_fallback_triage(
    event_context: EventContext,
    *,
    reasoning: str,
) -> TriageResult:
    event_type = event_context.event.event_type if event_context.event is not None else None
    if event_type is None:
        event_type = _event_type_from_mapping(event_context.source_snapshot)
    if event_type is None:
        logger.warning(
            "planner fallback has no stored event_type event=%s",
            event_context.event.event_id if event_context.event is not None else "",
        )
        event_type = EventType.A1_PROCESS
    return TriageResult(
        event_type=event_type,
        severity=event_context.event.severity if event_context.event else Severity.MEDIUM,
        need_investigation=True,
        reasoning=reasoning,
        degraded=True,
    )


async def planner_node(
    event_context: EventContext,
    planner: PlannerAgent,
    *,
    disposition_only: bool = False,
) -> ExecutionPlan:
    """Generate or revise an investigation plan for the given event context.

    This is the canonical entry point for the ``planner_node`` in the
    LangGraph investigation workflow (ISSUE-048 / ISSUE-054).

    Args:
        event_context: The current ``EventContext``, which must carry at least
            a valid ``event_id`` and, for normal paths, a ``triage_result``.
        planner: A configured ``PlannerAgent`` instance (LLM client + working
            memory already injected).
        disposition_only: When ``True``, produce the deterministic single-step
            disposition-only plan instead of a full investigation plan.

    Returns:
        The generated ``ExecutionPlan`` (already persisted to
        ``EventContext.execution_plan`` via working memory).
    """
    event_id = event_context.event.event_id if event_context.event else "unknown"

    if disposition_only:
        logger.info(
            "planner_node: generating disposition-only plan for event=%s",
            event_id,
        )
        return await planner.plan_disposition_only(event_context)

    triage_data = event_context.triage_result
    triage_result: TriageResult | None = None
    if triage_data is not None:
        try:
            triage_result = TriageResult.model_validate(triage_data)
        except Exception:
            logger.warning(
                "planner_node: corrupt triage_result in EventContext for event=%s, "
                "falling back to the event's stored type",
                event_id,
                exc_info=True,
            )
            triage_result = _synthesized_fallback_triage(
                event_context,
                reasoning="triage data corrupt — using conservative rule-based plan",
            )
    else:
        logger.warning(
            "planner_node: missing triage_result for event=%s, "
            "using conservative DEFAULT_PLANS path",
            event_id,
        )
        triage_result = _synthesized_fallback_triage(
            event_context,
            reasoning="triage unavailable — using conservative rule-based plan",
        )

    if event_context.replan_count > 0:
        existing_plan_data = event_context.execution_plan
        if existing_plan_data is not None:
            try:
                previous_plan = ExecutionPlan.model_validate(existing_plan_data)
                logger.info(
                    "planner_node: revising plan for event=%s replan_count=%d",
                    event_id,
                    event_context.replan_count,
                )
                return await planner.revise(
                    event_context,
                    failure_reason=(f"replan triggered (count={event_context.replan_count})"),
                    previous_plan=previous_plan,
                )
            except SoftTimeLimitExceeded:
                raise
            except Exception:
                logger.warning(
                    "planner_node: failed to parse existing plan for revision, "
                    "falling back to fresh plan for event=%s",
                    event_id,
                    exc_info=True,
                )

    input = PlannerAgentInput(
        event_id=event_id,
        triage_result=triage_result,
    )
    return await planner.execute(input)


def make_triage_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    triage_agent = deps.triage_agent
    runtime = deps.runtime
    is_analysis_only = deps.is_analysis_only

    async def triage_graph_node(state: InvestigationState) -> InvestigationState:
        if is_analysis_only and state.get("triage_result") is not None:
            persisted = TriageResult.model_validate(state["triage_result"])
            return _patch_state(
                _trace(NODE_TRIAGE),
                {
                    "need_investigation": persisted.need_investigation,
                    "severity": persisted.severity.value,
                },
            )
        current = EventStatus(state.get("event_status", EventStatus.NEW.value))
        status_patch: InvestigationState = cast(InvestigationState, {})
        if current is EventStatus.NEW:
            status_patch = await _transition_status(
                services,
                state,
                EventStatus.TRIAGING,
                reason="investigation:triage_start",
            )
        event_context: EventContext | None = None
        context_store = services.get("context_store")
        if context_store is not None:
            try:
                event_context = await context_store.get_full_context(state["event_id"])
            except Exception:
                logger.debug(
                    "triage input: context lookup failed for event=%s",
                    state["event_id"],
                    exc_info=True,
                )
        triage_input = await build_triage_agent_input(
            state["event_id"],
            event_context=event_context,
            event_service=services.get("event_service"),
        )
        if is_analysis_only:
            triage_updates: dict[str, Any] = {}
            raw_summary = state.get("raw_event_summary")
            if raw_summary and not triage_input.raw_event_summary:
                triage_updates["raw_event_summary"] = raw_summary
            hint_entities = state.get("hint_entities")
            if hint_entities is not None:
                from app.models.entities import EntitySet

                if triage_input.hint_entities == EntitySet():
                    triage_updates["hint_entities"] = EntitySet.model_validate(hint_entities)
            if triage_updates:
                triage_input = triage_input.model_copy(update=triage_updates)
        result = await triage_agent.execute(triage_input)
        if not isinstance(result, TriageResult):
            raise TypeError("triage_agent must return TriageResult")
        update: dict[str, Any] = {
            "triage_result": result.model_dump(mode="json"),
            "need_investigation": result.need_investigation,
            "severity": result.severity.value,
        }
        await _hydrate_context(services, state["event_id"], update)
        update["event_status_update_readiness"] = (
            await runtime.get_event_status_update_readiness(state["event_id"])
        ).value
        return _patch_state(_trace(NODE_TRIAGE), {**status_patch, **update})

    return triage_graph_node


def make_begin_disposition_only_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    runtime = deps.runtime

    async def begin_disposition_only_node(
        state: InvestigationState,
    ) -> InvestigationState:
        persisted = await runtime.read_disposition_only_intent(state["event_id"])
        if not persisted:
            raise InvalidStateTransitionError(
                "disposition_only intent must be persisted by WorkflowRuntimeService"
            )
        await runtime.begin_disposition_only(state["event_id"])
        current = EventStatus(state.get("event_status", EventStatus.TRIAGING.value))
        await runtime.assert_disposition_only_transition_allowed(
            state["event_id"],
            current=current,
            target=EventStatus.PLANNING_RESPONSE,
        )
        status = await _transition_status(
            services,
            state,
            EventStatus.PLANNING_RESPONSE,
            context=TransitionContext(
                final_verdict=FinalVerdict.FALSE_POSITIVE,
                disposition_only_intent=True,
                disposition_policy=DispositionPolicy.REQUIRED,
                recommendation="close_as_fp",
            ),
            reason="disposition_only:begin",
        )
        return _patch_state(
            _trace(NODE_BEGIN_DISPOSITION_ONLY),
            status,
            {
                "disposition_only_intent": True,
                "final_verdict": FinalVerdict.FALSE_POSITIVE.value,
            },
        )

    return begin_disposition_only_node


def make_planner_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    planner_agent = deps.planner_agent
    runtime = deps.runtime

    async def planner_graph_node(state: InvestigationState) -> InvestigationState:
        assert planner_agent is not None
        persisted = await runtime.read_disposition_only_intent(state["event_id"])
        if state.get("disposition_only_intent") and not persisted:
            raise InvalidStateTransitionError(
                "forged disposition_only_intent without server persistence",
                current=state.get("event_status", EventStatus.TRIAGING.value),
                target=EventStatus.PLANNING_RESPONSE.value,
                details={"event_id": state["event_id"]},
            )
        context = _event_context_from_state(
            _patch_state(state, {"disposition_only_intent": persisted})
        )
        plan = await planner_node(
            context,
            planner_agent,
            disposition_only=persisted,
        )
        return _patch_state(
            _trace(NODE_PLANNER),
            {
                "execution_plan": plan.model_dump(mode="json"),
                "disposition_only_intent": persisted,
            },
        )

    return planner_graph_node

