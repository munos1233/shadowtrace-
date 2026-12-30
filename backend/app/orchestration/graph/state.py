"""Shared constants, protocols, routing predicates, state helpers, and ``GraphDeps``."""

from __future__ import annotations

import logging
from collections.abc import Callable, Coroutine, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, cast

from celery.exceptions import SoftTimeLimitExceeded
from langchain_core.runnables import RunnableConfig
from langgraph.graph.state import CompiledStateGraph

from app.core.config import get_settings
from app.core.errors import InvalidStateTransitionError, ValidationError
from app.core.metrics import record_graph_failed_transition_noop
from app.models.agent_io import VerificationOverallStatus
from app.models.context import EventContext
from app.models.enums import (
    ActionStatus,
    DispositionPolicy,
    EventStatus,
    EventType,
    ExecutionSubstate,
    FinalVerdict,
    Severity,
    WritebackReadiness,
)
from app.models.security_event import EventSummary
from app.models.workflow import TransitionContext
from app.orchestration.event_status_transition_retry import transition_with_bounded_retry
from app.orchestration.graph_invocation import bind_investigation_graph
from app.orchestration.graph_state import InvestigationState
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService, apply_flag_to_list
from app.services.state_machine_service import StateMachineService

logger = logging.getLogger(__name__)


@dataclass
class GraphDeps:
    """Shared injected dependencies passed to every LangGraph node factory."""

    agents: dict[str, Any]
    services: dict[str, Any]
    triage_agent: Any
    planner_agent: Any
    evidence_agent: Any
    risk_agent: Any
    report_agent: Any
    response_agent: Any
    rag_agent: Any
    graph_agent: Any
    runtime: Any
    event_service: Any
    degraded_flags: DegradedFlagService
    is_analysis_only: bool
    replan_handler: Any
    wb_handler: Any
    pending_action_resolver: Any
    writeback_status_resolver: Any
    convergence_guard: Any


async def _persist_degraded_flag(
    state: InvestigationState,
    flag_name: str,
    *,
    event_id: str,
    degraded_flags: DegradedFlagService,
) -> list[str]:
    """Persist a verify-node degraded flag to DB + EventContext and graph state."""
    try:
        return await degraded_flags.set_flag(
            event_id,
            flag_name,
            True,
            writer=_GRAPH_OPERATOR,
        )
    except Exception:
        logger.exception(
            "degraded_flag persistence failed: flag=%s event=%s — falling back to graph state",
            flag_name,
            event_id,
        )
        return apply_flag_to_list(
            list(state.get("degraded_flags") or []),
            flag_name,
            True,
        )


CompiledInvestigationGraph = CompiledStateGraph[
    InvestigationState, None, InvestigationState, InvestigationState
]

_GRAPH_OPERATOR = "InvestigationGraph"

NODE_TRIAGE = "triage_node"
NODE_BEGIN_DISPOSITION_ONLY = "begin_disposition_only_node"
NODE_MANUAL_HOLD = "manual_hold_node"
NODE_CLOSE = "close_node"
NODE_PLANNER = "planner_node"
NODE_EVIDENCE = "evidence_node"
NODE_FP_ADJUDICATION = "fp_adjudication_node"
NODE_REACT = "react_node"
NODE_GRAPH = "graph_node"
NODE_RAG = "rag_node"
NODE_RISK = "risk_node"
NODE_RESPONSE = "response_node"
NODE_APPROVAL = "approval_node"
NODE_APPROVAL_WAIT = "approval_wait_node"
NODE_EXECUTE = "execute_node"
NODE_VERIFY = "verify_node"
NODE_REPLAN = "replan_node"
NODE_WRITEBACK_RECOVERY = "writeback_recovery_node"
NODE_REPORT = "report_node"
NODE_HALT = "halt_node"

P0_NODE_SEQUENCE = (
    NODE_TRIAGE,
    NODE_PLANNER,
    NODE_EVIDENCE,
    NODE_FP_ADJUDICATION,
    NODE_GRAPH,
    NODE_RISK,
    NODE_RESPONSE,
    NODE_APPROVAL,
    NODE_EXECUTE,
    NODE_VERIFY,
    NODE_REPORT,
    NODE_CLOSE,
)

# P0 LangGraph nodes that invoke an Agent class (ISSUE-305 / ISSUE-986).
# Orchestration-only nodes (approval, execute, close, fp_adjudication) are omitted.
# ``rag_node`` is optional wiring, not in ``P0_NODE_SEQUENCE``, and is not mapped here.
P0_GRAPH_NODE_TO_AGENT: dict[str, str] = {
    NODE_TRIAGE: "triage_agent",
    NODE_PLANNER: "planner_agent",
    NODE_EVIDENCE: "evidence_agent",
    NODE_GRAPH: "graph_agent",
    NODE_RISK: "risk_agent",
    NODE_RESPONSE: "response_agent",
    NODE_VERIFY: "verify_agent",
    NODE_REPORT: "report_agent",
}

GRAPH_EXECUTABLE_AGENTS: frozenset[str] = frozenset(
    P0_GRAPH_NODE_TO_AGENT[node] for node in P0_NODE_SEQUENCE if node in P0_GRAPH_NODE_TO_AGENT
)

# Agents always required when assembling the investigation graph.
_P0_REQUIRED_GRAPH_AGENTS: frozenset[str] = GRAPH_EXECUTABLE_AGENTS - frozenset(
    {"graph_agent", "response_agent", "verify_agent"}
)

ROUTE_CLOSE = "close"
ROUTE_MANUAL_HOLD = "manual_hold"
ROUTE_INVESTIGATE = "investigate"
ROUTE_TRIAGE = "triage"
ROUTE_DISPOSITION_ONLY = "disposition_only"
ROUTE_RESPONSE = "response"
ROUTE_EVIDENCE = "evidence"
ROUTE_CONTINUE = "continue"
ROUTE_EXECUTE = "execute"
ROUTE_TO_APPROVAL = "approval"
ROUTE_TO_VERIFY = "verify"
ROUTE_WAIT = "wait"
ROUTE_REPORT = "report"
ROUTE_REPLAN = "replan"
ROUTE_MANUAL = "manual"
ROUTE_WRITEBACK = "writeback"
ROUTE_HALT = "halt"


class _AgentLike(Protocol):
    async def execute(self, input: Any) -> Any: ...


class _StateMachinePort(Protocol):
    async def transition(
        self,
        event_id: str,
        target: EventStatus,
        *,
        context: TransitionContext | None = None,
        operator: str | None = None,
        reason: str | None = None,
    ) -> Any: ...

    async def get_current_status(self, event_id: str) -> EventStatus: ...


class _DispositionSyncPort(Protocol):
    async def retry_writeback(
        self,
        writeback_id: str,
        operator: str,
    ) -> Any: ...

    async def resolve_writeback(
        self,
        writeback_id: str,
        resolution: str,
        principal: str,
        comment: str,
    ) -> Any: ...

    async def lookup_writeback_status(
        self,
        writeback_id: str,
    ) -> Any: ...

    async def activate_deferred_disposition(
        self,
        event_id: str,
        *,
        operator: str,
    ) -> Any: ...


class _WorkflowRuntimeLike(Protocol):
    async def get_event_status_update_readiness(
        self,
        event_id: str,
    ) -> WritebackReadiness: ...

    async def begin_disposition_only(self, event_id: str) -> None: ...

    async def read_disposition_only_intent(self, event_id: str) -> bool: ...

    async def set_execution_substate(
        self,
        event_id: str,
        substate: ExecutionSubstate,
        *,
        event_status: EventStatus,
    ) -> None: ...

    async def assert_disposition_only_transition_allowed(
        self,
        event_id: str,
        *,
        current: EventStatus,
        target: EventStatus,
    ) -> None: ...


class _EventServiceLike(Protocol):
    async def set_final_verdict(
        self,
        event_id: str,
        verdict: FinalVerdict,
        *,
        operator: str | None = None,
    ) -> Any: ...


def route_after_triage(state: InvestigationState) -> str:
    """Mirror the locked TRIAGING gates without broadening them.

    ISSUE-204: when ``generate_report`` is False, do not fast-path into
    ``close_node`` (CLOSED still requires a report). Route to ``report_node``
    so the skip path can persist ``report_generated=false`` and halt at
    REPORTING.
    """
    policy = DispositionPolicy(
        state.get("disposition_policy", DispositionPolicy.NOT_REQUIRED.value)
    )
    if policy is DispositionPolicy.NOT_REQUIRED and state.get("need_investigation") is False:
        if not state.get("generate_report", True):
            return ROUTE_REPORT
        return ROUTE_CLOSE
    return ROUTE_INVESTIGATE


def route_from_start(state: InvestigationState) -> str:
    """Enter the trusted disposition-only continuation when intent is hydrated."""
    if state.get("disposition_only_intent"):
        return ROUTE_DISPOSITION_ONLY
    return ROUTE_TRIAGE


def route_after_fp_adjudication(state: InvestigationState) -> str:
    """Post-evidence adjudication never short-circuits investigation (ISSUE-114)."""
    _ = state
    return ROUTE_CONTINUE


def route_after_planner(state: InvestigationState) -> str:
    """Use only the trusted intent hydrated by planner_graph_node."""
    return ROUTE_RESPONSE if state.get("disposition_only_intent") else ROUTE_EVIDENCE


def _disposition_policy_from_state(state: InvestigationState) -> DispositionPolicy:
    raw = state.get("disposition_policy") or DispositionPolicy.NOT_REQUIRED.value
    try:
        return DispositionPolicy(raw)
    except ValueError:
        return DispositionPolicy.NOT_REQUIRED


def _final_verdict_from_state(state: InvestigationState) -> FinalVerdict | None:
    raw = state.get("final_verdict")
    if raw is None or raw == "":
        return None
    try:
        return FinalVerdict(raw)
    except ValueError:
        return None


def entity_response_deferred_after_risk(state: InvestigationState) -> bool:
    """True when scoring should finish at report, not PLANNING_RESPONSE.

    ``false_positive`` is forbidden on entity-side-effect statuses
    (``VERDICT_STATUS_RULES``). ``include_response_execution=True`` must not
    force that illegal edge when ``disposition_policy=not_required``.
    Trusted ``disposition_only_intent`` still continues into RESPONSE.
    """
    if state.get("disposition_only_intent"):
        return False
    if state.get("defer_response_execution"):
        return True
    return (
        _disposition_policy_from_state(state) is DispositionPolicy.NOT_REQUIRED
        and _final_verdict_from_state(state) is FinalVerdict.FALSE_POSITIVE
    )


def route_after_risk(state: InvestigationState) -> str:
    """Route to response execution or analysis-completion report."""
    if entity_response_deferred_after_risk(state):
        return ROUTE_REPORT
    return ROUTE_RESPONSE


def route_after_report(state: InvestigationState) -> str:
    """Close after a successful Verify result; otherwise halt at REPORTING.

    ISSUE-204: REPORTING means the report phase is reachable, not that report
    bytes exist. When ``generate_report`` is False, halt at REPORTING regardless
    of disposition policy.
    """
    if not state.get("generate_report", True):
        result = ROUTE_HALT
    elif state.get("escalated"):
        # ISSUE-062: escalate already parked CONTAINED/FAILED; close_node
        # walks REPORTING → CLOSED. Do not re-halt REQUIRED on verify≠success.
        result = ROUTE_CLOSE
    else:
        policy = DispositionPolicy(
            state.get("disposition_policy", DispositionPolicy.NOT_REQUIRED.value)
        )
        if (
            policy is DispositionPolicy.REQUIRED
            and state.get("verify_overall_status") != VerificationOverallStatus.SUCCESS.value
        ):
            result = ROUTE_HALT
        else:
            result = ROUTE_CLOSE
    return result


def route_after_approval(state: InvestigationState) -> str:
    # ISSUE-218: a halted approval (e.g. approval_engine missing → FAILED)
    # must stop the graph instead of continuing to execute.
    if state.get("halted"):
        return ROUTE_HALT
    if state.get("execution_substate") == ExecutionSubstate.WAITING_APPROVAL.value:
        return ROUTE_WAIT
    event_status = EventStatus(state.get("event_status", EventStatus.WAITING_APPROVAL.value))
    if event_status is EventStatus.REPORTING:
        return ROUTE_REPORT
    return ROUTE_EXECUTE


def route_after_verify(state: InvestigationState) -> str:
    if state.get("halted"):
        return ROUTE_HALT
    if state.get("verify_need_manual_resolution"):
        return ROUTE_MANUAL
    if state.get("verify_need_writeback_recovery"):
        return ROUTE_WRITEBACK
    if state.get("verify_need_action_replan"):
        return ROUTE_REPLAN
    overall = state.get("verify_overall_status")
    if overall and overall != VerificationOverallStatus.SUCCESS.value:
        return ROUTE_MANUAL
    # ISSUE-062 truth table: when all three flags are false → overall success → REPORT.
    # Disposition-only / required policy events use the same REPORTING path;
    # any deferred writeback that still needs waiting is handled via
    # verify_need_writeback_recovery (checked above), not via HALT.
    return ROUTE_REPORT


def route_after_writeback_recovery(state: InvestigationState) -> str:
    """Re-run Verify after recovery resolves instead of trusting stale checkpoint status."""
    if state.get("halted"):
        return ROUTE_HALT
    if state.get("verify_need_manual_resolution"):
        return ROUTE_MANUAL
    if state.get("verify_need_writeback_recovery"):
        return ROUTE_WRITEBACK
    if state.get("verify_need_action_replan"):
        return ROUTE_REPLAN
    return ROUTE_TO_VERIFY


def route_after_replan(state: InvestigationState) -> str:
    """Wait for compensation before allowing a new plan."""
    if not state.get("saga_compensation_resolved") and any(
        str(flag).split("=", 1)[0] == "saga_compensation_incomplete"
        for flag in (state.get("degraded_flags") or [])
    ):
        return ROUTE_MANUAL
    if state.get("escalated"):
        return ROUTE_REPORT
    return ROUTE_INVESTIGATE  # goes back to planner_node


def _execution_summary_ok(summary: Any) -> bool:
    """True when execute_plan returned a summary without FAILED/UNKNOWN actions."""
    if summary is None:
        return False
    counts = getattr(summary, "action_counts", None)
    if not isinstance(counts, dict):
        return True
    failed = int(counts.get(ActionStatus.FAILED.value, 0) or 0)
    unknown = int(counts.get(ActionStatus.UNKNOWN.value, 0) or 0)
    return failed == 0 and unknown == 0


def _route_after_response(state: InvestigationState) -> str:
    return ROUTE_HALT if state.get("halted") else ROUTE_TO_APPROVAL


def _route_after_execute(state: InvestigationState) -> str:
    # ISSUE-218: execute_node fail-closed sets halted — skip verify_node so
    # the trace does not imply verification ran after a miswire failure.
    return ROUTE_HALT if state.get("halted") else ROUTE_TO_VERIFY


def _trace(node_name: str) -> InvestigationState:
    return cast(InvestigationState, {"node_trace": [node_name]})


def _patch_state(*parts: Mapping[str, Any]) -> InvestigationState:
    merged: dict[str, Any] = {}
    for part in parts:
        merged.update(part)
    return cast(InvestigationState, merged)


_GRAPH_TERMINAL_STATUSES = frozenset({EventStatus.FAILED, EventStatus.CLOSED})


_STATE_MISMATCH_MSG = "caller EventStatus does not match authoritative state"


def _is_state_mismatch_validation(exc: BaseException) -> bool:
    return isinstance(exc, ValidationError) and _STATE_MISMATCH_MSG in str(exc)


async def _mark_graph_failed(
    services: dict[str, Any],
    state: InvestigationState,
    error: Exception,
) -> None:
    event_id = str(state.get("event_id") or "")
    if not event_id:
        logger.error(
            "investigation graph failed without event_id: %s",
            error,
            exc_info=error,
        )
        return
    # ISSUE-314: SoftTimeLimit terminal ownership belongs to task/intent apply.
    if isinstance(error, SoftTimeLimitExceeded):
        logger.info(
            "skip graph FAILED transition for SoftTimeLimitExceeded event=%s",
            event_id,
        )
        record_graph_failed_transition_noop(reason="soft_time_limit")
        return
    if _is_state_mismatch_validation(error):
        logger.warning(
            "skip graph FAILED transition for state mismatch event=%s",
            event_id,
        )
        record_graph_failed_transition_noop(reason="state_mismatch")
        return

    state_machine = cast(StateMachineService, services["state_machine"])
    reason = f"investigation_graph:error:{type(error).__name__}:{error}"[:500]
    try:
        current = await state_machine.get_current_status(event_id)
        if current in _GRAPH_TERMINAL_STATUSES:
            logger.info(
                "skip graph FAILED transition event=%s already terminal status=%s",
                event_id,
                current.value,
            )
            record_graph_failed_transition_noop(reason="already_terminal")
            return
        await state_machine.transition(
            event_id,
            EventStatus.FAILED,
            operator=_GRAPH_OPERATOR,
            reason=reason,
        )
    except InvalidStateTransitionError as exc:
        exc_current = getattr(exc, "current", None)
        exc_target = getattr(exc, "target", None)
        current_value = getattr(exc_current, "value", exc_current)
        target_value = getattr(exc_target, "value", exc_target)
        if current_value in {
            EventStatus.FAILED.value,
            EventStatus.CLOSED.value,
        }:
            logger.info(
                "skip graph FAILED transition event=%s already terminal status=%s",
                event_id,
                current_value,
            )
            record_graph_failed_transition_noop(
                reason="failed_self_loop"
                if current_value == EventStatus.FAILED.value
                and target_value == EventStatus.FAILED.value
                else "already_terminal"
            )
            return
        logger.warning(
            "illegal graph FAILED transition event=%s current=%s target=%s",
            event_id,
            current_value,
            target_value,
        )
    except Exception:
        logger.exception("failed to mark event=%s FAILED", event_id)
    await _persist_failed_context(services, state)


def _wrap_node(
    services: dict[str, Any],
    fn: Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]],
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    async def wrapped(state: InvestigationState) -> InvestigationState:
        try:
            return await fn(state)
        except SoftTimeLimitExceeded:
            # ISSUE-314: do not write EventStatus.FAILED; re-raise for task owner.
            # The in-flight context is still saved so the task owner can recover it.
            await _persist_run_context(services, state)
            raise
        except Exception as exc:
            await _mark_graph_failed(services, state, exc)
            raise

    return wrapped


async def invoke_investigation_graph(
    graph: CompiledInvestigationGraph,
    state: InvestigationState | None,
    config: RunnableConfig,
) -> InvestigationState:
    """Invoke or resume a graph with its configured checkpoint saver."""
    thread_id = str((config.get("configurable") or {}).get("thread_id") or "")
    if state is not None and not thread_id:
        thread_id = str(state.get("event_id") or "")
    if thread_id:
        async with bind_investigation_graph(thread_id):
            result = await graph.ainvoke(state, config)
            return cast(InvestigationState, result)
    result = await graph.ainvoke(state, config)
    return cast(InvestigationState, result)


def alert_text_from_snapshot(snapshot: object) -> str:
    """Build alert text from a frozen ``source_snapshot`` dict.

    Shared by the production ``workflow_graph`` and the SuperAgent internal
    graph so both derive alert text from the same immutable source fields
    (ISSUE-143). Returns an empty string when no usable snapshot is present.
    """
    if not isinstance(snapshot, dict):
        return ""
    parts = [
        str(snapshot[key]).strip()
        for key in ("title", "description", "summary", "raw_alert")
        if isinstance(snapshot.get(key), str) and str(snapshot[key]).strip()
    ]
    return ". ".join(parts)


def _alert_text_from_state(state: InvestigationState) -> str:
    return alert_text_from_snapshot(state.get("source_snapshot"))


def _coerce_event_type(raw: object) -> EventType | None:
    if isinstance(raw, EventType):
        return raw
    if isinstance(raw, str) and raw.strip():
        try:
            return EventType(raw.strip())
        except ValueError:
            return None
    return None


def _event_type_from_mapping(payload: object) -> EventType | None:
    if not isinstance(payload, dict):
        return None
    for key in ("event_type", "alert_type", "category"):
        parsed = _coerce_event_type(payload.get(key))
        if parsed is not None:
            return parsed
    normalized = payload.get("normalized")
    if isinstance(normalized, dict):
        for key in ("event_type", "alert_type", "category"):
            parsed = _coerce_event_type(normalized.get(key))
            if parsed is not None:
                return parsed
    return None


def stored_event_type(state: InvestigationState) -> EventType | None:
    """Read the type already stored on the triage result, state, or source snapshot."""
    triage = state.get("triage_result")
    if isinstance(triage, dict):
        parsed = _coerce_event_type(triage.get("event_type"))
        if parsed is not None:
            return parsed
    parsed = _coerce_event_type(state.get("event_type"))
    if parsed is not None:
        return parsed
    return _event_type_from_mapping(state.get("source_snapshot"))


def _event_context_from_state(state: InvestigationState) -> EventContext:
    policy = DispositionPolicy(
        state.get("disposition_policy", DispositionPolicy.NOT_REQUIRED.value)
    )
    event_type = stored_event_type(state)
    if event_type is None:
        logger.warning(
            "investigation state has no stored event_type event=%s",
            state.get("event_id"),
        )
        event_type = EventType.A1_PROCESS
    title = str(state.get("title") or "").strip() or event_type.value
    try:
        risk_score = int(state.get("risk_score") or 0)
    except (TypeError, ValueError):
        risk_score = 0
    summary = EventSummary(
        event_id=state["event_id"],
        event_type=event_type,
        title=title,
        status=EventStatus(state.get("event_status", EventStatus.TRIAGING.value)),
        severity=Severity(state.get("severity", Severity.MEDIUM.value)),
        risk_score=max(0, min(100, risk_score)),
        final_verdict=FinalVerdict(state.get("final_verdict") or FinalVerdict.NONE.value),
        writeback_required=policy is DispositionPolicy.REQUIRED,
        writeback_readiness=WritebackReadiness(
            state.get(
                "event_status_update_readiness",
                WritebackReadiness.NOT_REQUIRED.value,
            )
        ),
        disposition_policy=policy,
        escalated=bool(state.get("escalated", False)),
    )
    return EventContext(
        event=summary,
        triage_result=state.get("triage_result"),
        false_positive_match=state.get("false_positive_match"),
        fp_adjudication=state.get("fp_adjudication"),
        source_snapshot=state.get("source_snapshot"),
        disposition_only_intent=bool(state.get("disposition_only_intent")),
        execution_substate=ExecutionSubstate(
            state.get("execution_substate", ExecutionSubstate.NONE.value)
        ),
        execution_plan=state.get("execution_plan"),
        replan_count=int(state.get("replan_count", 0)),
    )


async def _transition_status(
    services: dict[str, Any],
    state: InvestigationState,
    target: EventStatus,
    *,
    context: TransitionContext | None = None,
    reason: str,
) -> InvestigationState:
    settings = get_settings()
    state_machine = cast(StateMachineService, services["state_machine"])

    async def _call_transition() -> None:
        await state_machine.transition(
            state["event_id"],
            target,
            context=context,
            operator=_GRAPH_OPERATOR,
            reason=reason,
        )

    await transition_with_bounded_retry(
        _call_transition,
        event_id=state["event_id"],
        target=target,
        max_retries=settings.super_agent_transition_max_retries,
        backoff_seconds=settings.super_agent_transition_retry_backoff_seconds,
        log_prefix="InvestigationGraph",
    )
    return cast(InvestigationState, {"event_status": target.value})


async def _read_db_event_status(
    services: dict[str, Any],
    event_id: str,
) -> EventStatus | None:
    """Authoritative EventStatus from DB; None when no session or unreadable."""
    session_factory = services.get("session_factory")
    if session_factory is None:
        return None
    try:
        from sqlalchemy import select

        from app.db import models as orm

        async with session_factory() as session:
            raw = await session.scalar(
                select(orm.SecurityEvent.status).where(orm.SecurityEvent.event_id == event_id)
            )
    except Exception:
        logger.debug(
            "approval_wait: failed to read event status event=%s",
            event_id,
            exc_info=True,
        )
        return None
    if not raw:
        return None
    try:
        return EventStatus(str(raw))
    except ValueError:
        return None


async def build_initial_investigation_state(
    event_id: str,
    *,
    context_store: Any,
    defer_response_execution: bool = True,
    generate_report: bool = True,
) -> InvestigationState:
    """Build LangGraph initial state from persisted EventContext + event row."""
    context = await context_store.get_full_context(event_id)
    event = context.event
    policy = event.disposition_policy if event is not None else DispositionPolicy.NOT_REQUIRED
    report_was_generated = context.report is not None or bool(context.report_generated)
    state: InvestigationState = {
        "event_id": event_id,
        "node_trace": [],
        "degraded_flags": list(context.degraded_flags or []),
        "halted": False,
        "disposition_only_intent": bool(context.disposition_only_intent),
        "execution_substate": context.execution_substate.value,
        "replan_count": int(context.replan_count or 0),
        "escalated": bool(event.escalated if event is not None else False),
        "disposition_policy": policy.value,
        "event_status": (event.status.value if event is not None else EventStatus.NEW.value),
        "event_type": (event.event_type.value if event is not None else ""),
        "title": (event.title if event is not None else ""),
        "device_id": _device_id_from_context(context),
        "risk_score": (int(event.risk_score) if event is not None else 0),
        "severity": (event.severity.value if event is not None else Severity.MEDIUM.value),
        "final_verdict": (
            event.final_verdict.value
            if event is not None and event.final_verdict is not None
            else None
        ),
        "event_status_update_readiness": (
            event.writeback_readiness.value
            if event is not None
            else WritebackReadiness.NOT_REQUIRED.value
        ),
        "report_generated": report_was_generated,
        "generate_report": generate_report,
        "needs_approval_wait": False,
        # ISSUE-566: initial HTTP investigate completes analysis at report;
        # response/approval/execute/verify resume via approval_engine hooks.
        # ISSUE-077 may set defer_response_execution=False to reach L4 approval.
        "defer_response_execution": defer_response_execution,
    }
    if context.triage_result is not None:
        state["triage_result"] = context.triage_result
    if context.false_positive_match is not None:
        state["false_positive_match"] = context.false_positive_match
    if context.fp_adjudication is not None:
        state["fp_adjudication"] = context.fp_adjudication
    if context.source_snapshot is not None:
        state["source_snapshot"] = context.source_snapshot
    if context.execution_plan is not None:
        state["execution_plan"] = context.execution_plan
    if context.evidence_output is not None:
        state["evidence_output"] = context.evidence_output
    if context.rag_output is not None:
        state["rag_output"] = context.rag_output
    if context.risk_assessment is not None:
        state["risk_assessment"] = context.risk_assessment
    if context.response_plan is not None:
        state["response_plan"] = context.response_plan
    return state


async def _hydrate_context(
    services: dict[str, Any],
    event_id: str,
    target: dict[str, Any],
) -> None:
    store = cast(EventContextStore, services["context_store"])
    context = await store.get_full_context(event_id)
    if context.false_positive_match is not None:
        target["false_positive_match"] = context.false_positive_match
    if context.fp_adjudication is not None:
        target["fp_adjudication"] = context.fp_adjudication
    if context.source_snapshot is not None:
        target["source_snapshot"] = context.source_snapshot
    if context.event is not None:
        target["disposition_policy"] = context.event.disposition_policy.value
        target["severity"] = context.event.severity.value
        target["event_status"] = context.event.status.value
        target["final_verdict"] = context.event.final_verdict.value


def _plan_revision_from_state(state: InvestigationState) -> int:
    """Action.plan_revision is 1-based; ExecutionPlan.revision is 0-based.

    ResponseAgent persists actions at ``execution_plan.revision + 1``. Approval,
    execute, activate, and the response ledger key must use that same number.
    """
    execution_plan = state.get("execution_plan") or {}
    if isinstance(execution_plan, dict) and execution_plan.get("revision") is not None:
        return int(execution_plan["revision"]) + 1
    if state.get("plan_revision") is not None:
        return int(state["plan_revision"])
    return 1



# Agents required when assembling the analysis-only LangGraph configuration.
_ANALYSIS_ONLY_REQUIRED_AGENTS: frozenset[str] = frozenset(
    {"triage_agent", "evidence_agent", "risk_agent", "report_agent"}
)


class _NoopWorkflowRuntime:
    """Minimal runtime adapter for standalone analysis-only graph invocations."""

    async def get_event_status_update_readiness(self, event_id: str) -> WritebackReadiness:
        _ = event_id
        return WritebackReadiness.NOT_REQUIRED

    async def begin_disposition_only(self, event_id: str) -> None:
        _ = event_id

    async def read_disposition_only_intent(self, event_id: str) -> bool:
        _ = event_id
        return False

    async def set_execution_substate(
        self,
        event_id: str,
        substate: ExecutionSubstate,
        *,
        event_status: EventStatus,
    ) -> None:
        _ = (event_id, substate, event_status)

    async def assert_disposition_only_transition_allowed(
        self,
        event_id: str,
        *,
        current: EventStatus,
        target: EventStatus,
    ) -> None:
        _ = (event_id, current, target)


class _NoopDegradedFlags:
    async def set_flag(
        self,
        event_id: str,
        flag_name: str,
        value: Any,
        *,
        writer: str = "",
    ) -> list[str]:
        _ = (event_id, writer)
        return [f"{flag_name}={value}"]


class _InMemoryContextStore:
    """Ephemeral context store used only when standalone callers omit one."""

    def __init__(self, seed: dict[str, EventContext] | None = None) -> None:
        self._contexts: dict[str, EventContext] = dict(seed or {})
        self._values: dict[tuple[str, str], Any] = {}

    async def get_full_context(self, event_id: str) -> EventContext:
        ctx = self._contexts.get(event_id)
        if ctx is None:
            ctx = EventContext()
            self._contexts[event_id] = ctx
        return ctx

    async def set_full_context(self, event_id: str, context: EventContext) -> None:
        self._contexts[event_id] = context

    async def get(self, event_id: str, key: str) -> Any:
        return self._values.get((event_id, key))

    async def set(self, event_id: str, key: str, value: Any) -> None:
        self._values[(event_id, key)] = value

    async def set_analysis_only_complete(
        self,
        event_id: str,
        complete: bool = True,
    ) -> dict[str, bool]:
        self._values[(event_id, "analysis_only_complete")] = complete
        return {"redis_ok": True}


class _NoopStateMachine:
    """Fallback state machine when analysis-only callers run without persistence."""

    def __init__(self, event_service: Any | None = None) -> None:
        self._event_service = event_service
        self._statuses: dict[str, EventStatus] = {}

    async def transition(
        self,
        event_id: str,
        target: EventStatus,
        *,
        context: TransitionContext | None = None,
        operator: str | None = None,
        reason: str | None = None,
    ) -> Any:
        self._statuses[event_id] = target
        svc = self._event_service
        if svc is not None:
            fn = getattr(svc, "transition_status", None)
            if fn is not None:
                return await fn(
                    event_id,
                    target,
                    context=context,
                    operator=operator,
                    reason=reason,
                )
        return None

    async def get_current_status(self, event_id: str) -> EventStatus:
        return self._statuses.get(event_id, EventStatus.NEW)


class _NoopEventService:
    async def set_final_verdict(
        self,
        event_id: str,
        verdict: FinalVerdict,
        *,
        operator: str | None = None,
    ) -> Any:
        _ = (event_id, verdict, operator)
        return None

    async def get_event(self, event_id: str) -> Any:
        _ = event_id
        return None

    async def merge_report_generated_context_snapshot(
        self,
        event_id: str,
        generated: bool,
    ) -> None:
        _ = (event_id, generated)



def _device_id_from_context(context: EventContext) -> str:
    snapshot = context.source_snapshot
    if isinstance(snapshot, dict):
        normalized = snapshot.get("normalized")
        if isinstance(normalized, dict):
            raw = normalized.get("device_id")
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
            nested = normalized.get("attributes")
            if isinstance(nested, dict):
                raw = nested.get("device_id")
                if isinstance(raw, str) and raw.strip():
                    return raw.strip()
        creation = snapshot.get("creation_source_ref")
        if isinstance(creation, dict):
            raw = creation.get("connector_id")
            if isinstance(raw, str) and raw.strip():
                return raw.strip()
    return ""


async def _persist_run_context(
    services: dict[str, Any],
    state: InvestigationState,
    *,
    status: EventStatus | None = None,
) -> None:
    """Write the stored investigation context. ``status`` is applied when given."""
    event_id = str(state.get("event_id") or "")
    store = services.get("context_store")
    if not event_id or store is None:
        return
    getter = getattr(store, "get_full_context", None)
    setter = getattr(store, "set_full_context", None)
    if getter is None or setter is None:
        return
    try:
        current = await getter(event_id)
        if current is None or current.event is None:
            return
        updates: dict[str, Any] = {}
        if status is not None:
            updates["status"] = status
        if updates:
            current.event = current.event.model_copy(update=updates)
        if not state.get("event_type"):
            state["event_type"] = current.event.event_type.value
        if not state.get("title"):
            state["title"] = current.event.title
        await setter(event_id, current)
    except SoftTimeLimitExceeded:
        raise
    except Exception:
        logger.exception("failed to persist investigation context event=%s", event_id)


async def _persist_failed_context(services: dict[str, Any], state: InvestigationState) -> None:
    """Keep the investigation context after a graph failure instead of dropping it."""
    await _persist_run_context(services, state, status=EventStatus.FAILED)

