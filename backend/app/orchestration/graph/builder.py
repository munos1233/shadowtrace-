"""Unified LangGraph ``StateGraph`` builder (``full`` and ``analysis_only`` modes)."""

from __future__ import annotations

from collections.abc import Callable, Coroutine
from functools import partial
from typing import Any, Literal, cast

from langgraph.graph import END, START, StateGraph

from app.core.config import get_settings
from app.orchestration.graph.nodes_execute_verify import (
    make_execute_node,
    make_verify_node,
)
from app.orchestration.graph.nodes_investigate import (
    make_evidence_node,
    make_fp_adjudication_node,
    make_graph_node,
    make_rag_node,
    make_react_node,
    make_risk_node,
)
from app.orchestration.graph.nodes_plan_approve import (
    make_approval_node,
    make_approval_wait_node,
    make_response_node,
)
from app.orchestration.graph.nodes_replan_close import (
    make_close_node,
    make_halt_node,
    make_manual_hold_node,
    make_replan_node,
    make_report_node,
    make_writeback_recovery_node,
)
from app.orchestration.graph.nodes_triage import (
    make_begin_disposition_only_node,
    make_planner_node,
    make_triage_node,
)
from app.orchestration.graph.state import (
    _ANALYSIS_ONLY_REQUIRED_AGENTS,
    _P0_REQUIRED_GRAPH_AGENTS,
    NODE_APPROVAL,
    NODE_APPROVAL_WAIT,
    NODE_BEGIN_DISPOSITION_ONLY,
    NODE_CLOSE,
    NODE_EVIDENCE,
    NODE_EXECUTE,
    NODE_FP_ADJUDICATION,
    NODE_GRAPH,
    NODE_HALT,
    NODE_MANUAL_HOLD,
    NODE_PLANNER,
    NODE_RAG,
    NODE_REACT,
    NODE_REPLAN,
    NODE_REPORT,
    NODE_RESPONSE,
    NODE_RISK,
    NODE_TRIAGE,
    NODE_VERIFY,
    NODE_WRITEBACK_RECOVERY,
    ROUTE_CLOSE,
    ROUTE_CONTINUE,
    ROUTE_DISPOSITION_ONLY,
    ROUTE_EVIDENCE,
    ROUTE_EXECUTE,
    ROUTE_HALT,
    ROUTE_INVESTIGATE,
    ROUTE_MANUAL,
    ROUTE_MANUAL_HOLD,
    ROUTE_REPLAN,
    ROUTE_REPORT,
    ROUTE_RESPONSE,
    ROUTE_TO_APPROVAL,
    ROUTE_TO_VERIFY,
    ROUTE_TRIAGE,
    ROUTE_WAIT,
    ROUTE_WRITEBACK,
    CompiledInvestigationGraph,
    GraphDeps,
    _InMemoryContextStore,
    _NoopDegradedFlags,
    _NoopEventService,
    _NoopStateMachine,
    _NoopWorkflowRuntime,
    _route_after_execute,
    _route_after_response,
    _StateMachinePort,
    _WorkflowRuntimeLike,
    _wrap_node,
    route_after_approval,
    route_after_fp_adjudication,
    route_after_planner,
    route_after_replan,
    route_after_report,
    route_after_risk,
    route_after_triage,
    route_after_verify,
    route_after_writeback_recovery,
    route_from_start,
)
from app.orchestration.graph_state import InvestigationState
from app.orchestration.replan_handler import ReplanHandler
from app.orchestration.writeback_recovery_handler import (
    WritebackRecoveryHandler,
    resolve_pending_action_writebacks,
    resolve_writeback_statuses,
)
from app.services.degraded_flag_service import DegradedFlagService


def build_investigation_graph(
    agents: dict[str, Any],
    services: dict[str, Any],
    *,
    mode: Literal["full", "analysis_only"] = "full",
    checkpointer: Any | None = None,
    interrupt_before: list[str] | None = None,
    interrupt_after: list[str] | None = None,
) -> CompiledInvestigationGraph:
    """Build the unified LangGraph investigation workflow.

    ``mode="full"`` enforces all required P0 production dependencies and wires
    the full response/approval/execute/verify loop.
    ``mode="analysis_only"`` compiles the analysis-only LangGraph configuration
    (Triage -> Evidence -> FP -> [RAG || Graph] -> Risk -> Report -> Close/Halt)
    on this exact same orchestration kernel.
    """
    if mode not in ("full", "analysis_only"):
        raise ValueError(f"unsupported investigation graph mode: {mode!r}")

    is_analysis_only = mode == "analysis_only"
    if is_analysis_only:
        services = dict(services)
        if services.get("event_service") is None:
            services["event_service"] = _NoopEventService()
        if services.get("state_machine") is None:
            services["state_machine"] = _NoopStateMachine(services.get("event_service"))
        if services.get("workflow_runtime") is None:
            services["workflow_runtime"] = _NoopWorkflowRuntime()
        if services.get("degraded_flags") is None:
            services["degraded_flags"] = _NoopDegradedFlags()
        if services.get("context_store") is None:
            services["context_store"] = _InMemoryContextStore()
        missing_agents = sorted(_ANALYSIS_ONLY_REQUIRED_AGENTS - agents.keys())
        if missing_agents:
            raise ValueError(
                f"missing required analysis_only graph agents: {', '.join(missing_agents)}"
            )
    else:
        required_services = (
            "state_machine",
            "event_service",
            "workflow_runtime",
            "degraded_flags",
            "context_store",
        )
        missing_services = [name for name in required_services if services.get(name) is None]
        if missing_services:
            raise ValueError(f"missing required workflow services: {', '.join(missing_services)}")
        missing_agents = sorted(_P0_REQUIRED_GRAPH_AGENTS - agents.keys())
        if missing_agents:
            raise ValueError(f"missing required P0 graph agents: {', '.join(missing_agents)}")

    runtime = cast(_WorkflowRuntimeLike, services["workflow_runtime"])
    state_machine_port = cast(_StateMachinePort, services["state_machine"])
    session_factory = services.get("session_factory")
    deps = GraphDeps(
        agents=agents,
        services=services,
        triage_agent=agents["triage_agent"],
        planner_agent=agents.get("planner_agent"),
        evidence_agent=agents["evidence_agent"],
        risk_agent=agents["risk_agent"],
        report_agent=agents["report_agent"],
        response_agent=agents.get("response_agent"),
        rag_agent=agents.get("rag_agent"),
        graph_agent=agents.get("graph_agent"),
        runtime=runtime,
        event_service=services["event_service"],
        degraded_flags=cast(DegradedFlagService, services["degraded_flags"]),
        is_analysis_only=is_analysis_only,
        replan_handler=ReplanHandler(state_machine=state_machine_port, runtime=runtime),
        wb_handler=WritebackRecoveryHandler(
            state_machine=state_machine_port,
            runtime=runtime,
            disposition_sync=services.get("disposition_sync"),
            lookup_poll_interval_s=get_settings().writeback_lookup_poll_interval_s,
        ),
        pending_action_resolver=(
            partial(resolve_pending_action_writebacks, session_factory)
            if session_factory is not None
            else None
        ),
        writeback_status_resolver=(
            partial(resolve_writeback_statuses, session_factory)
            if session_factory is not None
            else None
        ),
        convergence_guard=services.get("convergence_guard"),
    )

    graph: StateGraph[InvestigationState] = StateGraph(InvestigationState)

    def register(
        name: str,
        node: Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]],
    ) -> None:
        graph.add_node(name, cast(Any, _wrap_node(services, node)))

    register(NODE_TRIAGE, make_triage_node(deps))
    register(NODE_CLOSE, make_close_node(deps))
    register(NODE_EVIDENCE, make_evidence_node(deps))
    register(NODE_FP_ADJUDICATION, make_fp_adjudication_node(deps))
    react_enabled = bool(services.get("react_enabled", get_settings().react_enabled))
    if react_enabled:
        register(NODE_REACT, make_react_node(deps))
    register(NODE_GRAPH, make_graph_node(deps))
    register(NODE_RISK, make_risk_node(deps))
    register(NODE_REPORT, make_report_node(deps))
    register(NODE_HALT, make_halt_node(deps))
    if deps.rag_agent is not None:
        register(NODE_RAG, make_rag_node(deps))

    if is_analysis_only:
        if deps.planner_agent is not None:
            register(NODE_PLANNER, make_planner_node(deps))
        graph.add_edge(START, NODE_TRIAGE)
        investigate_target = NODE_PLANNER if deps.planner_agent is not None else NODE_EVIDENCE
        graph.add_conditional_edges(
            NODE_TRIAGE,
            route_after_triage,
            {
                ROUTE_CLOSE: NODE_CLOSE,
                ROUTE_REPORT: NODE_REPORT,
                ROUTE_MANUAL_HOLD: NODE_REPORT,
                ROUTE_INVESTIGATE: investigate_target,
            },
        )
        if deps.planner_agent is not None:
            graph.add_edge(NODE_PLANNER, NODE_EVIDENCE)
        graph.add_edge(NODE_EVIDENCE, NODE_FP_ADJUDICATION)
        analysis_source = NODE_REACT if react_enabled else NODE_FP_ADJUDICATION
        if deps.rag_agent is not None:
            if react_enabled:
                graph.add_edge(NODE_FP_ADJUDICATION, NODE_REACT)
            graph.add_edge(analysis_source, NODE_RAG)
            graph.add_edge(analysis_source, NODE_GRAPH)
            graph.add_edge(NODE_RAG, NODE_RISK)
            graph.add_edge(NODE_GRAPH, NODE_RISK)
        else:
            if react_enabled:
                graph.add_edge(NODE_FP_ADJUDICATION, NODE_REACT)
                graph.add_conditional_edges(
                    NODE_REACT,
                    route_after_fp_adjudication,
                    {ROUTE_CONTINUE: NODE_GRAPH},
                )
            else:
                graph.add_conditional_edges(
                    NODE_FP_ADJUDICATION,
                    route_after_fp_adjudication,
                    {ROUTE_CONTINUE: NODE_GRAPH},
                )
            graph.add_edge(NODE_GRAPH, NODE_RISK)
        graph.add_edge(NODE_RISK, NODE_REPORT)
        graph.add_conditional_edges(
            NODE_REPORT,
            route_after_report,
            {ROUTE_CLOSE: NODE_CLOSE, ROUTE_HALT: NODE_HALT},
        )
        graph.add_edge(NODE_CLOSE, END)
        graph.add_edge(NODE_HALT, END)
        return graph.compile(
            checkpointer=checkpointer,
            interrupt_before=interrupt_before,
            interrupt_after=interrupt_after,
        )

    register(NODE_BEGIN_DISPOSITION_ONLY, make_begin_disposition_only_node(deps))
    register(NODE_MANUAL_HOLD, make_manual_hold_node(deps))
    register(NODE_PLANNER, make_planner_node(deps))
    register(NODE_RESPONSE, make_response_node(deps))
    register(NODE_APPROVAL, make_approval_node(deps))
    register(NODE_APPROVAL_WAIT, make_approval_wait_node(deps))
    register(NODE_EXECUTE, make_execute_node(deps))
    register(NODE_VERIFY, make_verify_node(deps))
    register(NODE_REPLAN, make_replan_node(deps))
    register(NODE_WRITEBACK_RECOVERY, make_writeback_recovery_node(deps))

    graph.add_conditional_edges(
        START,
        route_from_start,
        {ROUTE_TRIAGE: NODE_TRIAGE, ROUTE_DISPOSITION_ONLY: NODE_BEGIN_DISPOSITION_ONLY},
    )
    graph.add_conditional_edges(
        NODE_TRIAGE,
        route_after_triage,
        {
            ROUTE_CLOSE: NODE_CLOSE,
            ROUTE_REPORT: NODE_REPORT,
            ROUTE_MANUAL_HOLD: NODE_MANUAL_HOLD,
            ROUTE_INVESTIGATE: NODE_PLANNER,
        },
    )
    graph.add_edge(NODE_BEGIN_DISPOSITION_ONLY, NODE_PLANNER)
    graph.add_edge(NODE_MANUAL_HOLD, END)
    graph.add_conditional_edges(
        NODE_PLANNER,
        route_after_planner,
        {ROUTE_RESPONSE: NODE_RESPONSE, ROUTE_EVIDENCE: NODE_EVIDENCE},
    )
    graph.add_edge(NODE_EVIDENCE, NODE_FP_ADJUDICATION)
    analysis_source = NODE_REACT if react_enabled else NODE_FP_ADJUDICATION
    if deps.rag_agent is not None:
        if react_enabled:
            graph.add_edge(NODE_FP_ADJUDICATION, NODE_REACT)
        graph.add_edge(analysis_source, NODE_RAG)
        graph.add_edge(analysis_source, NODE_GRAPH)
        graph.add_edge(NODE_RAG, NODE_RISK)
        graph.add_edge(NODE_GRAPH, NODE_RISK)
    else:
        if react_enabled:
            graph.add_edge(NODE_FP_ADJUDICATION, NODE_REACT)
            graph.add_conditional_edges(
                NODE_REACT,
                route_after_fp_adjudication,
                {ROUTE_CONTINUE: NODE_GRAPH},
            )
        else:
            graph.add_conditional_edges(
                NODE_FP_ADJUDICATION,
                route_after_fp_adjudication,
                {ROUTE_CONTINUE: NODE_GRAPH},
            )
        graph.add_edge(NODE_GRAPH, NODE_RISK)
    graph.add_conditional_edges(
        NODE_RISK,
        route_after_risk,
        {ROUTE_RESPONSE: NODE_RESPONSE, ROUTE_REPORT: NODE_REPORT},
    )
    graph.add_conditional_edges(
        NODE_RESPONSE,
        _route_after_response,
        {ROUTE_HALT: NODE_HALT, ROUTE_TO_APPROVAL: NODE_APPROVAL},
    )
    graph.add_conditional_edges(
        NODE_APPROVAL,
        route_after_approval,
        {
            ROUTE_EXECUTE: NODE_EXECUTE,
            ROUTE_WAIT: NODE_APPROVAL_WAIT,
            ROUTE_REPORT: NODE_REPORT,
            ROUTE_HALT: NODE_HALT,
        },
    )
    graph.add_edge(NODE_APPROVAL_WAIT, END)
    graph.add_conditional_edges(
        NODE_EXECUTE,
        _route_after_execute,
        {ROUTE_HALT: NODE_HALT, ROUTE_TO_VERIFY: NODE_VERIFY},
    )
    graph.add_conditional_edges(
        NODE_VERIFY,
        route_after_verify,
        {
            ROUTE_REPORT: NODE_REPORT,
            ROUTE_REPLAN: NODE_REPLAN,
            ROUTE_MANUAL: NODE_MANUAL_HOLD,
            ROUTE_WRITEBACK: NODE_WRITEBACK_RECOVERY,
            ROUTE_HALT: NODE_HALT,
        },
    )
    graph.add_conditional_edges(
        NODE_WRITEBACK_RECOVERY,
        route_after_writeback_recovery,
        {
            ROUTE_TO_VERIFY: NODE_VERIFY,
            ROUTE_REPLAN: NODE_REPLAN,
            ROUTE_MANUAL: NODE_MANUAL_HOLD,
            ROUTE_WRITEBACK: NODE_WRITEBACK_RECOVERY,
            ROUTE_HALT: NODE_HALT,
        },
    )
    graph.add_conditional_edges(
        NODE_REPLAN,
        route_after_replan,
        {
            ROUTE_MANUAL: NODE_MANUAL_HOLD,
            ROUTE_REPORT: NODE_REPORT,
            ROUTE_INVESTIGATE: NODE_PLANNER,
        },
    )
    graph.add_conditional_edges(
        NODE_REPORT,
        route_after_report,
        {ROUTE_CLOSE: NODE_CLOSE, ROUTE_HALT: NODE_HALT},
    )
    graph.add_edge(NODE_CLOSE, END)
    graph.add_edge(NODE_HALT, END)

    return graph.compile(
        checkpointer=checkpointer,
        interrupt_before=interrupt_before,
        interrupt_after=interrupt_after,
    )


def build_analysis_only_graph(
    agents: dict[str, Any],
    services: dict[str, Any],
    *,
    checkpointer: Any | None = None,
    interrupt_before: list[str] | None = None,
    interrupt_after: list[str] | None = None,
) -> CompiledInvestigationGraph:
    """Compile the unified LangGraph workflow in ``analysis_only`` mode."""
    return build_investigation_graph(
        agents,
        services,
        mode="analysis_only",
        checkpointer=checkpointer,
        interrupt_before=interrupt_before,
        interrupt_after=interrupt_after,
    )
