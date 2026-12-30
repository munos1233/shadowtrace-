"""Evidence, FP adjudication, ReAct, RAG, graph, and risk LangGraph node factories."""

from __future__ import annotations

import logging
from collections.abc import Callable, Coroutine
from typing import Any, cast

from celery.exceptions import SoftTimeLimitExceeded

from app.agents.rag_agent import RAGAgent
from app.core.config import get_settings
from app.models.agent_io import (
    EvidenceAgentInput,
    EvidenceOutput,
    GraphAgentInput,
    GraphOutput,
    RAGOutput,
    RiskAgentInput,
    RiskAssessment,
    TriageResult,
)
from app.models.context import EventContext
from app.models.enums import EventStatus
from app.models.workflow import TransitionContext
from app.orchestration.graph.state import (
    NODE_EVIDENCE,
    NODE_FP_ADJUDICATION,
    NODE_GRAPH,
    NODE_RAG,
    NODE_REACT,
    NODE_RISK,
    GraphDeps,
    _alert_text_from_state,
    _event_context_from_state,
    _hydrate_context,
    _patch_state,
    _persist_degraded_flag,
    _trace,
    _transition_status,
    entity_response_deferred_after_risk,
)
from app.orchestration.graph_state import InvestigationState
from app.orchestration.rag_stage import run_rag_stage
from app.services.agent_task_coordinator import run_risk_score_with_ledger
from app.services.context_service import EventContextStore
from app.services.evidence_query_plan_service import extract_evidence_plan_inputs
from app.services.fp_adjudication_runner import run_post_evidence_fp_adjudication
from app.services.tenant_resolution import resolve_tenant_id
from app.services.working_memory import WorkingMemory

logger = logging.getLogger(__name__)


async def rag_node(
    event_context: EventContext,
    rag_agent: RAGAgent,
    *,
    triage_result: TriageResult,
    evidence_output: EvidenceOutput,
) -> RAGOutput | None:
    """LangGraph node: RAG retrieval after evidence, before risk (ISSUE-047).

    Failures degrade to ``None`` so RiskAgent can continue without enhancement.
    """
    event_id = event_context.event.event_id if event_context.event else "unknown"
    occurred_at = event_context.event.occurred_at if event_context.event else None
    output, _degraded = await run_rag_stage(
        rag_agent,
        event_id=event_id,
        triage_result=triage_result,
        evidence_output=evidence_output,
        source_snapshot=event_context.source_snapshot,
        principal="investigation:workflow_graph",
        occurred_at=occurred_at,
    )
    return output


def make_evidence_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    evidence_agent = deps.evidence_agent
    is_analysis_only = deps.is_analysis_only

    async def evidence_node(state: InvestigationState) -> InvestigationState:
        if is_analysis_only and state.get("evidence_output") is not None:
            return _trace(NODE_EVIDENCE)
        triage = TriageResult.model_validate(state["triage_result"])
        status = await _transition_status(
            services,
            state,
            EventStatus.COLLECTING_EVIDENCE,
            context=TransitionContext(need_investigation=True),
            reason="investigation:evidence",
        )
        planned_tools, _step_orders, _budget, _invalid = extract_evidence_plan_inputs(
            state.get("execution_plan")
        )
        plan_step_goal = ""
        execution_plan_data = state.get("execution_plan")
        if isinstance(execution_plan_data, dict):
            for step in execution_plan_data.get("steps") or []:
                if isinstance(step, dict) and step.get("assigned_agent") == "evidence_agent":
                    plan_step_goal = str(step.get("step_goal") or "")
                    break
        result = await evidence_agent.execute(
            EvidenceAgentInput(
                event_id=state["event_id"],
                triage_result=triage,
                alert_text=_alert_text_from_state(state),
                required_tools=planned_tools,
                plan_step_goal=plan_step_goal,
                execution_plan=(
                    execution_plan_data if isinstance(execution_plan_data, dict) else None
                ),
            )
        )
        if not isinstance(result, EvidenceOutput):
            raise TypeError("evidence_agent must return EvidenceOutput")
        await _transition_status(
            services,
            _patch_state(state, status),
            EventStatus.ANALYZING,
            reason="investigation:analyze",
        )
        return _patch_state(
            _trace(NODE_EVIDENCE),
            {
                "event_status": EventStatus.ANALYZING.value,
                "evidence_output": result.model_dump(mode="json"),
            },
        )

    return evidence_node


def make_fp_adjudication_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services

    async def fp_adjudication_node(state: InvestigationState) -> InvestigationState:
        triage = TriageResult.model_validate(state["triage_result"])
        evidence = EvidenceOutput.model_validate(state["evidence_output"])
        store = cast(EventContextStore, services["context_store"])
        context = await store.get_full_context(state["event_id"])
        occurred_at = context.event.occurred_at if context.event is not None else None
        wm_root = services.get("working_memory")
        fp_wm = (
            cast(WorkingMemory, wm_root).for_writer("PostEvidenceFpAdjudicator")
            if wm_root is not None
            else None
        )
        result = await run_post_evidence_fp_adjudication(
            event_id=state["event_id"],
            evidence_output=evidence,
            triage_result=triage,
            source_snapshot=state.get("source_snapshot") or context.source_snapshot,
            occurred_at=occurred_at,
            working_memory=fp_wm,
            knowledge_store=services.get("knowledge_store"),
        )
        return _patch_state(
            _trace(NODE_FP_ADJUDICATION),
            {"fp_adjudication": result.model_dump(mode="json")},
        )

    return fp_adjudication_node


def make_react_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    degraded_flags = deps.degraded_flags

    async def react_graph_node(state: InvestigationState) -> InvestigationState:
        from app.orchestration.react_fill import (
            execution_plan_has_react_step,
            react_step_from_plan,
            run_readonly_react_fill,
        )

        react_enabled = bool(services.get("react_enabled", get_settings().react_enabled))
        patch: dict[str, Any] = {}
        if not react_enabled or not execution_plan_has_react_step(state.get("execution_plan")):
            return _patch_state(_trace(NODE_REACT), patch)
        context: dict[str, Any] = {
            "event_id": state["event_id"],
            "gaps": "只读补证：查询缺口证据，不生成处置动作",
        }
        evidence = state.get("evidence_output")
        if evidence is not None:
            context["evidence_summary"] = str(evidence)[:2000]
        triage = state.get("triage_result")
        if isinstance(triage, dict):
            context["observation"] = str(triage.get("reasoning") or "")[:2000]
        snapshot = state.get("source_snapshot")
        try:
            result = await run_readonly_react_fill(
                state["event_id"],
                context,
                llm_client=services.get("llm_client"),
                executor_factory=services.get("react_executor_factory"),
                plan_step=react_step_from_plan(state.get("execution_plan")),
                working_memory=services.get("working_memory"),
                convergence_guard=services.get("convergence_guard"),
                trace_sink=services.get("trace_service"),
                source_snapshot=snapshot if isinstance(snapshot, dict) else None,
                react_enabled=react_enabled,
            )
        except SoftTimeLimitExceeded:
            raise
        except Exception:
            logger.exception("react_node failed event=%s", state["event_id"])
            result = None
        if result is None or getattr(getattr(result, "stop_reason", None), "value", "") == "error":
            flags = await _persist_degraded_flag(
                state,
                "react_fill_degraded",
                event_id=state["event_id"],
                degraded_flags=degraded_flags,
            )
            patch["degraded_flags"] = flags
        return _patch_state(_trace(NODE_REACT), patch)

    return react_graph_node


def make_rag_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    rag_agent = deps.rag_agent
    is_analysis_only = deps.is_analysis_only

    async def rag_graph_node(state: InvestigationState) -> InvestigationState:
        if is_analysis_only and state.get("rag_output") is not None:
            return _trace(NODE_RAG)
        if rag_agent is None:
            return _trace(NODE_RAG)
        output = await rag_node(
            _event_context_from_state(state),
            rag_agent,
            triage_result=TriageResult.model_validate(state["triage_result"]),
            evidence_output=EvidenceOutput.model_validate(state["evidence_output"]),
        )
        update: dict[str, Any] = {"rag_degraded": output is None or bool(output.degraded)}
        if output is not None:
            update["rag_output"] = output.model_dump(mode="json")
        return _patch_state(_trace(NODE_RAG), update)

    return rag_graph_node


def make_graph_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    graph_agent = deps.graph_agent
    is_analysis_only = deps.is_analysis_only

    async def graph_node(state: InvestigationState) -> InvestigationState:
        if is_analysis_only and state.get("graph_output") is not None:
            return _trace(NODE_GRAPH)
        if graph_agent is None:
            return _trace(NODE_GRAPH)
        evidence = EvidenceOutput.model_validate(state["evidence_output"])
        result = await graph_agent.execute(
            GraphAgentInput(
                event_id=state["event_id"],
                evidence_output=evidence,
            )
        )
        if not isinstance(result, GraphOutput):
            raise TypeError("graph_agent must return GraphOutput")
        update: dict[str, Any] = {"graph_output": result.model_dump(mode="json")}
        if result.degraded:
            flags = list(state.get("degraded_flags") or [])
            if "graph_degraded" not in flags:
                flags.append("graph_degraded")
            update["degraded_flags"] = flags
        return _patch_state(_trace(NODE_GRAPH), update)

    return graph_node


def make_risk_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    risk_agent = deps.risk_agent
    is_analysis_only = deps.is_analysis_only

    async def risk_node(state: InvestigationState) -> InvestigationState:
        if is_analysis_only and state.get("risk_assessment") is not None:
            persisted_risk = RiskAssessment.model_validate(state["risk_assessment"])
            persisted_preview: dict[str, Any] = {"severity": persisted_risk.severity.value}
            await _hydrate_context(services, state["event_id"], persisted_preview)
            return _patch_state(_trace(NODE_RISK), persisted_preview)
        rag_output = (
            RAGOutput.model_validate(state["rag_output"])
            if state.get("rag_output") is not None
            else None
        )
        graph_output = (
            GraphOutput.model_validate(state["graph_output"])
            if state.get("graph_output") is not None
            else None
        )
        await _transition_status(
            services,
            state,
            EventStatus.SCORING,
            reason="investigation:score",
        )
        tenant_id = resolve_tenant_id(state.get("source_snapshot"))
        if tenant_id is None:
            context_store = services.get("context_store")
            if context_store is not None:
                try:
                    source_snapshot = await context_store.get(state["event_id"], "source_snapshot")
                    tenant_id = resolve_tenant_id(source_snapshot)
                except Exception:
                    logger.debug(
                        "risk_node tenant resolution failed for event=%s",
                        state["event_id"],
                        exc_info=True,
                    )

        async def _execute_risk() -> RiskAssessment:
            result = await risk_agent.execute(
                RiskAgentInput(
                    event_id=state["event_id"],
                    triage_result=TriageResult.model_validate(state["triage_result"]),
                    evidence_output=EvidenceOutput.model_validate(state["evidence_output"]),
                    graph_output=graph_output,
                    rag_output=rag_output,
                )
            )
            if not isinstance(result, RiskAssessment):
                raise TypeError("risk_agent must return RiskAssessment")
            return result

        if tenant_id:
            projection_fields: dict[str, Any] = {
                "triage_result": state["triage_result"],
                "evidence_output": state["evidence_output"],
            }
            if state.get("rag_output") is not None:
                projection_fields["rag_output"] = state["rag_output"]
            if state.get("graph_output") is not None:
                projection_fields["graph_output"] = state["graph_output"]
            result = await run_risk_score_with_ledger(
                services.get("agent_task_service"),
                services.get("agent_artifact_service"),
                event_id=state["event_id"],
                tenant_id=tenant_id,
                worker_principal="investigation:workflow_graph",
                idempotency_key=f"risk-score:{state['event_id']}",
                content_projection_service=services.get("content_projection_service"),
                projection_fields=projection_fields,
                execute=_execute_risk,
            )
        else:
            result = await _execute_risk()
        preview: dict[str, Any] = {
            "risk_assessment": result.model_dump(mode="json"),
            "severity": result.severity.value,
        }
        # RiskAgent publishes final_verdict before this node returns. Hydrate
        # first so FP + not_required can skip the illegal PLANNING_RESPONSE edge.
        await _hydrate_context(services, state["event_id"], preview)
        routing_state = cast(InvestigationState, {**state, **preview})
        if entity_response_deferred_after_risk(routing_state):
            risk_status = EventStatus.SCORING
            status_patch: InvestigationState = cast(InvestigationState, {})
        else:
            status_patch = await _transition_status(
                services,
                state,
                EventStatus.PLANNING_RESPONSE,
                reason="investigation:plan_response",
            )
            risk_status = EventStatus.PLANNING_RESPONSE
        update: dict[str, Any] = {
            "event_status": risk_status.value,
            **preview,
        }
        if routing_state.get("final_verdict") is not None:
            update["final_verdict"] = routing_state["final_verdict"]
        await _hydrate_context(services, state["event_id"], update)
        update["event_status"] = risk_status.value
        return _patch_state(
            _trace(NODE_RISK),
            status_patch,
            update,
        )

    return risk_node

