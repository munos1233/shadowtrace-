"""Sequential analysis-only pipeline (ISSUE-038 / ISSUE-047).

Runs Triage → Evidence → RAG → Graph → Risk → Report for mock/offline development.
RAGAgent sits after Evidence and before Risk; failures degrade to ``rag_output=None``
without blocking downstream scoring or reporting.

038 lifecycle features (NEW guard, short-circuit close, disposition policy,
``analysis_only_complete`` persistence) are preserved. 047 RAG wiring is reused by
``rag_node`` in ``app.orchestration.workflow_graph``.

ISSUE-208: when a ``memory_agent`` is wired and ``MEMORY_ENQUEUE_AFTER_ANALYSIS``
is enabled, profile candidates are enqueued for review after analysis completion
(REPORTING) without blocking the pipeline; fp_rule / history_case still require
CLOSED inside MemoryAgent.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any, Protocol

from celery.exceptions import SoftTimeLimitExceeded

from app.agents.evidence_agent import EvidenceAgent
from app.agents.report_agent import ReportAgent
from app.agents.risk_agent import RiskAgent
from app.agents.triage_agent import TriageAgent
from app.core.config import Settings, get_settings, is_mock_disposition_mode, is_mock_source_mode
from app.core.errors import (
    ConfigurationError,
    DependencyUnavailableError,
    InvalidStateTransitionError,
    ShadowTraceError,
)
from app.models.agent_io import (
    CollectionStatus,
    EvidenceAgentInput,
    EvidenceOutput,
    GraphAgentInput,
    GraphOutput,
    MemoryAgentInput,
    RAGOutput,
    RiskAgentInput,
    RiskAssessment,
    ScoringMode,
    TriageResult,
)
from app.models.entities import EntitySet
from app.models.enums import DispositionPolicy, EventStatus, FinalVerdict
from app.models.report import InvestigationReport
from app.models.workflow import TransitionContext
from app.orchestration.rag_stage import run_rag_stage
from app.orchestration.triage_input_builder import build_triage_agent_input
from app.services.analysis_only_complete_persistence import (
    persist_analysis_only_complete_authoritative,
)
from app.services.event_service import EventService, StateMachinePort
from app.services.false_positive_matcher import build_fp_close_reason
from app.services.fp_adjudication_runner import run_post_evidence_fp_adjudication
from app.services.report_input_builder import build_report_agent_input

logger = logging.getLogger(__name__)

_PIPELINE_OPERATOR = "AnalysisOnlyPipeline"

# Forward order for analysis-only resume. Not EventStatus enum order (REPORTING
# sits after FAILED in the enum).
_ANALYSIS_STAGE_RANK: dict[EventStatus, int] = {
    EventStatus.NEW: 0,
    EventStatus.TRIAGING: 1,
    EventStatus.COLLECTING_EVIDENCE: 2,
    EventStatus.ANALYZING: 3,
    EventStatus.SCORING: 4,
    EventStatus.REPORTING: 5,
    EventStatus.CLOSED: 6,
}


def _analysis_stage_at_or_past(current: EventStatus | None, target: EventStatus) -> bool:
    if current is None:
        return False
    current_rank = _ANALYSIS_STAGE_RANK.get(current)
    target_rank = _ANALYSIS_STAGE_RANK.get(target)
    if current_rank is None or target_rank is None:
        return False
    return current_rank >= target_rank


def _parse_persisted(model_cls: type[Any], payload: Any) -> Any | None:
    if payload is None:
        return None
    if isinstance(payload, model_cls):
        return payload
    if isinstance(payload, dict):
        try:
            return model_cls.model_validate(payload)
        except Exception:  # noqa: BLE001 — corrupt persisted JSON must not abort resume
            return None
    return None


async def _read_persisted_final_verdict(
    event_service: Any | None,
    event_id: str,
) -> FinalVerdict:
    """Read verdict persisted by RiskAgent via ``EventService.set_final_verdict``."""
    if event_service is None:
        return FinalVerdict.NONE
    get_event = getattr(event_service, "get_event", None)
    if get_event is None:
        return FinalVerdict.NONE
    try:
        event = await get_event(event_id)
    except Exception:
        logger.debug(
            "failed to read persisted final_verdict for event=%s",
            event_id,
            exc_info=True,
        )
        return FinalVerdict.NONE
    if event is None:
        return FinalVerdict.NONE
    verdict = getattr(event, "final_verdict", None)
    if isinstance(verdict, FinalVerdict):
        return verdict
    if isinstance(verdict, str):
        try:
            return FinalVerdict(verdict)
        except ValueError:
            return FinalVerdict.NONE
    return FinalVerdict.NONE


class _AgentProtocol(Protocol):
    async def execute(self, input: Any) -> Any: ...


@dataclass(frozen=True)
class AnalysisOnlyPipelineResult:
    """Outcome of a single analysis-only run."""

    event_id: str
    triage_result: TriageResult
    evidence_output: EvidenceOutput | None = None
    rag_output: RAGOutput | None = None
    rag_degraded: bool = False
    risk_assessment: RiskAssessment | None = None
    report: InvestigationReport | None = None
    final_verdict: FinalVerdict = FinalVerdict.NONE
    analysis_only_complete: bool = False
    status: EventStatus | None = None
    disposition_policy: str | None = None
    short_circuit: bool = False


def assert_analysis_only_mode(settings: Settings | None = None) -> None:
    """Fail closed unless mock/offline side effects are disabled."""
    cfg = settings or get_settings()
    if cfg.allow_live_side_effects or cfg.allow_xdr_writeback:
        raise ConfigurationError(
            "AnalysisOnlyPipeline requires ALLOW_LIVE_SIDE_EFFECTS=false "
            "and ALLOW_XDR_WRITEBACK=false",
            error_code="configuration_error",
            details={
                "allow_live_side_effects": cfg.allow_live_side_effects,
                "allow_xdr_writeback": cfg.allow_xdr_writeback,
            },
        )
    if not is_mock_source_mode(cfg.source_mode) or not is_mock_disposition_mode(
        cfg.disposition_mode
    ):
        raise ConfigurationError(
            "AnalysisOnlyPipeline requires SOURCE_MODE and DISPOSITION_MODE mock modes",
            error_code="configuration_error",
            details={"source_mode": cfg.source_mode, "disposition_mode": cfg.disposition_mode},
        )


@dataclass
class _ResumeHydration:
    triage_result: TriageResult | None = None
    evidence_output: EvidenceOutput | None = None
    rag_output: RAGOutput | None = None
    graph_output: GraphOutput | None = None
    rag_degraded: bool = False
    risk_assessment: RiskAssessment | None = None
    report: InvestigationReport | None = None
    fp_adjudication: Any = None
    alert_text: str = ""


class AnalysisOnlyPipeline:
    """Temporary sequential analysis pipeline (pre-SuperAgent, ISSUE-054).

    Only runs in dev/offline mode. High-risk required-disposition events stay at
    REPORTING; only ``disposition_policy=not_required`` events may reach CLOSED.
    """

    def __init__(
        self,
        *,
        triage_agent: TriageAgent | _AgentProtocol,
        evidence_agent: EvidenceAgent | _AgentProtocol,
        rag_agent: _AgentProtocol,
        graph_agent: _AgentProtocol | None = None,
        risk_agent: RiskAgent | _AgentProtocol,
        report_agent: ReportAgent | _AgentProtocol,
        event_service: EventService | Any | None = None,
        state_machine: StateMachinePort | None = None,
        context_store: Any | None = None,
        session_factory: Any | None = None,
        working_memory: Any | None = None,
        degraded_flags: Any | None = None,
        settings: Settings | None = None,
        memory_agent: Any | None = None,
        agent_task_service: Any | None = None,
        agent_artifact_service: Any | None = None,
        content_projection_service: Any | None = None,
        convergence_guard: Any | None = None,
        output_quality_evaluator: Any | None = None,
        knowledge_store: Any | None = None,
    ) -> None:
        self._triage = triage_agent
        self._evidence = evidence_agent
        self._rag = rag_agent
        self._graph = graph_agent
        self._risk = risk_agent
        self._report = report_agent
        self._event_service = event_service
        self._state_machine = state_machine
        self._context_store = context_store
        self._session_factory = session_factory
        self._working_memory = working_memory
        self._degraded_flags = degraded_flags
        self._settings = settings
        self._memory_agent = memory_agent
        self._memory_tasks: set[asyncio.Task[Any]] = set()
        self._agent_task_service = agent_task_service
        self._agent_artifact_service = agent_artifact_service
        self._content_projection_service = content_projection_service
        self._convergence_guard = convergence_guard
        self._output_quality_evaluator = output_quality_evaluator
        self._knowledge_store = knowledge_store
        self._compiled_graph: Any | None = None

        # Back-compat aliases for ISSUE-047 unit tests.
        self.triage_agent = triage_agent
        self.evidence_agent = evidence_agent
        self.rag_agent = rag_agent
        self.graph_agent = graph_agent
        self.risk_agent = risk_agent
        self.report_agent = report_agent
        self.event_service = event_service
        self.settings = settings

    @property
    def compiled_graph(self) -> Any:
        """Return the unified LangGraph ``CompiledStateGraph`` for analysis-only mode."""
        if self._compiled_graph is None:
            self._compiled_graph = self._build_analysis_graph()
        return self._compiled_graph

    def _build_analysis_graph(self) -> Any:
        from app.orchestration.workflow_graph import build_analysis_only_graph

        agents: dict[str, Any] = {
            "triage_agent": self._triage,
            "evidence_agent": self._evidence,
            "risk_agent": self._risk,
            "report_agent": self._report,
        }
        if self._rag is not None:
            agents["rag_agent"] = self._rag
        if self._graph is not None:
            agents["graph_agent"] = self._graph
        if self._memory_agent is not None:
            agents["memory_agent"] = self._memory_agent
        services: dict[str, Any] = {
            "event_service": self._event_service,
            "state_machine": self._state_machine,
            "context_store": self._context_store,
            "session_factory": self._session_factory,
            "working_memory": self._working_memory,
            "degraded_flags": self._degraded_flags,
            "agent_task_service": self._agent_task_service,
            "agent_artifact_service": self._agent_artifact_service,
            "content_projection_service": self._content_projection_service,
            "convergence_guard": self._convergence_guard,
            "knowledge_store": self._knowledge_store,
            "react_enabled": False,
        }
        return build_analysis_only_graph(agents, services)

    async def run(
        self,
        event_id: str,
        *,
        raw_event_summary: str = "",
        hint_entities: Any | None = None,
        generate_report: bool = True,
        allow_resume: bool = False,
    ) -> AnalysisOnlyPipelineResult:
        """Execute the analysis-only pipeline for *event_id*.

        ISSUE-168: the pipeline shares the production ConvergenceGuard with the
        LLM client / ToolExecutor, so the counters are released when the run
        finishes (success or failure) — matching the SuperAgent terminal-state
        reset contract (ISSUE-052), otherwise a re-investigation of the same
        event would start from stale counters and the in-process ``_states``
        dict would grow unboundedly.

        *allow_resume*: Celery redelivery may continue from a mid-pipeline
        status using persisted EventContext. First HTTP dispatch stays
        NEW-only (ISSUE-183 concurrent loser still skips, not FAILED).
        """
        try:
            return await self._run(
                event_id,
                raw_event_summary=raw_event_summary,
                hint_entities=hint_entities,
                generate_report=generate_report,
                allow_resume=allow_resume,
            )
        finally:
            self._reset_convergence_guard(event_id)
            pending = [task for task in tuple(self._memory_tasks) if not task.done()]
            if pending:
                await asyncio.wait(pending, timeout=45.0)

    def _reset_convergence_guard(self, event_id: str) -> None:
        """Release convergence counters for *event_id* after the run.

        Mirrors ``SuperAgent._reset_convergence_guard``: guard internals must
        never break the pipeline, so a failure here is only logged.
        """
        guard = self._convergence_guard
        if guard is None:
            return
        try:
            guard.reset(event_id)
        except Exception:
            logger.debug(
                "AnalysisOnlyPipeline: convergence_guard.reset failed for event=%s",
                event_id,
                exc_info=True,
            )

    async def _hydrate_resume_outputs(
        self,
        event_id: str,
        *,
        allow_resume: bool,
    ) -> _ResumeHydration:
        if not allow_resume or self._context_store is None:
            return _ResumeHydration()
        try:
            ctx = await self._context_store.get_full_context(event_id)
        except Exception:
            logger.debug(
                "AnalysisOnlyPipeline: resume hydrate failed event=%s",
                event_id,
                exc_info=True,
            )
            return _ResumeHydration()
        triage = _parse_persisted(TriageResult, getattr(ctx, "triage_result", None))
        evidence = _parse_persisted(EvidenceOutput, getattr(ctx, "evidence_output", None))
        rag = _parse_persisted(RAGOutput, getattr(ctx, "rag_output", None))
        graph = _parse_persisted(GraphOutput, getattr(ctx, "graph_output", None))
        risk = _parse_persisted(RiskAssessment, getattr(ctx, "risk_assessment", None))
        report = getattr(ctx, "report", None)
        if report is not None and not isinstance(report, InvestigationReport):
            report = _parse_persisted(InvestigationReport, report)
        alert_text = ""
        event_summary = getattr(ctx, "event", None)
        if event_summary is not None:
            title = getattr(event_summary, "title", "") or ""
            description = getattr(event_summary, "description", "") or ""
            alert_text = f"{title}. {description}".strip(" .")
        return _ResumeHydration(
            triage_result=triage,
            evidence_output=evidence,
            rag_output=rag,
            graph_output=graph,
            rag_degraded=bool(rag.degraded) if rag is not None else False,
            risk_assessment=risk,
            report=report,
            fp_adjudication=getattr(ctx, "fp_adjudication", None),
            alert_text=alert_text,
        )

    async def _run(
        self,
        event_id: str,
        *,
        raw_event_summary: str = "",
        hint_entities: Any | None = None,
        generate_report: bool = True,
        allow_resume: bool = False,
    ) -> AnalysisOnlyPipelineResult:
        """Internal pipeline stages (``run()`` owns guard reset in ``finally``)."""
        assert_analysis_only_mode(self._settings)

        event = None
        stage_cursor: EventStatus | None = None
        if self._event_service is not None and self._state_machine is not None:
            event = await self._event_service.get_event(event_id)
            if event is None:
                raise ShadowTraceError(
                    f"event {event_id} not found",
                    error_code="event_not_found",
                )
            stage_cursor = event.status
            if event.status is EventStatus.NEW:
                pass
            elif not allow_resume:
                raise InvalidStateTransitionError(
                    f"AnalysisOnlyPipeline requires event in NEW status, got {event.status.value}",
                    current=event.status,
                    target=EventStatus.TRIAGING,
                    details={"event_id": event_id},
                )
            elif event.status in {EventStatus.CLOSED, EventStatus.FAILED}:
                raise InvalidStateTransitionError(
                    f"AnalysisOnlyPipeline cannot resume terminal status {event.status.value}",
                    current=event.status,
                    target=EventStatus.TRIAGING,
                    details={"event_id": event_id},
                )
        elif self._event_service is not None and self._state_machine is None:
            # ISSUE-047 unit tests: event_service tracks verdicts only.
            pass

        persisted = await self._hydrate_resume_outputs(event_id, allow_resume=allow_resume)
        disposition_policy = DispositionPolicy.NOT_REQUIRED
        if event is not None and hasattr(event, "disposition_policy"):
            disposition_policy = event.disposition_policy

        from typing import cast

        from langchain_core.runnables import RunnableConfig

        from app.orchestration.graph_state import InvestigationState
        from app.orchestration.workflow_graph import invoke_investigation_graph

        initial_state: InvestigationState = {
            "event_id": event_id,
            "node_trace": [],
            "degraded_flags": [],
            "halted": False,
            "analysis_only_mode": True,
            "defer_response_execution": True,
            "generate_report": generate_report,
            "disposition_policy": disposition_policy.value,
            "event_status": (
                stage_cursor.value if stage_cursor is not None else EventStatus.NEW.value
            ),
            "raw_event_summary": persisted.alert_text or raw_event_summary,
            "short_circuit": False,
        }
        if hint_entities is not None:
            initial_state["hint_entities"] = (
                hint_entities.model_dump(mode="json")
                if hasattr(hint_entities, "model_dump")
                else dict(hint_entities)
            )
        if event is not None:
            initial_state["title"] = getattr(event, "title", "") or ""
            event_type = getattr(event, "event_type", None)
            if event_type is not None:
                initial_state["event_type"] = (
                    event_type.value if hasattr(event_type, "value") else str(event_type)
                )
            severity = getattr(event, "severity", None)
            if severity is not None:
                initial_state["severity"] = (
                    severity.value if hasattr(severity, "value") else str(severity)
                )
        if persisted.triage_result is not None:
            initial_state["triage_result"] = persisted.triage_result.model_dump(mode="json")
            initial_state["need_investigation"] = persisted.triage_result.need_investigation
        if persisted.evidence_output is not None:
            initial_state["evidence_output"] = persisted.evidence_output.model_dump(mode="json")
        if persisted.fp_adjudication is not None:
            initial_state["fp_adjudication"] = persisted.fp_adjudication
        if persisted.rag_output is not None:
            initial_state["rag_output"] = persisted.rag_output.model_dump(mode="json")
            initial_state["rag_degraded"] = bool(persisted.rag_degraded)
        if persisted.graph_output is not None:
            initial_state["graph_output"] = persisted.graph_output.model_dump(mode="json")
        if persisted.risk_assessment is not None:
            initial_state["risk_assessment"] = persisted.risk_assessment.model_dump(mode="json")
        if persisted.report is not None:
            initial_state["report"] = persisted.report.model_dump(mode="json")
            initial_state["report_generated"] = True

        graph = self.compiled_graph
        config: RunnableConfig = cast(RunnableConfig, {"configurable": {"thread_id": event_id}})
        final_state = await invoke_investigation_graph(graph, initial_state, config)

        triage_result = _parse_persisted(TriageResult, final_state.get("triage_result"))
        if triage_result is None:
            raise TypeError("TriageAgent must return TriageResult")
        evidence_output = _parse_persisted(EvidenceOutput, final_state.get("evidence_output"))
        rag_output = _parse_persisted(RAGOutput, final_state.get("rag_output"))
        rag_degraded = bool(final_state.get("rag_degraded", False))
        risk_assessment = _parse_persisted(RiskAssessment, final_state.get("risk_assessment"))
        report = _parse_persisted(InvestigationReport, final_state.get("report"))
        short_circuit = bool(final_state.get("short_circuit", False))
        final_verdict = await _read_persisted_final_verdict(self._event_service, event_id)
        if final_verdict is FinalVerdict.NONE and final_state.get("final_verdict"):
            try:
                final_verdict = FinalVerdict(str(final_state["final_verdict"]))
            except ValueError:
                pass

        result_status: EventStatus | None = None
        if final_state.get("event_status"):
            try:
                result_status = EventStatus(str(final_state["event_status"]))
            except ValueError:
                result_status = None

        if self._context_store is not None:
            await self._persist_analysis_only_complete(event_id)
        if result_status is EventStatus.CLOSED:
            self._schedule_memory_after_close(event_id)
        elif result_status is EventStatus.REPORTING:
            self._schedule_memory_after_analysis(event_id)

        return AnalysisOnlyPipelineResult(
            event_id=event_id,
            triage_result=triage_result,
            evidence_output=evidence_output,
            rag_output=rag_output,
            rag_degraded=rag_degraded,
            risk_assessment=risk_assessment,
            report=report if generate_report else None,
            final_verdict=final_verdict,
            analysis_only_complete=True,
            status=result_status,
            disposition_policy=disposition_policy.value,
            short_circuit=short_circuit,
        )

    async def _transition(
        self,
        event_id: str,
        target: EventStatus,
        *,
        context: TransitionContext | None = None,
        reason: str | None = None,
    ) -> None:
        if self._state_machine is not None:
            await self._state_machine.transition(
                event_id,
                target,
                context=context,
                operator=_PIPELINE_OPERATOR,
                reason=reason or f"analysis_only:{target.value}",
            )
            return
        if self._event_service is None:
            return
        transition = getattr(self._event_service, "transition_status", None)
        if transition is None:
            return
        await transition(
            event_id,
            target,
            context=context,
            operator=_PIPELINE_OPERATOR,
            reason=reason or f"analysis_only:{target.value}",
        )

    async def _run_triage(self, event_id: str, event: Any) -> tuple[TriageResult, str]:
        raw_summary = f"{event.title}. {event.description}"
        triage_input = await build_triage_agent_input(
            event_id,
            event_service=self._event_service,
        )
        updates: dict[str, Any] = {}
        if triage_input.raw_event_summary != raw_summary:
            updates["raw_event_summary"] = raw_summary
        event_entities = getattr(event, "entities", None)
        if triage_input.hint_entities == EntitySet() and event_entities is not None:
            updates["hint_entities"] = event_entities
        if updates:
            triage_input = triage_input.model_copy(update=updates)
        result = await self._triage.execute(triage_input)
        if not isinstance(result, TriageResult):
            raise TypeError("TriageAgent must return TriageResult")
        return result, raw_summary

    async def _run_evidence(
        self,
        event_id: str,
        triage_result: TriageResult,
        *,
        alert_text: str = "",
    ) -> EvidenceOutput:
        evidence_input = EvidenceAgentInput(
            event_id=event_id,
            triage_result=triage_result,
            alert_text=alert_text,
        )
        output = await self._evidence.execute(evidence_input)
        if not isinstance(output, EvidenceOutput):
            raise TypeError("EvidenceAgent must return EvidenceOutput")
        return output

    async def _run_graph(
        self,
        event_id: str,
        evidence_output: EvidenceOutput,
    ) -> GraphOutput | None:
        if self._graph is None:
            return None
        try:
            output = await self._graph.execute(
                GraphAgentInput(event_id=event_id, evidence_output=evidence_output)
            )
        except SoftTimeLimitExceeded:
            raise
        except Exception:
            logger.warning(
                "GraphAgent failed for event=%s; continuing without graph output",
                event_id,
                exc_info=True,
            )
            return None
        if not isinstance(output, GraphOutput):
            logger.warning(
                "GraphAgent returned unexpected type %s for event=%s; degrading",
                type(output).__name__,
                event_id,
            )
            return None
        return output

    async def _run_risk(
        self,
        event_id: str,
        triage_result: TriageResult,
        evidence_output: EvidenceOutput,
        rag_output: RAGOutput | None,
        graph_output: GraphOutput | None,
    ) -> RiskAssessment:
        risk_input = RiskAgentInput(
            event_id=event_id,
            triage_result=triage_result,
            evidence_output=evidence_output,
            rag_output=rag_output,
            graph_output=graph_output,
        )
        output = await self._risk.execute(risk_input)
        if not isinstance(output, RiskAssessment):
            raise TypeError("RiskAgent must return RiskAssessment")
        return output

    async def _run_report(
        self,
        event_id: str,
        evidence_output: EvidenceOutput,
        risk_assessment: RiskAssessment,
    ) -> InvestigationReport | None:
        # ISSUE-205: the analysis-only path never executes response/verify;
        # the shared builder backfills anything already persisted for this
        # event and otherwise reports the phases as NOT_EXECUTED (never the
        # silent 「暂无…」 placeholders).
        report_input = await build_report_agent_input(
            event_id,
            evidence_output=evidence_output,
            risk_assessment=risk_assessment,
            context_store=self._context_store,
            session_factory=self._session_factory,
        )
        report = await self._report.execute(report_input)
        if report is not None and not isinstance(report, InvestigationReport):
            raise TypeError("ReportAgent must return InvestigationReport or None")
        return report

    async def _generate_and_mark_report(
        self,
        event_id: str,
        evidence_output: EvidenceOutput,
        risk_assessment: RiskAssessment,
    ) -> InvestigationReport:
        """Run ReportAgent and persist success/failure observability (ISSUE-242)."""
        try:
            report = await self._run_report(event_id, evidence_output, risk_assessment)
            if report is None:
                raise ShadowTraceError(
                    "ReportAgent returned no report while generate_report=true",
                    error_code="report_generation_failed",
                    details={"event_id": event_id},
                )
            await self._persist_report_generated(event_id, True)
            return report
        except SoftTimeLimitExceeded:
            # ISSUE-314: soft-limit must not look like report_generation_failed.
            raise
        except Exception as exc:
            await self._mark_report_generation_failed(event_id, exc)
            raise

    async def _persist_report_generated(self, event_id: str, generated: bool) -> None:
        if self._context_store is not None:
            try:
                await self._context_store.set(event_id, "report_generated", generated)
            except Exception:
                logger.warning(
                    "Failed to persist report_generated=%s for event=%s",
                    generated,
                    event_id,
                    exc_info=True,
                )
        # ISSUE-254: keep durable API snapshot aligned with WM flag (assists ISSUE-250).
        if self._event_service is not None:
            try:
                await self._event_service.merge_report_generated_context_snapshot(
                    event_id, generated
                )
            except Exception:
                logger.warning(
                    "Failed to merge report_generated snapshot for event=%s",
                    event_id,
                    exc_info=True,
                )

    async def _mark_report_generation_failed(self, event_id: str, exc: Exception) -> None:
        """Make generate_report=true failures observable (never silent REPORTING)."""
        await self._persist_report_generated(event_id, False)
        if self._degraded_flags is None:
            return
        try:
            await self._degraded_flags.set_flag(
                event_id,
                "report_generation_failed",
                type(exc).__name__,
                writer=_PIPELINE_OPERATOR,
            )
        except Exception:
            logger.warning(
                "AnalysisOnlyPipeline: failed to record report_generation_failed event=%s",
                event_id,
                exc_info=True,
            )

    async def _run_fp_adjudication(
        self,
        event_id: str,
        triage_result: TriageResult,
        evidence_output: EvidenceOutput,
        *,
        event: Any | None,
    ) -> dict[str, Any] | None:
        source_snapshot = None
        occurred_at = None
        if self._context_store is not None:
            source_snapshot = await self._context_store.get(event_id, "source_snapshot")
        if event is not None:
            occurred_at = getattr(event, "occurred_at", None)
        fp_wm = None
        if self._working_memory is not None:
            fp_wm = self._working_memory.for_writer("PostEvidenceFpAdjudicator")
        result = await run_post_evidence_fp_adjudication(
            event_id=event_id,
            evidence_output=evidence_output,
            triage_result=triage_result,
            source_snapshot=source_snapshot if isinstance(source_snapshot, dict) else None,
            occurred_at=occurred_at,
            working_memory=fp_wm,
            knowledge_store=self._knowledge_store,
        )
        return result.model_dump(mode="json")

    async def _read_false_positive_match(self, event_id: str) -> dict[str, Any] | None:
        if self._context_store is None:
            return None
        fp_match = await self._context_store.get(event_id, "false_positive_match")
        if isinstance(fp_match, dict):
            return fp_match
        return None

    async def _persist_report_skipped(self, event_id: str) -> None:
        await self._persist_report_generated(event_id, False)

    async def _evaluate_quality_scores(self, event_id: str) -> None:
        """Run OutputQualityEvaluator at pipeline completion (ISSUE-233)."""
        if self._output_quality_evaluator is None or self._context_store is None:
            return
        from app.core.errors import OutputQualityEvaluationBlockedError
        from app.services.output_quality_evaluator import evaluate_investigation_quality_scores

        try:
            context = await self._context_store.get_full_context(event_id)
            await evaluate_investigation_quality_scores(
                self._output_quality_evaluator,
                context,
            )
        except SoftTimeLimitExceeded:
            # ISSUE-314: soft-limit ownership stays at the Celery task layer.
            raise
        except OutputQualityEvaluationBlockedError:
            raise
        except Exception:
            logger.warning(
                "AnalysisOnlyPipeline: quality evaluation failed for event=%s",
                event_id,
                exc_info=True,
            )

    async def _persist_analysis_only_complete(self, event_id: str) -> None:
        await self._evaluate_quality_scores(event_id)
        if self._context_store is None:
            raise DependencyUnavailableError(
                "analysis_only_complete persistence requires context_store"
            )
        await persist_analysis_only_complete_authoritative(
            event_id,
            context_store=self._context_store,
            event_service=self._event_service,
            degraded_flags=self._degraded_flags,
            writer=_PIPELINE_OPERATOR,
            refresh_closed_snapshot=True,
        )

    def _schedule_memory_after_analysis(self, event_id: str) -> asyncio.Task[Any] | None:
        """Fire-and-forget profile-only early enqueue after analysis completion.

        ISSUE-208: REPORTING snapshot → MemoryAgent enqueues profile-only
        candidates (fp_rule / history_case still require CLOSED inside
        MemoryAgent). Failures never block the analysis pipeline.
        """
        return self._spawn_memory_task(event_id, EventStatus.REPORTING)

    def _schedule_memory_after_close(self, event_id: str) -> asyncio.Task[Any] | None:
        """Fire-and-forget full consolidation for analysis-only CLOSED events.

        ISSUE-208: the analysis-only pipeline owns its CLOSED transitions (short
        circuit / auto-close), so it must schedule the full MemoryAgent pass
        (history_case + fp_rule + profile) itself — SuperAgent's close hook does
        not run on this path.
        """
        return self._spawn_memory_task(event_id, EventStatus.CLOSED)

    def _spawn_memory_task(
        self,
        event_id: str,
        expected_status: EventStatus,
    ) -> asyncio.Task[Any] | None:
        if self._memory_agent is None or self._context_store is None or self._settings is None:
            return None
        # ISSUE-208 rollback: flag=false disables only the early (REPORTING)
        # enqueue; CLOSED consolidation always stays on (matches SuperAgent).
        if (
            expected_status is EventStatus.REPORTING
            and not self._settings.memory_enqueue_after_analysis
        ):
            return None
        task = asyncio.create_task(
            self._run_memory_consolidation(event_id, expected_status),
            name=f"memory-consolidation:{event_id}",
        )
        # Hold a strong reference so the task is never GC-dropped mid-await.
        self._memory_tasks.add(task)
        task.add_done_callback(self._memory_tasks.discard)
        return task

    async def _run_memory_consolidation(
        self,
        event_id: str,
        expected_status: EventStatus,
    ) -> None:
        """Best-effort MemoryAgent pass; knowledge failures degrade."""
        context_store = self._context_store
        memory_agent = self._memory_agent
        if context_store is None or memory_agent is None:
            return
        try:
            context = await context_store.get_full_context(event_id)
            if context.event is None or context.event.status is not expected_status:
                # Snapshot moved past the scheduled status (e.g. REPORTING was
                # closed meanwhile) — the current-status path owns consolidation.
                return
            # Lazy import: super_agent pulls heavy orchestration deps that
            # create a circular import at module load time.
            from app.agents.super_agent import _investigation_result_from_context

            result = _investigation_result_from_context(context)
            await memory_agent.execute(
                MemoryAgentInput(event_id=event_id, investigation_result=result)
            )
        except Exception as exc:
            flag_name = (
                "memory_after_analysis_failed"
                if expected_status is EventStatus.REPORTING
                else "memory_after_close_failed"
            )
            logger.warning(
                "AnalysisOnlyPipeline: memory consolidation failed event=%s flag=%s: %s",
                event_id,
                flag_name,
                exc,
            )
            if self._degraded_flags is not None:
                try:
                    await self._degraded_flags.set_flag(
                        event_id,
                        flag_name,
                        type(exc).__name__,
                        writer=_PIPELINE_OPERATOR,
                    )
                except Exception:
                    logger.warning(
                        "AnalysisOnlyPipeline: failed to record degraded flag event=%s",
                        event_id,
                        exc_info=True,
                    )

    async def _short_circuit_close(
        self,
        event_id: str,
        event: Any,
        triage_result: TriageResult,
        *,
        generate_report: bool = True,
    ) -> AnalysisOnlyPipelineResult:
        logger.info(
            "AnalysisOnlyPipeline: short-circuit close event=%s severity=%s generate_report=%s",
            event_id,
            triage_result.severity.value,
            generate_report,
        )

        placeholder_evidence = EvidenceOutput(
            evidence_list=[],
            conflicts=[],
            gaps=[],
            success_sources=[],
            failed_sources=[],
            overall_confidence=0.0,
            collection_status=CollectionStatus.COMPLETED,
        )
        placeholder_risk = RiskAssessment(
            risk_score=0,
            severity=triage_result.severity,
            confidence=0.9,
            risk_factors=[],
            possible_false_positive=True,
            scoring_mode=ScoringMode.RULE_ONLY,
        )

        fp_match = await self._read_false_positive_match(event_id)

        # ISSUE-204: optional report — skip ReportAgent and stay at REPORTING.
        if not generate_report:
            await self._persist_report_skipped(event_id)
            await self._persist_analysis_only_complete(event_id)
            await self._transition(
                event_id,
                EventStatus.REPORTING,
                context=TransitionContext(
                    need_investigation=False,
                    recommendation="low_risk_no_investigation",
                ),
                reason=build_fp_close_reason(
                    fp_match,
                    default="analysis_pipeline:short_circuit_no_report",
                ),
            )
            self._schedule_memory_after_analysis(event_id)
            return AnalysisOnlyPipelineResult(
                event_id=event_id,
                triage_result=triage_result,
                evidence_output=placeholder_evidence,
                rag_output=None,
                rag_degraded=False,
                risk_assessment=placeholder_risk,
                report=None,
                final_verdict=FinalVerdict.NONE,
                analysis_only_complete=True,
                status=EventStatus.REPORTING,
                disposition_policy="not_required",
                short_circuit=True,
            )

        report = await self._generate_and_mark_report(
            event_id,
            placeholder_evidence,
            placeholder_risk,
        )

        ctx = TransitionContext(
            need_investigation=False,
            recommendation="low_risk_no_investigation",
        )
        await self._persist_analysis_only_complete(event_id)
        await self._transition(
            event_id,
            EventStatus.CLOSED,
            context=ctx,
            reason=build_fp_close_reason(
                fp_match,
                default="analysis_pipeline:short_circuit_closed",
            ),
        )

        # ISSUE-208: short-circuit close — schedule full CLOSED consolidation.
        self._schedule_memory_after_close(event_id)
        return AnalysisOnlyPipelineResult(
            event_id=event_id,
            triage_result=triage_result,
            evidence_output=placeholder_evidence,
            rag_output=None,
            rag_degraded=False,
            risk_assessment=placeholder_risk,
            report=report,
            final_verdict=FinalVerdict.NONE,
            analysis_only_complete=True,
            status=EventStatus.CLOSED,
            disposition_policy="not_required",
            short_circuit=True,
        )


__all__ = [
    "AnalysisOnlyPipeline",
    "AnalysisOnlyPipelineResult",
    "assert_analysis_only_mode",
    "run_rag_stage",
]
