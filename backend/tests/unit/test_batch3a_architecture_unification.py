"""Unit tests for Batch 3A architectural unification and adapter boundaries."""

from __future__ import annotations

from typing import Any

import pytest
from langgraph.graph.state import CompiledStateGraph

from app.adapters.contracts import (
    EndpointCommandValidationError,
    EventClassificationRegistry,
    get_adapter_port_registry,
    get_endpoint_disposition_port,
    get_event_classification_registry,
    get_operation_catalog_port,
    get_parameter_view_port,
    get_recovery_command_port,
    get_telemetry_evidence_port,
)
from app.adapters.disposition.base import BaseDispositionAdapter, DispositionAdapterCapabilities
from app.adapters.disposition.http_adapter import HttpDispositionAdapter
from app.adapters.ohos_probe.adapter import (
    OhosProbeDispositionAdapter,
    probe_capability_manifest,
)
from app.adapters.ohos_probe.command import ProbeCommandValidationError
from app.adapters.registry import DispositionAdapterRegistry
from app.agents import super_agent as super_agent_mod
from app.agents.super_agent import SuperAgent
from app.core.config import Settings
from app.core.errors import InvalidStateTransitionError
from app.models.agent_io import (
    CollectionStatus,
    EvidenceOutput,
    GraphOutput,
    RAGOutput,
    RiskAssessment,
    ScoringMode,
    TriageResult,
)
from app.models.context import EventContext
from app.models.disposition import DispositionCommand, DispositionReceipt
from app.models.enums import (
    CanonicalEventCategory,
    ConnectorStatus,
    DispositionPolicy,
    EventStatus,
    EventType,
    FinalVerdict,
    Severity,
    WritebackReadiness,
)
from app.models.report import InvestigationReport
from app.models.security_event import EventSummary
from app.models.side_effect_convergence import (
    OutstandingSideEffectView,
    SideEffectConvergenceSummary,
)
from app.models.workflow import TransitionContext, validate_closed_gate
from app.orchestration.convergence_guard import ConvergenceGuard
from app.orchestration.workflow_graph import (
    NODE_APPROVAL,
    NODE_CLOSE,
    NODE_EVIDENCE,
    NODE_EXECUTE,
    NODE_REPORT,
    NODE_RESPONSE,
    NODE_RISK,
    NODE_TRIAGE,
    NODE_VERIFY,
    build_analysis_only_graph,
    build_investigation_graph,
)
from app.services.analysis_only_pipeline import AnalysisOnlyPipeline
from app.services.writeback_close_gate import (
    requires_remote_status_writeback,
    resolve_event_close_strategy,
)
from app.tools.adapters.base import AdapterConfig


class _StubTriage:
    def __init__(self, *, need_investigation: bool = True) -> None:
        self._need_investigation = need_investigation
        self.calls = 0

    async def execute(self, input: Any) -> TriageResult:
        _ = input
        self.calls += 1
        return TriageResult(
            event_type=EventType.A1_PROCESS,
            severity=Severity.MEDIUM if self._need_investigation else Severity.LOW,
            need_investigation=self._need_investigation,
            reasoning="stub triage",
        )


class _StubEvidence:
    def __init__(self) -> None:
        self.calls = 0

    async def execute(self, input: Any) -> EvidenceOutput:
        _ = input
        self.calls += 1
        return EvidenceOutput(
            evidence_list=[],
            conflicts=[],
            gaps=[],
            success_sources=[],
            failed_sources=[],
            overall_confidence=0.8,
            collection_status=CollectionStatus.COMPLETED,
        )


class _StubRAG:
    async def execute(self, input: Any) -> RAGOutput:
        _ = input
        return RAGOutput(degraded=False)


class _StubGraph:
    async def execute(self, input: Any) -> GraphOutput:
        _ = input
        return GraphOutput(degraded=False)


class _StubRisk:
    def __init__(self) -> None:
        self.calls = 0

    async def execute(self, input: Any) -> RiskAssessment:
        _ = input
        self.calls += 1
        return RiskAssessment(
            risk_score=42,
            severity=Severity.MEDIUM,
            confidence=0.85,
            scoring_mode=ScoringMode.RULE_ONLY,
        )


class _StubReport:
    def __init__(self) -> None:
        self.calls = 0

    async def execute(self, input: Any) -> InvestigationReport:
        self.calls += 1
        return InvestigationReport(
            report_id=f"rep-{input.event_id}",
            event_id=input.event_id,
            title="Stub report",
            summary="Stub summary",
        )


class _StubPlanner:
    async def execute(self, input: Any) -> Any:
        from app.models.agent_io import ExecutionPlan, PlanStep

        return ExecutionPlan(
            plan_id=f"plan-{input.event_id}",
            event_id=input.event_id,
            steps=[
                PlanStep(step_order=1, assigned_agent="evidence_agent", step_goal="collect"),
                PlanStep(step_order=2, assigned_agent="risk_agent", step_goal="score"),
            ],
        )

    async def plan_disposition_only(self, context: Any) -> Any:
        from app.models.agent_io import ExecutionPlan

        return ExecutionPlan(
            plan_id=f"plan-{context.event.event_id}",
            event_id=context.event.event_id,
            steps=[],
        )


class _InMemoryStore:
    def __init__(self, event_id: str, policy: DispositionPolicy) -> None:
        self._ctx = EventContext(
            event=EventSummary(
                event_id=event_id,
                event_type=EventType.A1_PROCESS,
                title="Test Event",
                status=EventStatus.NEW,
                severity=Severity.MEDIUM,
                risk_score=0,
                final_verdict=FinalVerdict.NONE,
                writeback_required=policy is DispositionPolicy.REQUIRED,
                writeback_readiness=WritebackReadiness.NOT_REQUIRED,
                disposition_policy=policy,
            )
        )
        self._values: dict[tuple[str, str], Any] = {}

    async def get_full_context(self, event_id: str) -> EventContext:
        _ = event_id
        return self._ctx

    async def set_full_context(self, event_id: str, context: EventContext) -> None:
        _ = event_id
        self._ctx = context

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


def _offline_settings() -> Settings:
    return Settings(
        source_mode="mock",
        disposition_mode="mock",
        allow_live_side_effects=False,
        allow_xdr_writeback=False,
    )


def test_handwritten_super_agent_graph_runner_removed() -> None:
    assert not hasattr(super_agent_mod, "_StateGraph")
    assert not hasattr(super_agent_mod, "_CompiledGraph")


def test_analysis_only_graph_is_compiled_langgraph_without_response_nodes() -> None:
    compiled = build_investigation_graph(
        {
            "triage_agent": _StubTriage(),
            "evidence_agent": _StubEvidence(),
            "risk_agent": _StubRisk(),
            "report_agent": _StubReport(),
        },
        {},
        mode="analysis_only",
    )
    assert isinstance(compiled, CompiledStateGraph)
    nodes = set(compiled.get_graph().nodes)
    for expected in (NODE_TRIAGE, NODE_EVIDENCE, NODE_RISK, NODE_REPORT, NODE_CLOSE):
        assert expected in nodes
    for forbidden in (NODE_RESPONSE, NODE_APPROVAL, NODE_EXECUTE, NODE_VERIFY):
        assert forbidden not in nodes


@pytest.mark.asyncio
async def test_analysis_only_pipeline_runs_unified_langgraph() -> None:
    triage = _StubTriage(need_investigation=True)
    evidence = _StubEvidence()
    risk = _StubRisk()
    report = _StubReport()
    guard = ConvergenceGuard()
    store = _InMemoryStore("evt-uni-1", DispositionPolicy.NOT_REQUIRED)
    pipeline = AnalysisOnlyPipeline(
        triage_agent=triage,
        evidence_agent=evidence,
        rag_agent=_StubRAG(),
        graph_agent=_StubGraph(),
        risk_agent=risk,
        report_agent=report,
        context_store=store,
        settings=_offline_settings(),
        convergence_guard=guard,
    )
    assert isinstance(pipeline.compiled_graph, CompiledStateGraph)

    result = await pipeline.run("evt-uni-1", raw_event_summary="suspicious exec")
    assert result.analysis_only_complete is True
    assert result.status is EventStatus.CLOSED
    assert result.short_circuit is False
    assert result.report is not None
    assert result.report.report_id == "rep-evt-uni-1"
    assert (triage.calls, evidence.calls, risk.calls, report.calls) == (1, 1, 1, 1)


@pytest.mark.asyncio
async def test_analysis_only_pipeline_short_circuit_and_skip_report() -> None:
    triage = _StubTriage(need_investigation=False)
    evidence = _StubEvidence()
    risk = _StubRisk()
    report = _StubReport()
    store = _InMemoryStore("evt-uni-2", DispositionPolicy.NOT_REQUIRED)
    pipeline = AnalysisOnlyPipeline(
        triage_agent=triage,
        evidence_agent=evidence,
        rag_agent=_StubRAG(),
        graph_agent=_StubGraph(),
        risk_agent=risk,
        report_agent=report,
        context_store=store,
        settings=_offline_settings(),
    )
    closed = await pipeline.run("evt-uni-2", raw_event_summary="benign")
    assert closed.short_circuit is True
    assert closed.status is EventStatus.CLOSED
    assert evidence.calls == 0
    assert risk.calls == 0
    assert report.calls == 1

    store_no_rep = _InMemoryStore("evt-uni-3", DispositionPolicy.NOT_REQUIRED)
    pipeline_no_rep = AnalysisOnlyPipeline(
        triage_agent=_StubTriage(need_investigation=True),
        evidence_agent=_StubEvidence(),
        rag_agent=_StubRAG(),
        graph_agent=_StubGraph(),
        risk_agent=_StubRisk(),
        report_agent=_StubReport(),
        context_store=store_no_rep,
        settings=_offline_settings(),
    )
    halted = await pipeline_no_rep.run("evt-uni-3", generate_report=False)
    assert halted.status is EventStatus.REPORTING
    assert halted.report is None


@pytest.mark.asyncio
async def test_super_agent_without_injected_graph_uses_langgraph_kernel() -> None:
    store = _InMemoryStore("evt-sa-1", DispositionPolicy.NOT_REQUIRED)
    agent = SuperAgent(
        triage_agent=_StubTriage(need_investigation=True),
        evidence_agent=_StubEvidence(),
        planner_agent=_StubPlanner(),  # type: ignore[arg-type]
        risk_agent=_StubRisk(),
        report_agent=_StubReport(),
        context_store=store,
    )
    graph = agent._build_unified_graph(context_store=store, build_graph=build_analysis_only_graph)
    assert isinstance(graph, CompiledStateGraph)

    await agent.investigate("evt-sa-1", publish_lifecycle=False)
    ctx = await store.get_full_context("evt-sa-1")
    assert ctx.triage_result is not None
    assert ctx.evidence_output is not None
    assert ctx.risk_assessment is not None
    assert ctx.report is not None
    assert ctx.event is not None
    assert ctx.event.status is EventStatus.CLOSED


class _CustomLocalCloseAdapter(BaseDispositionAdapter):
    name = "custom_edge_sensor"
    supported_source_products = ("custom_edge_sensor",)

    def capabilities(self) -> DispositionAdapterCapabilities:
        return DispositionAdapterCapabilities(close_strategy="local_verified_close")

    def validate_command(self, command: DispositionCommand) -> None:
        _ = command

    async def submit(self, command: DispositionCommand) -> DispositionReceipt:
        raise AssertionError("not used")

    async def health_check(self) -> ConnectorStatus:
        return ConnectorStatus.ONLINE


def test_close_strategy_contract_and_custom_adapter() -> None:
    assert OhosProbeDispositionAdapter.capabilities().close_strategy == "local_verified_close"
    assert probe_capability_manifest().close_strategy == "local_verified_close"
    http_adapter = HttpDispositionAdapter(
        AdapterConfig(endpoint="http://127.0.0.1:8000", auth_type="none", enabled=False)
    )
    assert http_adapter.capabilities().close_strategy == "remote_status_writeback"
    assert requires_remote_status_writeback("remote_status_writeback") is True
    assert requires_remote_status_writeback("local_verified_close") is False

    registry = DispositionAdapterRegistry()
    registry.register("custom_edge_sensor", _CustomLocalCloseAdapter())
    assert (
        resolve_event_close_strategy("custom_edge_sensor", disposition_registry=registry)
        == "local_verified_close"
    )
    assert (
        resolve_event_close_strategy("unknown_vendor", disposition_registry=registry)
        == "remote_status_writeback"
    )

    settled = SideEffectConvergenceSummary(event_id="evt-cs-1")
    ctx = TransitionContext(
        report_exists=True,
        disposition_policy=DispositionPolicy.REQUIRED,
        close_strategy="local_verified_close",
        side_effect_convergence=settled,
    )
    validate_closed_gate(ctx)
    with pytest.raises(InvalidStateTransitionError):
        validate_closed_gate(ctx.model_copy(update={"close_strategy": "remote_status_writeback"}))
    with pytest.raises(InvalidStateTransitionError):
        validate_closed_gate(ctx.model_copy(update={"report_exists": False}))
    pending = settled.model_copy(
        update={
            "gate_applicable_outstanding_count": 1,
            "outstanding_actions": [
                OutstandingSideEffectView(
                    action_id="act-1",
                    action_status="executing",
                    scope="gate_applicable",
                    execution_phase="immediate",
                    writeback_applicable=False,
                    plan_revision=1,
                    blocking_reason="outbox_undelivered",
                )
            ],
        }
    )
    with pytest.raises(InvalidStateTransitionError):
        validate_closed_gate(ctx.model_copy(update={"side_effect_convergence": pending}))


def test_canonical_event_categories_and_classification_registry() -> None:
    assert len(list(EventType)) == 9
    for et in EventType:
        assert isinstance(et.canonical_category, CanonicalEventCategory)
        assert et.canonical_category is not CanonicalEventCategory.OTHER

    reg = get_event_classification_registry()
    assert reg.resolve("A4_MEM_INJECT", source_product="ohos_edr_probe") == (
        EventType.A4_MEM_INJECT,
        CanonicalEventCategory.MEMORY_TAMPERING,
    )
    assert reg.canonical_category_for("B1_DSOFTBUS") is CanonicalEventCategory.IPC_DISTRIBUTED
    assert reg.canonical_category_for("UNKNOWN_TYPE") is CanonicalEventCategory.OTHER

    custom = EventClassificationRegistry()
    custom.register(
        source_product="custom_sensor",
        native_code="PROC_SPAWN",
        event_type=EventType.A1_PROCESS,
    )
    assert custom.resolve("PROC_SPAWN", source_product="custom_sensor") == (
        EventType.A1_PROCESS,
        CanonicalEventCategory.PROCESS_ACTIVITY,
    )


def test_neutral_ports_and_dynamic_monkeypatch(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.adapters.ohos_probe import server as probe_server

    assert issubclass(ProbeCommandValidationError, EndpointCommandValidationError)
    registry = get_adapter_port_registry()
    assert registry.resolve_close_strategy("ohos_edr_probe") == "local_verified_close"
    assert registry.resolve_close_strategy("unknown") == "remote_status_writeback"
    assert get_operation_catalog_port().operations()
    assert get_parameter_view_port().parameter_event_name == "PERSIST_PARAM_MODIFIED"
    assert get_recovery_command_port().is_managed_tool("ISOLATE_HOST") is True
    assert get_telemetry_evidence_port().tmp_root() == "/data/local/tmp/"

    sentinel = object()
    monkeypatch.setattr(probe_server, "get_ohos_probe_session_manager", lambda: sentinel)
    assert get_endpoint_disposition_port().get_session_manager() is sentinel


@pytest.mark.asyncio
async def test_state_machine_close_strategy_contract_real_db() -> None:
    import os
    import uuid

    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.db import models as orm
    from app.services.context_service import EventContextStore
    from app.services.state_machine_service import StateMachineService

    url = os.environ.get("DATABASE_URL")
    if not url:
        pytest.skip("set DATABASE_URL for real DB StateMachineService close_strategy test")

    engine = create_async_engine(url, pool_pre_ping=True)
    session_factory = async_sessionmaker(engine, expire_on_commit=False)
    event_id = f"evt-cs-{uuid.uuid4().hex[:12]}"
    report_id = f"rep-{event_id}"

    class _NoopStore:
        async def set_event_summary(self, *args: Any, **kwargs: Any) -> None:
            _ = (args, kwargs)

        async def append_state_history(self, *args: Any, **kwargs: Any) -> None:
            _ = (args, kwargs)

        async def get_full_context(self, eid: str) -> EventContext:
            _ = eid
            return EventContext()

        async def refresh_closed_snapshot(self, *args: Any, **kwargs: Any) -> Any:
            _ = (args, kwargs)
            return EventContext()

        async def set_ttl(self, *args: Any, **kwargs: Any) -> None:
            _ = (args, kwargs)

    registry = DispositionAdapterRegistry()
    registry.register("custom_edge_sensor", _CustomLocalCloseAdapter())
    sm = StateMachineService(
        session_factory,
        _NoopStore(),  # type: ignore[arg-type]
        disposition_registry=registry,
    )
    try:
        async with session_factory() as session, session.begin():
            session.add(
                orm.SecurityEvent(
                    event_id=event_id,
                    title="Custom edge sensor event",
                    status=EventStatus.REPORTING.value,
                    event_type=EventType.A1_PROCESS.value,
                    severity=Severity.HIGH.value,
                    disposition_policy=DispositionPolicy.REQUIRED.value,
                    creation_source_ref={
                        "source_product": "custom_edge_sensor",
                        "source_tenant_id": "t1",
                        "connector_id": "edge-1",
                        "source_kind": "alert",
                        "source_object_id": event_id,
                        "source_object_type": "alert",
                    },
                )
            )
            await session.flush()
            session.add(
                orm.Report(
                    report_id=report_id,
                    event_id=event_id,
                    title="Report",
                    summary="Summary",
                    sections=[],
                )
            )

        with pytest.raises(InvalidStateTransitionError):
            await sm.transition(
                event_id,
                EventStatus.CLOSED,
                operator="InvestigationGraph",
                reason="auto close must be rejected",
            )

        closed = await sm.transition(
            event_id,
            EventStatus.CLOSED,
            operator="principal:alice",
            reason="human local_verified_close",
        )
        assert closed.status is EventStatus.CLOSED
    finally:
        async with session_factory() as session, session.begin():
            await session.execute(
                text("DELETE FROM report WHERE report_id = :rid"),
                {"rid": report_id},
            )
            await session.execute(
                text("DELETE FROM security_event WHERE event_id = :eid"),
                {"eid": event_id},
            )
        await engine.dispose()
    _ = EventContextStore

