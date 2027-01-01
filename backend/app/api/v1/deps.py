"""FastAPI dependency injection thin proxy over ``RuntimeContainer`` (ISSUE-038 / ISSUE-058).

All lazy service lifecycles are owned by ``app.core.container.RuntimeContainer``
(partitioned into process-scoped pool-safe resources and per-event-loop resources).
This module preserves every public and internal dependency signature so routes,
Celery tasks, ``app.dependency_overrides``, and existing unit tests remain 100%
compatible without module-level ``global _xxx`` singletons.

IMPORTANT: Service imports stay lazy inside factory functions to avoid circular
imports with ``app.api.v1.schemas`` -> ``app.services.context_service``.
"""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Annotated, Any

from fastapi import Depends
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.core.container import get_runtime_container
from app.core.redis_client import RedisClient
from app.db.session_provider import get_session_provider, reset_session_provider

if TYPE_CHECKING:
    from app.orchestration.graph_resume_observability import ResumeStatus
    from app.services.execution_job_query_service import ExecutionJobQueryService

logger = logging.getLogger(__name__)
_PLAYBOOK_NOTICE: dict[str, object] = {"key": None, "count": 0}


def note_playbook_resources(resources: Any) -> None:
    if resources.status == "ready":
        return
    notice = (resources.status, tuple(resources.reasons), resources.active_release_id)
    _PLAYBOOK_NOTICE["count"] = int(_PLAYBOOK_NOTICE["count"] or 0) + 1  # type: ignore[call-overload]
    if _PLAYBOOK_NOTICE["key"] != notice:
        _PLAYBOOK_NOTICE["key"] = notice
        logger.warning(
            "Playbook resources not ready during investigation stack build",
            extra={
                "status": resources.status,
                "reasons": list(resources.reasons),
                "mode": resources.mode,
                "active_release_id": resources.active_release_id,
                "repeat_count": _PLAYBOOK_NOTICE["count"],
            },
        )


def _get_session_factory() -> async_sessionmaker[AsyncSession]:
    return get_session_provider().session_factory()


def _get_redis() -> RedisClient:
    return get_runtime_container().get_redis()


def _get_context_store() -> Any:
    def _build() -> Any:
        from app.services.context_service import EventContextStore

        return EventContextStore(_get_redis(), _get_session_factory())

    return get_runtime_container().get_loop_service("context_store", _build)


def _get_degraded_flags() -> Any:
    def _build() -> Any:
        from app.services.degraded_flag_service import create_degraded_flag_service

        store = _get_context_store()
        return create_degraded_flag_service(store, _get_session_factory())

    return get_runtime_container().get_loop_service("degraded_flags", _build)


def _get_decision_record_service() -> Any:
    def _build() -> Any:
        from app.services.decision_record_service import DecisionRecordService

        return DecisionRecordService(
            _get_session_factory(),
            degraded_flag_service=_get_degraded_flags(),
        )

    return get_runtime_container().get_loop_service("decision_record_service", _build)


def _get_tool_call_grant_service() -> Any:
    def _build() -> Any:
        from app.services.tool_call_budget_reservation import ToolCallBudgetReservationService
        from app.services.tool_call_grant_service import ToolCallGrantService

        settings = get_settings()
        return ToolCallGrantService(
            _get_session_factory(),
            budget_reservation=ToolCallBudgetReservationService(
                _get_redis(),
                attempt_redis_recovery=settings.budget_attempt_redis_recovery,
                recovery_interval_seconds=settings.budget_redis_recovery_interval_seconds,
            ),
        )

    return get_runtime_container().get_loop_service("tool_call_grant_service", _build)


def _get_agent_task_service() -> Any:
    def _build() -> Any:
        from app.services.agent_task_service import AgentTaskService

        return AgentTaskService(
            _get_session_factory(),
            grant_service=_get_tool_call_grant_service(),
        )

    return get_runtime_container().get_loop_service("agent_task_service", _build)


def _get_agent_artifact_service() -> Any:
    def _build() -> Any:
        from app.services.agent_artifact_service import AgentArtifactService

        return AgentArtifactService(_get_session_factory())

    return get_runtime_container().get_process_service("agent_artifact_service", _build)


def _get_content_projection_service() -> Any:
    def _build() -> Any:
        from app.services.content_projection_service import ContentProjectionService

        return ContentProjectionService()

    return get_runtime_container().get_process_service("content_projection_service", _build)


def _get_audit_log() -> Any:
    def _build() -> Any:
        from app.services.event_audit_log_service import EventAuditLogService

        return EventAuditLogService(
            _get_session_factory(),
            opensearch=_get_opensearch_client(),
        )

    return get_runtime_container().get_process_service("audit_log", _build)


def _get_event_bus() -> Any:
    def _build() -> Any:
        from app.core.event_bus import EventBus

        return EventBus(_get_redis())

    return get_runtime_container().get_loop_service("event_bus", _build)


async def get_event_service() -> Any:
    async def _build() -> Any:
        from app.services.auto_investigate_policy import AutoInvestigatePolicyService
        from app.services.event_service import EventService
        from app.services.investigation_intent_service import InvestigationIntentService

        state_machine = await get_state_machine()
        intent_service = InvestigationIntentService(
            _get_session_factory(),
            policy=AutoInvestigatePolicyService(),
            degraded_flags=_get_degraded_flags(),
        )
        return EventService(
            _get_session_factory(),
            _get_context_store(),
            degraded_flags=_get_degraded_flags(),
            state_machine=state_machine,
            event_bus=_get_event_bus(),
            investigation_intent=intent_service,
        )

    return await get_runtime_container().aget_loop_service("event_service", _build)


async def get_investigation_intent_service() -> Any:
    async def _build() -> Any:
        from app.services.auto_investigate_policy import AutoInvestigatePolicyService
        from app.services.investigation_intent_service import InvestigationIntentService

        return InvestigationIntentService(
            _get_session_factory(),
            policy=AutoInvestigatePolicyService(),
            degraded_flags=_get_degraded_flags(),
        )

    return await get_runtime_container().aget_loop_service(
        "investigation_intent_service", _build
    )


async def get_behavior_observation_service() -> Any:
    def _build() -> Any:
        from app.services.behavior_observation_service import BehaviorObservationService

        return BehaviorObservationService(_get_session_factory())

    return get_runtime_container().get_process_service("behavior_observation_service", _build)


async def get_state_machine() -> Any:
    async def _build() -> Any:
        from app.services.state_machine_service import StateMachineService

        return StateMachineService(
            _get_session_factory(),
            _get_context_store(),
            audit_log=_get_audit_log(),
            degraded_flags=_get_degraded_flags(),
        )

    return await get_runtime_container().aget_loop_service("state_machine", _build)


def _get_impact_assessment_service() -> Any:
    """Return the ImpactAssessmentService singleton (ISSUE-079)."""

    def _build() -> Any:
        from app.services.impact_assessment_service import (
            ImpactAssessmentService,
            create_default_asset_provider,
        )

        return ImpactAssessmentService(
            asset_info_provider=create_default_asset_provider(),
        )

    return get_runtime_container().get_process_service("impact_assessment_service", _build)


async def get_approval_engine() -> Any:
    """Return the tiered approval engine (ISSUE-058)."""

    async def _build() -> Any:
        from app.adapters.ohos_probe.adapter import probe_capability_manifest
        from app.services.approval_engine import ApprovalEngine

        state_machine = await get_state_machine()
        return ApprovalEngine(
            _get_session_factory(),
            capability_manifest=probe_capability_manifest(),
            event_bus=_get_event_bus(),
            state_machine=state_machine,
            context_store=_get_context_store(),
            resume_investigation=_resume_investigation,
            impact_assessment_service=_get_impact_assessment_service(),
            manual_resolution=await get_manual_resolution_service(),
        )

    return await get_runtime_container().aget_loop_service("approval_engine", _build)


ApprovalEngineDep = Annotated[Any, Depends(get_approval_engine)]


def get_memory_governance() -> Any:
    """Return the shared memory review and promotion service."""

    def _build() -> Any:
        from app.core.embedding.factory import get_embedding_client
        from app.services.case_kb_service import CaseKBService
        from app.services.knowledge_store import KnowledgeStore
        from app.services.memory_governance import MemoryGovernance
        from app.services.profile_service import ProfileService

        session_factory = _get_session_factory()
        knowledge_store = KnowledgeStore(session_factory, get_embedding_client())
        return MemoryGovernance(
            session_factory,
            case_kb_service=CaseKBService(knowledge_store, session_factory),
            profile_service=ProfileService(session_factory),
        )

    return get_runtime_container().get_loop_service("memory_governance", _build)


MemoryGovernanceDep = Annotated[Any, Depends(get_memory_governance)]


class _LazyEmbeddingService:
    """Defer embedding client construction until a vector path actually needs it.

    Catalog list/count/keyword search never touch embeddings; constructing the
    client eagerly would make ``GET /knowledge`` fail when embedding config is
    missing (ISSUE-279 review).
    """

    def __init__(self, settings: Any) -> None:
        self._settings = settings
        self._resolved: Any = None

    def _resolve(self) -> Any:
        if self._resolved is None:
            from app.core.embedding.factory import get_embedding_client

            self._resolved = get_embedding_client(settings=self._settings)
        return self._resolved

    def __getattr__(self, name: str) -> Any:
        return getattr(self._resolve(), name)


def get_knowledge_query_service() -> Any:
    """Return the shared knowledge catalog query service (ISSUE-279)."""

    def _build() -> Any:
        from app.services.knowledge_query_service import KnowledgeQueryService
        from app.services.knowledge_store import KnowledgeStore

        settings = get_settings()
        tenant_isolation_strict = settings.is_production()
        store = KnowledgeStore(
            _get_session_factory(),
            _LazyEmbeddingService(settings),  # type: ignore[arg-type]
            tenant_isolation_strict=tenant_isolation_strict,
        )
        return KnowledgeQueryService(
            store,
            require_tenant=tenant_isolation_strict,
        )

    return get_runtime_container().get_loop_service("knowledge_query_service", _build)


KnowledgeQueryDep = Annotated[Any, Depends(get_knowledge_query_service)]


def get_detection_governance_service() -> Any:
    """Return the shared detection governance decision service."""

    def _build() -> Any:
        from app.services.detection_governance_service import DetectionGovernanceService

        return DetectionGovernanceService(_get_session_factory())

    return get_runtime_container().get_process_service("detection_governance", _build)


DetectionGovernanceDep = Annotated[Any, Depends(get_detection_governance_service)]


def get_detection_rule_runtime_service() -> Any:
    def _build() -> Any:
        from app.services.detection_rule_runtime import DetectionRuleRuntimeService

        return DetectionRuleRuntimeService(_get_session_factory())

    return get_runtime_container().get_process_service("detection_rule_runtime", _build)


DetectionRuleRuntimeDep = Annotated[Any, Depends(get_detection_rule_runtime_service)]


def get_detection_context_projector() -> Any:
    """Return the shared detection context projector (ISSUE-127)."""

    def _build() -> Any:
        from app.services.detection_context_projector import DetectionContextProjector

        return DetectionContextProjector(
            _get_session_factory(),
            governance=get_detection_governance_service(),
        )

    return get_runtime_container().get_process_service("detection_context_projector", _build)


def get_detection_context_service() -> Any:
    """Return the shared detection context snapshot store (ISSUE-127)."""

    def _build() -> Any:
        from app.services.detection_context_service import DetectionContextService

        return DetectionContextService(_get_session_factory())

    return get_runtime_container().get_process_service("detection_context_service", _build)


async def get_detection_promotion_service() -> Any:
    """Return the shared detection promotion saga service (ISSUE-124)."""

    async def _build() -> Any:
        from app.ingestion.source_ingester import SourceIngester
        from app.services.detection_promotion_service import DetectionPromotionService

        settings = get_settings()
        session_factory = _get_session_factory()
        event_service = await get_event_service()
        ingester = SourceIngester(
            event_service,
            session_factory,
            source_mode=settings.source_mode,
        )
        return DetectionPromotionService(
            session_factory,
            governance=get_detection_governance_service(),
            event_service=event_service,
            source_ingester=ingester,
            context_projector=get_detection_context_projector(),
        )

    return await get_runtime_container().aget_loop_service("detection_promotion", _build)


DetectionPromotionDep = Annotated[Any, Depends(get_detection_promotion_service)]


def _get_adapter_registry() -> Any:
    def _build() -> Any:
        from app.adapters.factory import build_disposition_adapter_registry

        return build_disposition_adapter_registry(get_settings())

    return get_runtime_container().get_process_service("adapter_registry", _build)


async def _get_workflow_runtime() -> Any:
    async def _build() -> Any:
        from app.db import models as orm
        from app.orchestration.workflow_runtime import WorkflowRuntimeService

        async def resolve_event_status_update_readiness(event_id: str) -> Any:
            session_factory = _get_session_factory()
            async with session_factory() as session:
                row = await session.get(orm.SecurityEvent, event_id)
                if row is None:
                    raise KeyError(f"security_event not found: {event_id}")
                expected_event_version = int(row.row_version or 1)
            source_service = await get_disposition_source_service()
            result = await source_service.recheck_disposition_readiness(
                event_id,
                expected_event_version=expected_event_version,
            )
            return result.writeback_readiness

        return WorkflowRuntimeService(
            _get_session_factory(),
            event_service=await get_event_service(),
            readiness_resolver=resolve_event_status_update_readiness,
            decision_record_service=_get_decision_record_service(),
        )

    return await get_runtime_container().aget_loop_service("workflow_runtime", _build)


async def get_workflow_runtime() -> Any:
    """Public DI entry for Celery redelivery and other non-FastAPI callers."""
    return await _get_workflow_runtime()


async def _resume_investigation(event_id: str) -> ResumeStatus:
    """Resume graph orchestration after approval or writeback (ISSUE-059 / #613)."""
    settings = get_settings()
    mode = (settings.orchestration_mode or "graph").strip().lower()
    if mode != "graph":
        return "skipped"
    from app.orchestration.graph_resume_observability import execute_graph_resume_with_retry

    return await execute_graph_resume_with_retry(
        event_id,
        session_factory=_get_session_factory(),
        get_super_agent=get_super_agent,
        get_workflow_runtime=_get_workflow_runtime,
        degraded_flags=_get_degraded_flags(),
    )


async def get_manual_resolution_service() -> Any:
    async def _build() -> Any:
        from app.services.manual_resolution_service import ManualResolutionService

        return ManualResolutionService(
            _get_session_factory(),
            workflow_runtime=await _get_workflow_runtime(),
            resume_runner=_resume_investigation,
            degraded_flags=_get_degraded_flags(),
        )

    return await get_runtime_container().aget_loop_service("manual_resolution", _build)


async def get_disposition_sync() -> Any:
    async def _build() -> Any:
        from app.core.guardrails import OutboundDispositionGuard
        from app.services.disposition_sync_service import DispositionSyncService

        return DispositionSyncService(
            _get_session_factory(),
            context_store=_get_context_store(),
            adapter_registry=_get_adapter_registry(),
            outbound_guard=OutboundDispositionGuard(),
            event_bus=_get_event_bus(),
            resume_investigation=_resume_investigation,
            manual_resolution=await get_manual_resolution_service(),
        )

    return await get_runtime_container().aget_loop_service("disposition_sync", _build)


async def get_event_disposition_service() -> Any:
    """Return EventDispositionService for phase-2 terminal writeback activation."""

    async def _build() -> Any:
        from app.services.event_disposition_service import EventDispositionService

        return EventDispositionService(
            _get_session_factory(),
            disposition_sync=await get_disposition_sync(),
            context_store=_get_context_store(),
            event_bus=_get_event_bus(),
            decision_record_service=_get_decision_record_service(),
        )

    return await get_runtime_container().aget_loop_service("event_disposition", _build)


async def get_disposition_source_service() -> Any:
    """Disposition source selection + readiness recheck (ISSUE-280)."""

    async def _build() -> Any:
        from app.services.disposition_source_service import DispositionSourceService

        return DispositionSourceService(
            _get_session_factory(),
            event_service=await get_event_service(),
            adapter_registry=_get_adapter_registry(),
        )

    return await get_runtime_container().aget_loop_service("disposition_source", _build)


def _make_planner_react_fill(
    stack: dict[str, Any],
) -> Callable[[str, dict[str, Any]], Awaitable[Any]]:
    """Bind investigation-stack ReAct fill for PlannerAgent LLM-failure recovery."""

    async def _react_fill(event_id: str, context: dict[str, Any]) -> Any:
        from app.orchestration.react_fill import run_readonly_react_fill

        snapshot = context.get("source_snapshot")
        return await run_readonly_react_fill(
            event_id,
            context,
            llm_client=stack.get("llm_client"),
            executor_factory=stack.get("react_executor_factory"),
            working_memory=stack.get("wm"),
            convergence_guard=stack.get("convergence_guard"),
            trace_sink=stack.get("trace_service"),
            source_snapshot=snapshot if isinstance(snapshot, dict) else None,
        )

    return _react_fill


def _require_stack_dep(stack: dict[str, Any], key: str, label: str) -> Any:
    """Fail closed with ConfigurationError when investigation DI is missing."""
    from app.core.errors import ConfigurationError

    value = stack.get(key)
    if value is None:
        raise ConfigurationError(
            f"production investigation graph miswired — missing dependencies: {label}",
            details={"missing": label},
        )
    return value


async def _build_production_investigation_graph(
    *,
    planner_agent: Any,
    convergence_guard: Any,
) -> Any:
    """Wire ISSUE-048/062 LangGraph for production SuperAgent orchestration."""
    from app.adapters.ohos_probe.adapter import probe_capability_manifest
    from app.agents.response_agent import ResponseAgent
    from app.agents.verify_agent import VerifyAgent
    from app.orchestration.checkpointer import build_checkpointer
    from app.orchestration.workflow_graph import build_investigation_graph

    stack = await _get_investigation_stack()
    settings = get_settings()
    for _key in (
        "wm", "llm_client", "budget_service", "output_guard", "trace_service",
        "event_service", "session_factory", "memory", "tool_executor",
        "triage", "evidence", "risk", "report", "rag", "graph_agent",
        "state_machine", "degraded_flags", "context_store",
    ):
        _require_stack_dep(stack, _key, _key)
    wm = stack["wm"]
    event_bus = _get_event_bus()
    memory_agent = _require_stack_dep(stack, "memory", "memory_agent")

    response_agent = ResponseAgent(
        llm_client=stack["llm_client"],
        working_memory=wm.for_writer("ResponseAgent"),
        budget_service=stack["budget_service"],
        output_guard=stack["output_guard"],
        trace_service=stack["trace_service"],
        event_bus=event_bus,
        event_service=stack["event_service"],
        session_factory=stack["session_factory"],
        playbook_kb_service=stack.get("playbook_kb_service"),
        playbook_release_service=stack.get("playbook_release_service"),
        capability_manifest=probe_capability_manifest(),
    )
    verify_agent = VerifyAgent(
        tool_executor=stack["tool_executor"],
        working_memory=wm.for_writer("VerifyAgent"),
        trace_service=stack["trace_service"],
        event_bus=event_bus,
        session_factory=stack["session_factory"],
        event_disposition_service=await get_event_disposition_service(),
        disposition_sync_service=await get_disposition_sync(),
        output_guard=stack["output_guard"],
    )
    agents = {
        "triage_agent": stack["triage"],
        "planner_agent": planner_agent,
        "evidence_agent": stack["evidence"],
        "risk_agent": stack["risk"],
        "report_agent": stack["report"],
        "response_agent": response_agent,
        "verify_agent": verify_agent,
        "rag_agent": stack["rag"],
        "graph_agent": stack["graph_agent"],
        "memory_agent": memory_agent,
    }
    services = {
        "state_machine": stack["state_machine"],
        "event_service": stack["event_service"],
        "workflow_runtime": await _get_workflow_runtime(),
        "degraded_flags": stack["degraded_flags"],
        "context_store": stack["context_store"],
        "session_factory": stack["session_factory"],
        "working_memory": stack["wm"],
        "approval_engine": await get_approval_engine(),
        "action_execution": await get_action_execution(),
        "disposition_sync": await get_disposition_sync(),
        "event_disposition": await get_event_disposition_service(),
        "manual_resolution": await get_manual_resolution_service(),
        "convergence_guard": convergence_guard,
        "agent_task_service": _get_agent_task_service(),
        "agent_artifact_service": _get_agent_artifact_service(),
        "content_projection_service": _get_content_projection_service(),
        "knowledge_store": stack.get("knowledge_store"),
        "rollback": await get_rollback_service(),
        "react_executor_factory": stack.get("react_executor_factory"),
        "llm_client": stack.get("llm_client"),
        "react_enabled": settings.react_enabled,
    }
    missing_di = [
        name
        for name, dep in (
            ("response_agent", response_agent),
            ("verify_agent", verify_agent),
            ("approval_engine", services["approval_engine"]),
            ("action_execution", services["action_execution"]),
            ("disposition_sync", services["disposition_sync"]),
            ("event_disposition", services["event_disposition"]),
            ("rollback", services["rollback"]),
            ("memory_agent", memory_agent),
        )
        if dep is None
    ]
    if missing_di:
        raise RuntimeError(
            "production investigation graph miswired — missing dependencies: "
            + ", ".join(missing_di)
        )
    checkpointer = await build_checkpointer(_get_redis())
    return build_investigation_graph(agents, services, checkpointer=checkpointer)


async def get_action_execution() -> Any:
    async def _build() -> Any:
        from app.services.action_execution_service import ActionExecutionService

        stack = await _get_investigation_stack()
        return ActionExecutionService(
            _get_session_factory(),
            disposition_sync=await get_disposition_sync(),
            tool_executor=stack["tool_executor"],
            state_machine=stack["state_machine"],
            context_store=_get_context_store(),
            event_bus=_get_event_bus(),
            workflow_runtime=await _get_workflow_runtime(),
            manual_resolution=await get_manual_resolution_service(),
        )

    return await get_runtime_container().aget_loop_service("action_execution", _build)


async def get_rollback_service() -> Any:
    async def _build() -> Any:
        from app.services.rollback_service import RollbackService, build_execute_rollback_hook

        action_execution = await get_action_execution()
        approval_engine = await get_approval_engine()
        rollback_service = RollbackService(
            _get_session_factory(),
            audit=_get_audit_log(),
            execute_rollback=build_execute_rollback_hook(action_execution),
            disposition_sync=await get_disposition_sync(),
            event_bus=_get_event_bus(),
            adapter_registry=_get_adapter_registry(),
            approval_engine=approval_engine,
            resume_investigation=_resume_investigation,
        )
        approval_engine.set_rollback_approval_handler(rollback_service.complete_approved_rollback)
        return rollback_service

    return await get_runtime_container().aget_loop_service("rollback_service", _build)


def _get_opensearch_client() -> Any:
    """Return the OpenSearchClient singleton (ISSUE-084)."""

    def _build() -> Any:
        from app.core.opensearch_client import OpenSearchClient

        return OpenSearchClient(get_settings())

    return get_runtime_container().get_process_service("opensearch_client", _build)


def _get_tool_call_log_service() -> Any:
    """Return ToolCallLogService with optional OpenSearch dual-write (ISSUE-084)."""

    def _build() -> Any:
        from app.services.tool_call_log_service import ToolCallLogService

        return ToolCallLogService(
            _get_session_factory(),
            opensearch=_get_opensearch_client(),
        )

    return get_runtime_container().get_process_service("tool_call_log", _build)


def get_search_service() -> Any:
    """Return the SearchService singleton (ISSUE-084)."""

    def _build() -> Any:
        from app.services.search_service import SearchService

        return SearchService(
            _get_session_factory(),
            opensearch=_get_opensearch_client(),
        )

    return get_runtime_container().get_process_service("search_service", _build)


async def get_graph_sync_service() -> Any:
    """Return GraphSyncService when NEO4J_ENABLED=true; None otherwise."""
    settings = get_settings()
    if not settings.neo4j_enabled:
        return None

    def _build() -> Any:
        from app.services.graph_sync_service import GraphSyncService

        client = _ensure_neo4j_client()
        return GraphSyncService(
            _get_session_factory(),
            client=client,
        )

    return get_runtime_container().get_process_service("graph_sync_service", _build)


def _ensure_neo4j_client() -> Any:
    """Lazily construct the shared Neo4jClient when NEO4J_ENABLED."""
    settings = get_settings()
    if not settings.neo4j_enabled:
        return None

    def _build() -> Any:
        from app.core.neo4j_client import Neo4jClient

        return Neo4jClient()

    return get_runtime_container().get_process_service(
        "neo4j_client", _build, track_closeable=True
    )


async def get_attack_path_service() -> Any:
    """Return AttackPathService (ISSUE-083)."""
    from app.services.attack_path_service import AttackPathService

    settings = get_settings()
    session_factory = _get_session_factory() if settings.neo4j_enabled else None
    return AttackPathService(
        client=_ensure_neo4j_client(),
        session_factory=session_factory,
    )


async def shutdown_neo4j_client() -> None:
    """Close the lazy Neo4j driver on application shutdown (ISSUE-082)."""
    container = get_runtime_container()
    process = container.process_scope
    client = process._services.pop("neo4j_client", None)
    process._services.pop("graph_sync_service", None)
    if client is not None:
        if client in process._closeables:
            process._closeables.remove(client)
        await client.aclose()


DispositionSyncDep = Annotated[Any, Depends(get_disposition_sync)]
DispositionSourceDep = Annotated[Any, Depends(get_disposition_source_service)]
ActionExecutionDep = Annotated[Any, Depends(get_action_execution)]
RollbackServiceDep = Annotated[Any, Depends(get_rollback_service)]


def get_execution_job_query_service() -> ExecutionJobQueryService:
    """Return the authoritative execution job read service (ISSUE-271)."""

    def _build() -> ExecutionJobQueryService:
        from app.services.execution_job_query_service import ExecutionJobQueryService

        settings = get_settings()
        return ExecutionJobQueryService(
            _get_session_factory(),
            fixture_enabled=settings.execution_job_fixture_enabled,
        )

    return get_runtime_container().get_process_service("execution_job_query", _build)


ExecutionJobQueryDep = Annotated[
    "ExecutionJobQueryService",
    Depends(get_execution_job_query_service),
]


async def _get_wm() -> Any:
    """Return a shared WorkingMemory instance."""
    from app.services.working_memory import WorkingMemory

    return WorkingMemory(
        store=_get_context_store(),
        redis=_get_redis(),
        degraded_flags=_get_degraded_flags(),
    )


async def _build_investigation_agents() -> dict[str, Any]:
    """Wire shared P0 agents and services for pipeline / SuperAgent."""
    from app.agents.evidence_agent import EvidenceAgent
    from app.agents.graph_agent import GraphAgent
    from app.agents.memory_agent import MemoryAgent
    from app.agents.rag_agent import RAGAgent
    from app.agents.report_agent import ReportAgent
    from app.agents.risk_agent import RiskAgent
    from app.agents.triage_agent import TriageAgent
    from app.core.embedding.factory import get_embedding_client
    from app.core.guardrails import OutputGuard, WorkingMemoryGuardViolationWriter
    from app.core.llm.factory import get_llm_client
    from app.orchestration.convergence_guard import ConvergenceGuard
    from app.playbook.resources import get_loaded_playbook_resources, probe_playbook_resources
    from app.rag.resources import get_loaded_retrieval_resources
    from app.services.agent_publication_service import AgentPublicationService
    from app.services.agent_trace_service import AgentTraceService
    from app.services.budget_service import BudgetService
    from app.services.case_kb_service import CaseKBService
    from app.services.false_positive_matcher import FalsePositiveMatcher
    from app.services.knowledge_release_service import KnowledgeReleaseService
    from app.services.knowledge_store import KnowledgeStore
    from app.services.memory_governance import MemoryGovernance
    from app.services.output_quality_evaluator import build_output_quality_evaluator
    from app.services.profile_service import ProfileService
    from app.services.safe_tool_projection import SafeToolProjectionService
    from app.services.storyline_service import StorylineService
    from app.tools.executor import NullAuditService, get_tool_executor
    from app.tools.tool_call_runtime import (
        ReactToolExecutorFactory,
        build_evidence_query_executor,
    )

    settings = get_settings()
    event_service = await get_event_service()
    state_machine = await get_state_machine()
    wm = await _get_wm()
    session_factory = _get_session_factory()
    budget_service = BudgetService(
        redis=_get_redis(),
        settings=settings,
        attempt_redis_recovery=settings.budget_attempt_redis_recovery,
        recovery_interval_seconds=settings.budget_redis_recovery_interval_seconds,
    )
    output_guard = OutputGuard(
        violation_writer=WorkingMemoryGuardViolationWriter(wm),
    )
    publication_service = AgentPublicationService(
        event_service,
        degraded_flags=_get_degraded_flags(),
        event_bus=_get_event_bus(),
        context_store=_get_context_store(),
    )
    trace_service = AgentTraceService(
        session_factory,
        decision_record_service=_get_decision_record_service(),
        degraded_flag_service=_get_degraded_flags(),
    )
    convergence_guard = ConvergenceGuard(
        working_memory=wm.for_writer("ConvergenceGuard"),
    )
    llm_client = get_llm_client(
        settings=settings,
        require_usage=settings.llm_mode.strip().lower() != "mock",
        budget_service=budget_service,
        convergence_guard=convergence_guard,  # type: ignore[arg-type]
    )
    tool_executor = get_tool_executor()
    tool_executor.budget_service = budget_service
    tool_executor.convergence_guard = convergence_guard  # type: ignore[assignment]
    if isinstance(tool_executor.audit_service, NullAuditService):
        tool_executor.audit_service = _get_tool_call_log_service()

    evidence_tool_executor = build_evidence_query_executor(
        tool_executor,
        settings=settings,
    )
    react_executor_factory = ReactToolExecutorFactory(
        inner_executor=tool_executor,
        grant_service=_get_tool_call_grant_service(),
        settings=settings,
        projection_service=SafeToolProjectionService(tool_executor.registry),
    )

    embed_service = get_embedding_client(settings=settings)
    knowledge_store = KnowledgeStore(session_factory, embed_service)
    case_kb_service = CaseKBService(knowledge_store, session_factory)
    fp_matcher = FalsePositiveMatcher(case_kb_service)
    profile_service = ProfileService(session_factory)
    memory_governance = MemoryGovernance(
        session_factory,
        case_kb_service=case_kb_service,
        profile_service=profile_service,
    )
    memory = MemoryAgent(
        case_kb_service=case_kb_service,
        profile_service=profile_service,
        memory_governance=memory_governance,
        context_store=_get_context_store(),
        llm_client=llm_client,
        working_memory=wm.for_writer("MemoryAgent"),
        budget_service=budget_service,
        output_guard=output_guard,
        trace_service=trace_service,
        audit_service=_get_audit_log(),
        event_bus=_get_event_bus(),
        degraded_flags=_get_degraded_flags(),
        early_enqueue_enabled=settings.memory_enqueue_after_analysis,
    )

    event_bus = _get_event_bus()

    triage = TriageAgent(
        llm_client=llm_client,
        working_memory=wm.for_writer("TriageAgent"),
        budget_service=budget_service,
        output_guard=output_guard,
        trace_service=trace_service,
        event_bus=event_bus,
        fp_matcher=fp_matcher,
        degraded_flags=_get_degraded_flags(),
        event_service=event_service,
    )
    evidence = EvidenceAgent(
        llm_client=llm_client,
        tool_executor=evidence_tool_executor,
        working_memory=wm.for_writer("EvidenceAgent"),
        budget_service=budget_service,
        output_guard=output_guard,
        trace_service=trace_service,
        event_bus=event_bus,
        event_service=event_service,
        session_factory=session_factory,
    )

    retrieval_resources = get_loaded_retrieval_resources(
        settings=settings,
        session_factory=session_factory,
        llm_client=llm_client,
        embed_service=embed_service,
    )
    if retrieval_resources.status != "ready":
        logger.warning(
            "Retrieval resources not ready during investigation stack build",
            extra={
                "status": retrieval_resources.status,
                "reasons": list(retrieval_resources.reasons),
                "mode": retrieval_resources.mode,
            },
        )
    playbook_resources = get_loaded_playbook_resources(
        settings=settings,
        session_factory=session_factory,
        embed_service=embed_service,
    )
    playbook_resources = await probe_playbook_resources(playbook_resources, settings=settings)
    note_playbook_resources(playbook_resources)
    knowledge_release_service = KnowledgeReleaseService(
        session_factory,
        store=knowledge_store,
        settings=settings,
    )
    rag = RAGAgent(
        working_memory=wm.for_writer("RAGAgent"),
        pipeline=retrieval_resources.pipeline,
        budget_service=budget_service,
        output_guard=output_guard,
        trace_service=trace_service,
        event_bus=event_bus,
        knowledge_release_service=knowledge_release_service,
        playbook_release_service=playbook_resources.playbook_release_service,
        settings=settings,
    )
    risk = RiskAgent(
        llm_client=llm_client,
        working_memory=wm.for_writer("RiskAgent"),
        budget_service=budget_service,
        output_guard=output_guard,
        trace_service=trace_service,
        event_bus=event_bus,
        event_service=event_service,
        publication_service=publication_service,
        degraded_flags=_get_degraded_flags(),
    )
    report = ReportAgent(
        llm_client=llm_client,
        working_memory=wm.for_writer("ReportAgent"),
        budget_service=budget_service,
        output_guard=output_guard,
        trace_service=trace_service,
        event_service=event_service,
        publication_service=publication_service,
        detection_context_service=get_detection_context_service(),
        event_bus=event_bus,
    )
    graph_sync = await get_graph_sync_service()
    graph_agent = GraphAgent(
        working_memory=wm.for_writer("GraphAgent"),
        budget_service=budget_service,
        output_guard=output_guard,
        trace_service=trace_service,
        event_bus=event_bus,
        session_factory=session_factory,
        graph_sync_service=graph_sync,
    )
    storyline_service = StorylineService(
        llm_client=llm_client,
        working_memory=wm.for_writer("StorylineService"),
        event_service=event_service,
    )
    output_quality_evaluator = build_output_quality_evaluator(
        working_memory=wm,
        llm_client=llm_client,
        judge_enabled=settings.quality_judge_enabled,
        degraded_flags=_get_degraded_flags(),
        blocking_enabled=settings.output_quality_blocking,
    )

    return {
        "settings": settings,
        "event_service": event_service,
        "state_machine": state_machine,
        "wm": wm,
        "session_factory": session_factory,
        "trace_service": trace_service,
        "triage": triage,
        "evidence": evidence,
        "rag": rag,
        "playbook_kb_service": playbook_resources.playbook_kb_service,
        "playbook_release_service": playbook_resources.playbook_release_service,
        "risk": risk,
        "report": report,
        "graph_agent": graph_agent,
        "storyline_service": storyline_service,
        "output_quality_evaluator": output_quality_evaluator,
        "memory": memory,
        "context_store": _get_context_store(),
        "degraded_flags": _get_degraded_flags(),
        "budget_service": budget_service,
        "output_guard": output_guard,
        "publication_service": publication_service,
        "convergence_guard": convergence_guard,
        "llm_client": llm_client,
        "tool_executor": tool_executor,
        "evidence_tool_executor": evidence_tool_executor,
        "react_executor_factory": react_executor_factory,
        "knowledge_store": knowledge_store,
    }


async def _get_investigation_stack() -> dict[str, Any]:
    """Return shared agent wiring for pipeline and SuperAgent."""
    return await get_runtime_container().aget_loop_service(
        "investigation_stack", _build_investigation_agents
    )


async def get_pipeline() -> Any:
    """Return AnalysisOnlyPipeline (lazy import)."""

    async def _build() -> Any:
        from app.services.analysis_only_pipeline import AnalysisOnlyPipeline

        stack = await _get_investigation_stack()
        memory_agent = _require_stack_dep(stack, "memory", "memory_agent")
        return AnalysisOnlyPipeline(
            event_service=stack["event_service"],
            state_machine=stack["state_machine"],
            triage_agent=stack["triage"],
            evidence_agent=stack["evidence"],
            rag_agent=stack["rag"],
            graph_agent=stack["graph_agent"],
            risk_agent=stack["risk"],
            report_agent=stack["report"],
            context_store=stack["context_store"],
            session_factory=stack["session_factory"],
            working_memory=stack["wm"],
            degraded_flags=stack["degraded_flags"],
            settings=stack["settings"],
            memory_agent=memory_agent,
            agent_task_service=_get_agent_task_service(),
            agent_artifact_service=_get_agent_artifact_service(),
            content_projection_service=_get_content_projection_service(),
            convergence_guard=stack["convergence_guard"],
            output_quality_evaluator=stack["output_quality_evaluator"],
            knowledge_store=stack.get("knowledge_store"),
        )

    return await get_runtime_container().aget_loop_service("pipeline", _build)


def get_event_lease() -> Any:
    """Return the EventLease bound to the current event loop (ISSUE-054)."""

    def _build() -> Any:
        from app.orchestration.lease import EventLease

        return EventLease(_get_redis())

    return get_runtime_container().get_loop_service("event_lease", _build)


async def get_super_agent() -> Any:
    """Return SuperAgent for graph-mode orchestration (ISSUE-054)."""

    async def _build() -> Any:
        from app.agents.planner_agent import PlannerAgent
        from app.agents.super_agent import SuperAgent

        stack = await _get_investigation_stack()
        settings = stack["settings"]
        wm = stack["wm"]
        memory_agent = _require_stack_dep(stack, "memory", "memory_agent")

        planner = PlannerAgent(
            llm_client=stack["llm_client"],
            working_memory=wm.for_writer("PlannerAgent"),
            budget_service=stack["budget_service"],
            output_guard=stack["output_guard"],
            trace_service=stack["trace_service"],
            event_bus=_get_event_bus(),
            react_fill=_make_planner_react_fill(stack),
        )
        convergence_guard = stack["convergence_guard"]
        investigation_graph = await _build_production_investigation_graph(
            planner_agent=planner,
            convergence_guard=convergence_guard,
        )

        return SuperAgent(
            triage_agent=stack["triage"],
            evidence_agent=stack["evidence"],
            planner_agent=planner,
            rag_agent=stack["rag"],
            risk_agent=stack["risk"],
            report_agent=stack["report"],
            event_service=stack["event_service"],
            context_store=stack["context_store"],
            session_factory=stack["session_factory"],
            lease=get_event_lease(),
            convergence_guard=convergence_guard,
            event_bus=_get_event_bus(),
            trace_service=stack["trace_service"],
            react_enabled=settings.react_enabled,
            react_executor_factory=stack["react_executor_factory"],
            react_llm_client=stack["llm_client"],
            investigation_graph=investigation_graph,
            memory_agent=memory_agent,
            audit_service=_get_audit_log(),
            graph_agent=stack["graph_agent"],
            storyline_service=stack["storyline_service"],
            output_quality_evaluator=stack["output_quality_evaluator"],
            degraded_flags=_get_degraded_flags(),
        )

    return await get_runtime_container().aget_loop_service("super_agent", _build)


def reset_investigation_stack_cache() -> None:
    """Drop cached investigation wiring without tearing down infrastructure."""
    get_runtime_container().invalidate_loop_services(
        "pipeline", "super_agent", "investigation_stack"
    )


def reset_loop_bound_redis_resources() -> None:
    """Drop loop-bound scopes and close tracked Redis clients via RuntimeContainer."""
    get_runtime_container().reset_loop_resources()


def reset_deps() -> None:
    """Reset all lazy singletons (for tests)."""
    reset_session_provider()
    from app.core.embedding.factory import reset_embedding_client
    from app.playbook.resources import reset_playbook_resources_cache
    from app.rag.resources import reset_loaded_retrieval_resources
    from app.services.evidence_projection import reset_evidence_projection_default

    reset_embedding_client()
    reset_loaded_retrieval_resources()
    reset_playbook_resources_cache()
    reset_evidence_projection_default()
    get_runtime_container().reset_all()
