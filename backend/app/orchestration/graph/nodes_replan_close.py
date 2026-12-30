"""Manual-hold, replan, writeback-recovery, report, close, and halt node factories."""

from __future__ import annotations

import logging
from collections.abc import Callable, Coroutine
from typing import Any, cast

from celery.exceptions import SoftTimeLimitExceeded

from app.core.errors import ValidationError
from app.models.agent_io import (
    CollectionStatus,
    EvidenceOutput,
    RiskAssessment,
    ScoringMode,
    TriageResult,
)
from app.models.enums import (
    DispositionPolicy,
    EventStatus,
    ExecutionSubstate,
    FinalVerdict,
    Severity,
    WritebackReadiness,
)
from app.models.workflow import TransitionContext
from app.orchestration.graph.state import (
    _GRAPH_OPERATOR,
    NODE_CLOSE,
    NODE_HALT,
    NODE_MANUAL_HOLD,
    NODE_REPLAN,
    NODE_REPORT,
    GraphDeps,
    _NoopStateMachine,
    _patch_state,
    _persist_degraded_flag,
    _trace,
    _transition_status,
)
from app.orchestration.graph_state import InvestigationState
from app.orchestration.replan_handler import replan_graph_node
from app.orchestration.writeback_recovery_handler import writeback_recovery_graph_node
from app.services.analysis_only_complete_persistence import (
    persist_analysis_only_complete_authoritative,
)
from app.services.false_positive_matcher import build_fp_close_reason
from app.services.report_input_builder import build_report_agent_input

logger = logging.getLogger(__name__)


def make_manual_hold_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    runtime = deps.runtime
    degraded_flags = deps.degraded_flags

    async def manual_hold_node(state: InvestigationState) -> InvestigationState:
        readiness = state.get(
            "event_status_update_readiness",
            WritebackReadiness.CAPABILITY_UNKNOWN.value,
        )
        flags = list(state.get("degraded_flags") or [])
        saga_blocked = not state.get("saga_compensation_resolved") and any(
            str(flag).split("=", 1)[0] == "saga_compensation_incomplete" for flag in flags
        )
        if saga_blocked:
            flags = await degraded_flags.set_flag(
                state["event_id"],
                "saga_compensation_incomplete",
                True,
                writer="DegradedFlagService",
            )
        else:
            flags = await degraded_flags.set_flag(
                state["event_id"],
                "disposition_writeback_blocked",
                readiness,
                writer="DegradedFlagService",
            )
        pending_ids = list(
            dict.fromkeys(
                [
                    *(state.get("verify_failed_writebacks") or []),
                    *(state.get("verify_recoverable_writeback_ids") or []),
                    *(state.get("verify_pending_writeback_action_ids") or []),
                    *(state.get("verify_failed_actions") or []),
                    *(
                        item["rollback_action_id"]
                        for item in (state.get("rollback_results") or [])
                        if item.get("rollback_action_id") and not item.get("rolled_back")
                    ),
                ]
            )
        )
        reason = "verify_need_manual_resolution"
        if any(str(flag).split("=", 1)[0] == "saga_compensation_incomplete" for flag in flags):
            reason = "saga_compensation_incomplete"
        elif state.get("verify_need_manual_resolution"):
            reason = "verify_need_manual_resolution"
        elif any(str(flag).startswith("disposition_writeback_blocked=") for flag in flags):
            reason = "disposition_writeback_blocked"
        event_status = EventStatus(state.get("event_status", EventStatus.VERIFYING.value))
        hold_service = services.get("manual_resolution")
        generation = int(state.get("manual_hold_generation") or 0) + 1
        if hold_service is not None:
            snapshot = await hold_service.enter_manual_hold(
                state["event_id"],
                reason=reason,
                pending_ids=pending_ids,
                checkpoint_id=state["event_id"],
                event_status=event_status,
            )
            generation = snapshot.generation
        else:
            await runtime.set_execution_substate(
                state["event_id"],
                ExecutionSubstate.MANUAL_RESOLUTION,
                event_status=event_status,
            )
        return _patch_state(
            _trace(NODE_MANUAL_HOLD),
            {
                "degraded_flags": flags,
                "execution_substate": ExecutionSubstate.MANUAL_RESOLUTION.value,
                "halted": True,
                "manual_hold_generation": generation,
                "manual_hold_reason": reason,
                "manual_hold_pending_ids": pending_ids,
            },
        )

    return manual_hold_node


def make_replan_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    degraded_flags = deps.degraded_flags
    _replan_handler = deps.replan_handler
    _convergence_guard = deps.convergence_guard

    async def replan_node(state: InvestigationState) -> InvestigationState:
        patches = await replan_graph_node(
            state,
            handler=_replan_handler,
            convergence_guard=_convergence_guard,
            rollback=services.get("rollback"),
            working_memory=services.get("working_memory"),
        )
        flags = list(patches.get("degraded_flags") or [])
        if any(str(flag).split("=", 1)[0] == "saga_compensation_incomplete" for flag in flags):
            persisted = await _persist_degraded_flag(
                state,
                "saga_compensation_incomplete",
                event_id=state["event_id"],
                degraded_flags=degraded_flags,
            )
            patches = {**patches, "degraded_flags": persisted}
        elif patches.get("saga_compensation_resolved"):
            persisted = await degraded_flags.set_flag(
                state["event_id"],
                "saga_compensation_incomplete",
                False,
                writer="DegradedFlagService",
            )
            patches = {**patches, "degraded_flags": persisted}
        return _patch_state(_trace(NODE_REPLAN), patches)

    return replan_node


def make_writeback_recovery_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    _wb_handler = deps.wb_handler
    _pending_action_resolver = deps.pending_action_resolver
    _writeback_status_resolver = deps.writeback_status_resolver

    async def writeback_recovery_node(state: InvestigationState) -> InvestigationState:
        return await writeback_recovery_graph_node(
            state,
            handler=_wb_handler,
            pending_action_resolver=_pending_action_resolver,
            writeback_status_resolver=_writeback_status_resolver,
        )

    return writeback_recovery_node


def make_report_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    report_agent = deps.report_agent
    degraded_flags = deps.degraded_flags
    is_analysis_only = deps.is_analysis_only

    async def report_node(state: InvestigationState) -> InvestigationState:
        if is_analysis_only and state.get("report") is not None and state.get("report_generated"):
            current = EventStatus(state.get("event_status", EventStatus.SCORING.value))
            status = (
                await _transition_status(
                    services,
                    state,
                    EventStatus.REPORTING,
                    reason="investigation:report",
                )
                if current is not EventStatus.REPORTING
                else cast(InvestigationState, {})
            )
            return _patch_state(_trace(NODE_REPORT), status, {"report_generated": True})
        store = services.get("context_store")
        event_id = state["event_id"]

        async def _persist_report_generated_flag(generated: bool) -> None:
            if store is not None:
                try:
                    await store.set(event_id, "report_generated", generated)
                except Exception:
                    logger.warning(
                        "failed to persist report_generated=%s event=%s",
                        generated,
                        event_id,
                        exc_info=True,
                    )
            # ISSUE-254: durable snapshot overlay for GET event / guidance.
            snapshot_svc = services.get("event_service")
            if snapshot_svc is not None:
                try:
                    await snapshot_svc.merge_report_generated_context_snapshot(event_id, generated)
                except Exception:
                    logger.warning(
                        "failed to merge report_generated snapshot event=%s",
                        event_id,
                        exc_info=True,
                    )

        if not state.get("generate_report", True):
            await _persist_report_generated_flag(False)
            current = EventStatus(state.get("event_status", EventStatus.VERIFYING.value))
            if current is not EventStatus.REPORTING:
                status = await _transition_status(
                    services,
                    state,
                    EventStatus.REPORTING,
                    reason="investigation:report_skipped",
                )
            else:
                status = cast(InvestigationState, {})
            return _patch_state(
                _trace(NODE_REPORT),
                status,
                {"report_generated": False},
            )
        # ISSUE-205: single builder backfills response_plan + verification_result
        # (state → context_store); the prior hand-written verify-only injection
        # is retired so no parallel construction path remains.
        if state.get("disposition_only_intent"):
            evidence_output = EvidenceOutput(
                evidence_list=[],
                conflicts=[],
                gaps=[],
                success_sources=[],
                failed_sources=[],
                overall_confidence=0.0,
                collection_status=CollectionStatus.COMPLETED,
            )
            risk_assessment = RiskAssessment(
                risk_score=0,
                severity=Severity(state.get("severity", Severity.LOW.value)),
                confidence=float(state.get("confidence") or 0.9),
                risk_factors=[],
                possible_false_positive=True,
                scoring_mode=ScoringMode.RULE_ONLY,
            )
        else:
            evidence_output = EvidenceOutput.model_validate(state["evidence_output"])
            risk_assessment = RiskAssessment.model_validate(state["risk_assessment"])
        report_input = await build_report_agent_input(
            event_id,
            evidence_output=evidence_output,
            risk_assessment=risk_assessment,
            escalated=bool(state.get("escalated", False)),
            replan_count=int(state.get("replan_count", 0)),
            state=state,
            context_store=store,
            session_factory=services.get("session_factory"),
        )
        try:
            report = await report_agent.execute(report_input)
            if report is None:
                raise ValidationError(
                    "ReportAgent returned no report while generate_report=true",
                    error_code="report_generation_failed",
                    details={"event_id": event_id},
                )
        except SoftTimeLimitExceeded:
            # ISSUE-314: soft-limit must not look like report_generation_failed.
            raise
        except Exception:
            # ISSUE-242: never leave REPORTING with a silent missing row —
            # persist explicit failure markers before _wrap_node marks FAILED.
            await _persist_report_generated_flag(False)
            try:
                await _persist_degraded_flag(
                    state,
                    "report_generation_failed",
                    event_id=event_id,
                    degraded_flags=degraded_flags,
                )
            except Exception:
                logger.warning(
                    "failed to persist report_generation_failed flag event=%s",
                    event_id,
                    exc_info=True,
                )
            raise

        await _persist_report_generated_flag(True)
        # ISSUE-062 B2 / ISSUE-242: report_node owns VERIFYING→REPORTING after
        # upsert. Without this transition, close_node would attempt
        # VERIFYING→CLOSED which is illegal. When already at REPORTING (e.g.
        # resume), skip the redundant DB write.
        current = EventStatus(state.get("event_status", EventStatus.VERIFYING.value))
        if current is not EventStatus.REPORTING:
            status = await _transition_status(
                services,
                state,
                EventStatus.REPORTING,
                reason="investigation:report",
            )
        else:
            status = cast(InvestigationState, {})
        return _patch_state(
            _trace(NODE_REPORT),
            status,
            {
                "report_generated": True,
                "report": report.model_dump(mode="json"),
            },
        )

    return report_node


def make_close_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    agents = deps.agents
    services = deps.services
    report_agent = deps.report_agent
    event_service = deps.event_service
    degraded_flags = deps.degraded_flags
    is_analysis_only = deps.is_analysis_only

    async def close_node(state: InvestigationState) -> InvestigationState:
        triage_raw = state.get("triage_result")
        triage = TriageResult.model_validate(triage_raw) if triage_raw is not None else None
        if triage is None and not state.get("disposition_only_intent"):
            raise ValidationError(
                "close_node requires triage_result outside disposition-only",
                error_code="validation_error",
                details={"event_id": state["event_id"]},
            )
        close_severity = (
            triage.severity
            if triage is not None
            else Severity(state.get("severity", Severity.LOW.value))
        )
        need_investigation = triage.need_investigation if triage is not None else False
        final_verdict = state.get("final_verdict")
        short_circuit = state.get("risk_assessment") is None
        defer_response = bool(state.get("defer_response_execution"))
        event_id = state["event_id"]
        store = services.get("context_store")
        snapshot_svc = services.get("event_service")
        degraded = services.get("degraded_flags")

        async def _persist_analysis_only_complete_flag() -> None:
            if not defer_response or store is None:
                return
            await persist_analysis_only_complete_authoritative(
                event_id,
                context_store=store,
                event_service=snapshot_svc,
                degraded_flags=degraded,
                writer=_GRAPH_OPERATOR,
                refresh_closed_snapshot=False,
            )

        if short_circuit and not final_verdict:
            await event_service.set_final_verdict(
                state["event_id"],
                FinalVerdict.NONE,
                operator=_GRAPH_OPERATOR,
            )
            final_verdict = FinalVerdict.NONE.value

        report_generated = bool(state.get("report_generated"))
        generate_report = bool(state.get("generate_report", True))
        report_dump: dict[str, Any] | None = state.get("report")
        if not report_generated and generate_report:
            evidence = EvidenceOutput(
                evidence_list=[],
                conflicts=[],
                gaps=[],
                success_sources=[],
                failed_sources=[],
                overall_confidence=0.0,
                collection_status=CollectionStatus.COMPLETED,
            )
            assessment = RiskAssessment(
                risk_score=0,
                severity=close_severity,
                confidence=0.9,
                risk_factors=[],
                possible_false_positive=True,
                scoring_mode=ScoringMode.RULE_ONLY,
            )
            # ISSUE-205: escalated events can reach close_node after the
            # response/verify phases ran — backfill any existing plan and
            # verification result through the shared builder instead of
            # rendering silent placeholders.
            report_input = await build_report_agent_input(
                state["event_id"],
                evidence_output=evidence,
                risk_assessment=assessment,
                escalated=bool(state.get("escalated", False)),
                replan_count=int(state.get("replan_count", 0)),
                state=state,
                context_store=services.get("context_store"),
                session_factory=services.get("session_factory"),
            )
            report = await report_agent.execute(report_input)
            report_generated = report is not None
            if report is not None:
                report_dump = report.model_dump(mode="json")

        # ISSUE-204: never attempt CLOSED without report bytes when the caller
        # opted out of generation — halt at REPORTING instead of failing the gate.
        if not report_generated and not generate_report:
            if store is not None:
                try:
                    await store.set(event_id, "report_generated", False)
                except Exception:
                    logger.warning(
                        "failed to persist report_generated=false event=%s",
                        event_id,
                        exc_info=True,
                    )
            if snapshot_svc is not None:
                try:
                    await snapshot_svc.merge_report_generated_context_snapshot(event_id, False)
                except Exception:
                    logger.warning(
                        "failed to merge report_generated=false snapshot event=%s",
                        event_id,
                        exc_info=True,
                    )
            await _persist_analysis_only_complete_flag()
            current_event_status = EventStatus(
                state.get("event_status", EventStatus.TRIAGING.value)
            )
            if current_event_status is not EventStatus.REPORTING:
                status = await _transition_status(
                    services,
                    state,
                    EventStatus.REPORTING,
                    reason="investigation:close_skipped_no_report",
                )
            else:
                status = cast(InvestigationState, {})
            return _patch_state(
                _trace(NODE_CLOSE),
                status,
                {
                    "report_generated": False,
                    "report": report_dump,
                    "short_circuit": short_circuit,
                    "halted": True,
                    "final_verdict": final_verdict,
                },
            )

        # ISSUE-062 Blocker: escalated events arrive at close_node with
        # CONTAINED/FAILED status in the DB (set by ReplanHandler.escalate()).
        # STATE_TRANSITIONS has CONTAINED→{REPORTING, FAILED} and
        # FAILED→{REPORTING} — no direct edge to CLOSED.  We must first
        # transition through REPORTING to satisfy the state machine.
        current_event_status = EventStatus(state.get("event_status", EventStatus.REPORTING.value))
        if current_event_status in (EventStatus.CONTAINED, EventStatus.FAILED):
            report_status = await _transition_status(
                services,
                state,
                EventStatus.REPORTING,
                reason="investigation:escalated_to_reporting",
            )
            state = _patch_state(state, report_status)

        escalated = bool(state.get("escalated", False))
        await _persist_analysis_only_complete_flag()
        # In analysis_only mode without DB persistence, return completed state without transition.
        if is_analysis_only and isinstance(services.get("state_machine"), _NoopStateMachine):
            return _patch_state(
                _trace(NODE_CLOSE),
                state,
                {
                    "report_generated": report_generated,
                    "report": report_dump,
                    "short_circuit": short_circuit,
                    "final_verdict": final_verdict,
                    "event_status": EventStatus.CLOSED.value,
                },
            )
        # Adapters declaring local_verified_close require explicit human close;
        # automated investigation finishes with report and waits for confirmation.
        from app.services.writeback_close_gate import resolve_event_close_strategy

        current_event = await snapshot_svc.get_event(event_id) if snapshot_svc is not None else None
        reference = getattr(current_event, "creation_source_ref", None)
        if (
            resolve_event_close_strategy(getattr(reference, "source_product", None))
            == "local_verified_close"
        ):
            return _patch_state(_trace(NODE_CLOSE), state, {
                "report_generated": report_generated,
                "report": report_dump,
                "short_circuit": short_circuit,
                "final_verdict": final_verdict,
            })
        status = await _transition_status(
            services,
            state,
            EventStatus.CLOSED,
            context=TransitionContext(
                need_investigation=need_investigation,
                disposition_policy=DispositionPolicy(
                    state.get(
                        "disposition_policy",
                        DispositionPolicy.NOT_REQUIRED.value,
                    )
                ),
                severity=close_severity,
                recommendation=((state.get("fp_adjudication") or {}).get("recommendation")),
                final_verdict=FinalVerdict(final_verdict) if final_verdict else None,
                report_exists=report_generated,
                escalated=escalated,
            ),
            reason=build_fp_close_reason(
                state.get("false_positive_match"),
                fp_adjudication=state.get("fp_adjudication"),
            ),
        )
        memory_agent = agents.get("memory_agent")
        if memory_agent is not None and store is not None:
            try:
                from app.services.memory_after_close import spawn_memory_after_close

                spawn_memory_after_close(
                    event_id,
                    memory_agent=memory_agent,
                    context_store=store,
                    degraded_flags=degraded_flags,
                )
            except Exception:
                logger.warning(
                    "close_node memory spawn failed event=%s",
                    event_id,
                    exc_info=True,
                )
        return _patch_state(
            _trace(NODE_CLOSE),
            status,
            {
                "final_verdict": final_verdict,
                "report_generated": report_generated,
                "report": report_dump,
                "short_circuit": short_circuit,
                "halted": False,
            },
        )

    return close_node


def make_halt_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:


    async def halt_node(state: InvestigationState) -> InvestigationState:
        return _patch_state(_trace(NODE_HALT), {"halted": True})

    return halt_node

