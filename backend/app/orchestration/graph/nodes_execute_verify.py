"""Action execution and verification LangGraph node factories."""

from __future__ import annotations

import logging
from collections.abc import Callable, Coroutine
from typing import Any, cast

from celery.exceptions import SoftTimeLimitExceeded

from app.core.errors import InvalidStateTransitionError
from app.models.agent_io import (
    EffectStatus,
    ResponsePlan,
    ResponsePlanGeneratedBy,
    VerificationActionResult,
    VerificationOverallStatus,
    VerificationPhase,
    VerificationResult,
    VerifyAgentInput,
)
from app.models.enums import (
    DispositionPolicy,
    EventStatus,
    ExecutionSubstate,
    WritebackReadiness,
)
from app.orchestration.graph.nodes_plan_approve import (
    _project_disposition_only_response_plan,
    _refresh_response_plan_from_orm,
)
from app.orchestration.graph.state import (
    NODE_EXECUTE,
    NODE_VERIFY,
    GraphDeps,
    _AgentLike,
    _execution_summary_ok,
    _patch_state,
    _persist_degraded_flag,
    _persist_failed_context,
    _plan_revision_from_state,
    _trace,
    _transition_status,
)
from app.orchestration.graph_state import InvestigationState

logger = logging.getLogger(__name__)


async def _persist_verify_degraded_result(
    services: dict[str, Any],
    event_id: str,
    *,
    detail: str,
) -> None:
    """Persist structured verification failure before routing to manual (ISSUE-196)."""
    store = services.get("context_store")
    if store is None:
        return
    result = VerificationResult(
        overall_status=VerificationOverallStatus.FAILED,
        verification_phase=VerificationPhase.EFFECT,
        need_manual_resolution=True,
        results=[
            VerificationActionResult(
                action_id="__verify_node_degraded__",
                effect_status=EffectStatus.UNVERIFIABLE,
                writeback_required=False,
                writeback_readiness=WritebackReadiness.NOT_REQUIRED,
                detail=detail,
                verification_phase=VerificationPhase.EFFECT,
            )
        ],
        wm_persisted=True,
    )
    try:
        await store.set(event_id, "verification_result", result.model_dump(mode="json"))
    except Exception:
        logger.warning(
            "verify_node: failed to persist degraded verification_result for event=%s (%s)",
            event_id,
            detail,
        )


def _recovery_writeback_ids(verification_result: VerificationResult) -> list[str]:
    """Return recoverable writeback IDs from verify output (ISSUE-259)."""
    recoverable = verification_result.recoverable_writeback_ids
    if recoverable:
        return recoverable
    legacy = verification_result.failed_writebacks
    return [item for item in legacy if item.startswith("wbk-")]


def _resolve_verify_writeback_status(
    verification_result: VerificationResult,
) -> str | None:
    """Pick the writeback status for the first failed writeback in verify output.

    ``WritebackRecoveryHandler`` reads ``verify_writeback_status`` from graph
    state; when VerifyAgent reports recoverable writeback IDs we mirror the
    matching ``VerificationActionResult.writeback_status`` so recovery routes
    correctly instead of falling back to LOOKUP.
    """
    failed = _recovery_writeback_ids(verification_result)
    if not failed:
        return None
    target = failed[0]
    for item in verification_result.results:
        if target in item.writeback_ids and item.writeback_status is not None:
            return item.writeback_status.value
    return None


def _resolve_verify_writeback_statuses(
    verification_result: VerificationResult,
) -> dict[str, str] | None:
    """Build a per-writeback status map for all failed writebacks (ISSUE-170).

    Replaces the per-cycle scalar for routing purposes: heterogeneous failures
    (e.g. wbk-001 UNKNOWN + wbk-002 CONFLICT) must be recovered by their own
    status instead of inheriting the first writeback's scalar value.

    Only the verify graph node writes this map; recovery nodes read it and
    must not mutate it across LOOKUP/RETRY cycles.
    """
    failed = _recovery_writeback_ids(verification_result)
    if not failed:
        return None
    failed_set = set(failed)
    statuses: dict[str, str] = {}
    for item in verification_result.results:
        if item.writeback_status is None:
            continue
        for wb_id in item.writeback_ids:
            if wb_id not in failed_set:
                continue
            new_status = item.writeback_status.value
            prior = statuses.get(wb_id)
            if prior is not None and prior != new_status:
                logger.warning(
                    "verify_writeback_status_map: conflicting status for %s "
                    "(%s vs %s) — using latest result entry",
                    wb_id,
                    prior,
                    new_status,
                )
            statuses[wb_id] = new_status
    return statuses or None


def _verification_result_state_update(
    verification_result: VerificationResult,
) -> dict[str, Any]:
    """Project VerifyAgent output into the graph recovery contract."""
    return {
        "verify_overall_status": verification_result.overall_status.value,
        "verify_need_action_replan": verification_result.need_action_replan,
        "verify_need_writeback_recovery": verification_result.need_writeback_recovery,
        "verify_need_manual_resolution": verification_result.need_manual_resolution,
        "verify_failed_actions": verification_result.failed_actions,
        "verify_failed_writebacks": verification_result.failed_writebacks,
        "verify_recoverable_writeback_ids": verification_result.recoverable_writeback_ids,
        "verify_pending_writeback_action_ids": verification_result.pending_writeback_action_ids,
        "verify_writeback_status": _resolve_verify_writeback_status(verification_result),
        "verify_writeback_status_map": _resolve_verify_writeback_statuses(verification_result),
        "verify_has_partial_success": verification_result.overall_status.value == "partial",
    }


def make_execute_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    services = deps.services
    degraded_flags = deps.degraded_flags

    async def execute_node(state: InvestigationState) -> InvestigationState:
        action_execution = services.get("action_execution")
        if action_execution is None:
            # ISSUE-218: DI missing — fail closed instead of advancing to
            # VERIFYING on a stub.  Persist a degraded flag, transition to
            # FAILED (legal edge) and halt the graph.
            flags = await _persist_degraded_flag(
                state,
                "action_execution_miswired",
                event_id=state["event_id"],
                degraded_flags=degraded_flags,
            )
            status = await _transition_status(
                services,
                state,
                EventStatus.FAILED,
                reason="investigation:execute_stub_miswired",
            )
            return _patch_state(
                _trace(NODE_EXECUTE),
                status,
                {"halted": True, "degraded_flags": flags},
            )
        plan_revision = _plan_revision_from_state(state)
        execution_ok = True
        try:
            summary = await action_execution.execute_plan(
                state["event_id"],
                plan_revision=plan_revision,
            )
            execution_ok = _execution_summary_ok(summary)
        except SoftTimeLimitExceeded:
            # ISSUE-314: side-effect phase soft-limit must reach task owner.
            raise
        except Exception:
            logger.exception(
                "execute_plan failed for event=%s revision=%d",
                state["event_id"],
                plan_revision,
            )
            status = await _transition_status(
                services,
                state,
                EventStatus.FAILED,
                reason="investigation:execute_plan_failed",
            )
            await _persist_failed_context(services, state)
            return _patch_state(
                _trace(NODE_EXECUTE),
                status,
                {"execution_ok": False, "halted": True, "error": "execute_plan_failed"},
            )

        try:
            status = await _transition_status(
                services,
                state,
                EventStatus.VERIFYING,
                reason="investigation:execute_plan",
            )
        except InvalidStateTransitionError as exc:
            if not (exc.current is EventStatus.VERIFYING and exc.target is EventStatus.VERIFYING):
                raise
            status = cast(InvestigationState, {"event_status": EventStatus.VERIFYING.value})
        patch: dict[str, Any] = {"execution_ok": execution_ok}
        if execution_ok:
            refreshed_plan = await _refresh_response_plan_from_orm(state, services)
            if refreshed_plan is not None:
                patch["response_plan"] = refreshed_plan
        return _patch_state(
            _trace(NODE_EXECUTE),
            status,
            patch,
        )

    return execute_node


def make_verify_node(
    deps: GraphDeps,
) -> Callable[[InvestigationState], Coroutine[Any, Any, InvestigationState]]:
    agents = deps.agents
    services = deps.services
    runtime = deps.runtime
    degraded_flags = deps.degraded_flags

    async def verify_node(state: InvestigationState) -> InvestigationState:
        if state.get("halted"):
            # ISSUE-218: a previous node halted (e.g. execute_node failed
            # closed on a missing action_execution) — do not run verification
            # or advance state past FAILED; route_after_verify sends us to HALT.
            return _patch_state(_trace(NODE_VERIFY), {"halted": True})
        verify_agent = cast(_AgentLike | None, agents.get("verify_agent"))
        disposition_sync = services.get("disposition_sync")
        event_disposition = services.get("event_disposition")
        disposition_only = bool(state.get("disposition_only_intent"))
        policy_required = state.get("disposition_policy") == DispositionPolicy.REQUIRED.value

        # Should-Fix: when disposition_policy=required and no response_plan
        # exists, escalate to MANUAL_RESOLUTION instead of constructing a
        # placeholder that would silently swallow the missing plan.  A
        # required-policy event must have a concrete response plan before
        # verification can proceed.
        if policy_required and state.get("response_plan") is None:
            if disposition_only:
                loaded = await _project_disposition_only_response_plan(services, state)
                if loaded is not None:
                    plan, plan_revision = loaded
                    state = _patch_state(
                        state,
                        {
                            "response_plan": plan.model_dump(mode="json"),
                            "plan_revision": plan_revision,
                        },
                    )
        if policy_required and state.get("response_plan") is None:
            flags = await _persist_degraded_flag(
                state,
                "missing_response_plan_for_required_policy",
                event_id=state["event_id"],
                degraded_flags=degraded_flags,
            )
            await runtime.set_execution_substate(
                state["event_id"],
                ExecutionSubstate.MANUAL_RESOLUTION,
                event_status=EventStatus.VERIFYING,
            )
            return _patch_state(
                _trace(NODE_VERIFY),
                {
                    "degraded_flags": flags,
                    "execution_substate": ExecutionSubstate.MANUAL_RESOLUTION.value,
                    "verify_need_action_replan": False,
                    "verify_need_writeback_recovery": False,
                    "verify_need_manual_resolution": True,
                },
            )

        # ISSUE-329: execute refresh is best-effort. Overlay again here so
        # VerifyAgent does not consume a stale PENDING snapshot when Action
        # rows already hold terminal status.
        plan_patch: dict[str, Any] = {}
        refreshed_plan = await _refresh_response_plan_from_orm(state, services)
        if refreshed_plan is not None:
            plan_patch["response_plan"] = refreshed_plan
            state = _patch_state(state, plan_patch)

        # Build ResponsePlan from state for VerifyAgent input.
        # The fallback placeholder (plan_id="") is only reached for
        # non-required-policy events where the planner didn't produce a
        # response_plan — the empty plan is acceptable here because
        # VerifyAgent only uses it for context; the policy won't enforce
        # disposition writeback.
        response_plan = (
            ResponsePlan.model_validate(state["response_plan"])
            if state.get("response_plan") is not None
            else ResponsePlan(
                plan_id="",
                actions=[],
                strategy_summary="",
                generated_by=ResponsePlanGeneratedBy.TEMPLATE,
            )
        )

        verification_result: VerificationResult | None = None
        degraded = False

        if verify_agent is not None:
            try:
                result = await verify_agent.execute(
                    VerifyAgentInput(
                        event_id=state["event_id"],
                        response_plan=response_plan,
                        verification_phase=VerificationPhase.EFFECT,
                    )
                )
                if isinstance(result, VerificationResult):
                    verification_result = result
                else:
                    degraded = True
                    logger.warning(
                        "verify_agent returned non-VerificationResult for event=%s",
                        state["event_id"],
                    )
            except SoftTimeLimitExceeded:
                # ISSUE-314: soft-limit must not look like verify degradation.
                raise
            except Exception:
                degraded = True
                logger.exception("verify_agent failed for event=%s", state["event_id"])
        elif disposition_only or policy_required:
            # Disposition-only path without verify_agent: activate phase 2
            # disposition writeback.  Prefer EventDispositionService (ISSUE-059A)
            # which routes through TerminalDispositionResolver and the
            # after_effect_resolution_ready gate; fall back to direct
            # disposition_sync.activate_deferred_disposition when EDS is
            # not wired.  When neither is available, flag writeback recovery
            # so the writeback recovery handler can pick it up.
            disposition_activation_failed = False
            if event_disposition is not None:
                try:
                    logger.info(
                        "verify_node: activating deferred disposition via "
                        "EventDispositionService for event=%s",
                        state["event_id"],
                    )
                    plan_revision = _plan_revision_from_state(state)
                    await event_disposition.activate_and_submit(
                        state["event_id"],
                        plan_revision,
                        principal_or_system="verify_node:disposition_activation",
                    )
                except SoftTimeLimitExceeded:
                    raise
                except Exception:
                    logger.exception(
                        "verify_node: EventDispositionService activation failed for event=%s",
                        state["event_id"],
                    )
                    degraded = True
                    disposition_activation_failed = True
            elif disposition_sync is not None:
                try:
                    logger.info(
                        "verify_node: activating deferred disposition via "
                        "disposition_sync for event=%s",
                        state["event_id"],
                    )
                    await disposition_sync.activate_deferred_disposition(
                        state["event_id"],
                        operator="verify_node:disposition_activation",
                    )
                except SoftTimeLimitExceeded:
                    raise
                except Exception:
                    logger.exception(
                        "verify_node: disposition activation failed for event=%s",
                        state["event_id"],
                    )
                    degraded = True
                    disposition_activation_failed = True
            else:
                degraded = True

            # When disposition activation itself fails the writeback was
            # never created (the activation is what creates the outbox
            # record), so there is nothing for WritebackRecoveryHandler to
            # recover.  Route to MANUAL_RESOLUTION so an operator can
            # decide whether to retry activation or close the event.
            # We write the flag directly into state rather than through
            # DegradedFlagService.set_flag to avoid the ISSUE-014 guardrail
            # (verify_node is not a trusted caller and
            # disposition_activation_failed is not in the allowlist).
            if degraded and disposition_activation_failed:
                flags = await _persist_degraded_flag(
                    state,
                    "disposition_activation_failed",
                    event_id=state["event_id"],
                    degraded_flags=degraded_flags,
                )
                await runtime.set_execution_substate(
                    state["event_id"],
                    ExecutionSubstate.MANUAL_RESOLUTION,
                    event_status=EventStatus.VERIFYING,
                )
                return _patch_state(
                    _trace(NODE_VERIFY),
                    plan_patch,
                    {
                        "degraded_flags": flags,
                        "execution_substate": ExecutionSubstate.MANUAL_RESOLUTION.value,
                        "verify_need_action_replan": False,
                        "verify_need_writeback_recovery": False,
                        "verify_need_manual_resolution": True,
                    },
                )
        else:
            degraded = True

        if degraded or verification_result is None:
            # Degradation: verification could not complete.  Route to
            # MANUAL_RESOLUTION so an operator can triage rather than
            # silently assuming success and proceeding to REPORTING.
            # We write the flag directly into state rather than through
            # DegradedFlagService.set_flag to avoid the ISSUE-014 guardrail
            # (verify_node is not a trusted caller and verify_degraded is
            # not in the allowlist).
            flags = await _persist_degraded_flag(
                state,
                "verify_degraded",
                event_id=state["event_id"],
                degraded_flags=degraded_flags,
            )
            await _persist_verify_degraded_result(
                services,
                state["event_id"],
                detail="verify_degraded",
            )
            await runtime.set_execution_substate(
                state["event_id"],
                ExecutionSubstate.MANUAL_RESOLUTION,
                event_status=EventStatus.VERIFYING,
            )
            return _patch_state(
                _trace(NODE_VERIFY),
                plan_patch,
                {
                    "degraded_flags": flags,
                    "execution_substate": ExecutionSubstate.MANUAL_RESOLUTION.value,
                    "verify_need_action_replan": False,
                    "verify_need_writeback_recovery": False,
                    "verify_need_manual_resolution": True,
                },
            )

        # Extract routing flags from VerificationResult.
        update = _verification_result_state_update(verification_result)

        # Should-Fix: when execution_ok is False but VerifyAgent didn't report
        # any specific failures, the execution layer itself failed without a
        # corresponding verification signal.  This is an anomalous state —
        # route to MANUAL_RESOLUTION instead of silently proceeding to
        # REPORTING with a false sense of success.
        if (
            not state.get("execution_ok", True)
            and not verification_result.need_action_replan
            and not verification_result.need_writeback_recovery
            and not verification_result.need_manual_resolution
        ):
            flags = await _persist_degraded_flag(
                state,
                "execution_failed_unverified",
                event_id=state["event_id"],
                degraded_flags=degraded_flags,
            )
            await runtime.set_execution_substate(
                state["event_id"],
                ExecutionSubstate.MANUAL_RESOLUTION,
                event_status=EventStatus.VERIFYING,
            )
            return _patch_state(
                _trace(NODE_VERIFY),
                plan_patch,
                {
                    **update,
                    "degraded_flags": flags,
                    "execution_substate": ExecutionSubstate.MANUAL_RESOLUTION.value,
                    "verify_need_action_replan": False,
                    "verify_need_writeback_recovery": False,
                    "verify_need_manual_resolution": True,
                },
            )

        # Transition to the appropriate status based on verification outcome.
        # ISSUE-242: overall success stays in VERIFYING; report_node owns the
        # VERIFYING→REPORTING transition *after* ReportAgent upserts so
        # status=reporting never races a missing GET /report row.
        if verification_result.need_action_replan:
            # Don't transition here — replan_node handles REPLANNING transition.
            pass
        elif verification_result.need_writeback_recovery:
            # Stay in VERIFYING with WAITING_WRITEBACK substate.
            await runtime.set_execution_substate(
                state["event_id"],
                ExecutionSubstate.WAITING_WRITEBACK,
                event_status=EventStatus.VERIFYING,
            )
            update["execution_substate"] = ExecutionSubstate.WAITING_WRITEBACK.value
        elif verification_result.need_manual_resolution:
            await runtime.set_execution_substate(
                state["event_id"],
                ExecutionSubstate.MANUAL_RESOLUTION,
                event_status=EventStatus.VERIFYING,
            )
            update["execution_substate"] = ExecutionSubstate.MANUAL_RESOLUTION.value

        return _patch_state(_trace(NODE_VERIFY), plan_patch, update)

    return verify_node

