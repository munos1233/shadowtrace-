"""Tiered approval engine for response actions (ISSUE-058)."""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Literal, cast

from sqlalchemy import exists, func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.contracts import (
    get_endpoint_disposition_port,
    get_operation_catalog_port,
)
from app.core.auth import Principal
from app.core.config import get_settings
from app.core.errors import (
    ApprovalDecisionConflictError,
    InvalidStateTransitionError,
    ResourceNotFoundError,
)
from app.core.event_bus import EventBus
from app.core.probe_access import PROBE_PRODUCTS, probe_action_digest
from app.db import models as orm
from app.db.orm.approval import ApprovalRecordORM
from app.models.action import TERMINAL_DISPOSITION_TOOL, Action
from app.models.agent_io import RiskAssessment
from app.models.approval import ApprovalDecision, ApprovalDecisionKind, ApprovalRecord
from app.models.enums import (
    ActionCategory,
    ActionLevel,
    ActionStatus,
    EventStatus,
    ExecutionOwner,
    Severity,
    WritebackReadiness,
)
from app.models.ids import new_approval_id
from app.models.tool_meta import CapabilityManifest
from app.models.workflow import (
    AUTO_APPROVABLE_ACTION_LEVELS,
    validate_action_status_transition,
)
from app.orchestration.graph_invocation import is_in_investigation_graph
from app.orchestration.graph_resume_observability import ResumeStatus
from app.services.action_approval_policy import (
    action_level_rank,
    resolve_runtime_max_auto_level,
)
from app.services.action_mapper import action_from_orm as _action_from_orm
from app.services.playbook_approval_binding import (
    build_approval_binding_detail,
    manifest_supports_template_capabilities,
    validate_approval_binding,
)
from app.services.state_machine_service import StateMachineService

if TYPE_CHECKING:
    from app.services.context_service import EventContextStore

logger = logging.getLogger(__name__)

SYSTEM_TIMEOUT_OPERATOR = "system_timeout"
APPROVAL_ENGINE_OPERATOR = "ApprovalEngine"

ResumeHook = Callable[[str], Awaitable[ResumeStatus | None]]
RollbackApprovalHook = Callable[[str, str], Awaitable[ResumeStatus | None]]

_APPROVAL_TERMINAL = frozenset({ActionStatus.APPROVED, ActionStatus.REJECTED})
# Lifecycle statuses reachable after a human approve (not the decision itself).
_POST_APPROVE_LIFECYCLE = frozenset(
    {
        ActionStatus.EXECUTING,
        ActionStatus.PARTIAL_SUCCESS,
        ActionStatus.SUCCESS,
        ActionStatus.FAILED,
        ActionStatus.UNKNOWN,
        ActionStatus.ROLLED_BACK,
    }
)


@dataclass(frozen=True)
class EvaluatePlanResult:
    """Outcome of evaluating every response action in one plan revision."""

    needs_wait: bool
    plan_revision: int
    evaluated_count: int
    resume_deferred: bool = False


@dataclass(frozen=True)
class ApprovalOutcome:
    """Result of a human or timeout approval decision (ISSUE-193)."""

    resume_status: Literal["ok", "failed", "skipped", "deferred"] | None = None
    resume_degraded: bool = False
    persisted_status: ActionStatus | None = None
    decision_id: str | None = None
    idempotent_replay: bool = False


ApprovalOperation = Literal["approve", "reject"]


@dataclass(frozen=True)
class _ApprovalIdempotencyBinding:
    operation: ApprovalOperation
    payload_hash: str


def _reason_digest(action: Action | Any) -> str:
    return hashlib.sha256((getattr(action, "reason", None) or "").encode()).hexdigest()


async def lock_review_event(session: AsyncSession, action_id: str) -> None:
    # 发布、批准、领取及派送均先锁事件，再锁动作，防止更正与批准互等。
    await session.scalar(
        select(orm.SecurityEvent.event_id)
        .join(orm.Action, orm.Action.event_id == orm.SecurityEvent.event_id)
        .where(orm.Action.action_id == action_id)
        .with_for_update(of=orm.SecurityEvent)
    )


async def _current_evidence(
    session: AsyncSession, action: Action, *, manual_unlinked: bool = False
) -> dict[str, Any] | None:
    from app.services.action_draft_service import (
        _target_linked,
        approval_evidence,
        published_source,
    )

    event = await session.get(
        orm.SecurityEvent, action.event_id, with_for_update=True, populate_existing=True
    )
    if event is None:
        return None
    if not event.evidence_digest and not event.primary_conflict:
        source_id = event.current_primary_source_record_id
        source = (
            await session.get(orm.SourceObject, source_id, with_for_update=True)
            if source_id
            else None
        )
        locator = action.disposition_source_ref
        keys = (
            "source_product",
            "source_tenant_id",
            "connector_id",
            "source_kind",
            "source_object_id",
        )
        if (
            source is None
            or locator is None
            or any(getattr(source, k) != getattr(locator, k) for k in keys)
        ):
            return None
        return approval_evidence(event, source)
    current = await published_source(session, event)
    if current is None or current[1] != action.disposition_source_ref:
        return None
    source_obj = current[0]
    is_probe = action.disposition_source_ref is not None and (
        action.disposition_source_ref.source_product in PROBE_PRODUCTS
    )
    # 非探针动作规划后重新核对发布事实；探针动作依赖独立探针强证据与 reviewed_scope。
    if (
        not is_probe
        and action.tool_name != TERMINAL_DISPOSITION_TOOL
        and not manual_unlinked
        and not _target_linked(event, action.target_type or "", action.target or "")
    ):
        return None
    return approval_evidence(event, source_obj)


async def approval_evidence_issue(
    session: AsyncSession, action: Action, record: ApprovalRecordORM
) -> str | None:
    """只在批准或将要首次写入时检查当前证据。已受理命令仍按原始身份查单。"""
    detail = record.detail or {}
    if detail.get("expired_at"):
        return "approval_expired"
    preview = detail.get("manual_draft")
    is_draft = preview is not None or str(action.idempotency_key or "").startswith("draft-")
    frozen = detail.get("approval_evidence")
    if frozen is None:
        return "approval_evidence_missing" if is_draft else None
    if not isinstance(frozen, dict) or type(frozen.get("investigation_version")) is not int:
        return "approval_evidence_missing"
    if (
        detail.get("probe_action_sha256") != probe_action_digest(action)
        or (
            "reason_sha256" in detail
            and detail.get("reason_sha256") != _reason_digest(action)
        )
        or action.superseded_by_revision is not None
    ):
        return "approval_target_changed"
    if preview is not None and (
        not isinstance(preview, dict)
        or preview.get("investigation_version") != frozen.get("investigation_version")
        or detail.get("source_record_id") != frozen.get("source_record_id")
        or detail.get("source_revision") != frozen.get("source_revision")
    ):
        return "approval_evidence_changed"
    manual_unlinked = bool(
        isinstance(preview, dict)
        and preview.get("target_evidence") == "manual_unlinked"
        and preview.get("target_type") == action.target_type
        and preview.get("target") == action.target
        and preview.get("operation_code") == action.tool_name
        and str(action.idempotency_key or "").startswith("draft-")
        and (action.reason or "").strip()
    )
    if frozen != await _current_evidence(session, action, manual_unlinked=manual_unlinked):
        return "approval_evidence_changed"
    return None


def expire_approval(record: ApprovalRecordORM, reason: str, now: datetime) -> None:
    # 保留已批准的原始投票、操作者与幂等信息，失效另记，禁止伪造拒绝回执。
    record.detail = {
        **(record.detail or {}),
        "expired_at": now.isoformat(),
        "expiry_reason": reason,
    }
    if record.decided_at is None:
        record.operator = APPROVAL_ENGINE_OPERATOR
        record.decided_at = now
        record.decision = ApprovalDecisionKind.AUTO_REJECT.value
        record.comment = "证据或目标已变化，须重新预览"


async def expire_pending_reviews(session: AsyncSession, event_id: str) -> int:
    """由持有事件锁的发布事务调用。只过期未投票、未生成任务及出站记录的申请。"""
    await session.flush()
    version = await session.scalar(
        select(orm.SecurityEvent.investigation_version).where(
            orm.SecurityEvent.event_id == event_id
        )
    )
    if version is None:
        return 0
    action, record = orm.Action, ApprovalRecordORM
    cycle = (
        select(func.max(record.approval_cycle))
        .where(record.action_id == action.action_id)
        .correlate(action)
        .scalar_subquery()
    )
    rows = await session.execute(
        select(action, record)
        .join(record, record.action_id == action.action_id)
        .where(
            action.event_id == event_id,
            action.status == ActionStatus.WAITING_APPROVAL.value,
            action.execution_job_id.is_(None),
            ~exists().where(orm.DispositionOutbox.action_id == action.action_id),
            ~exists().where(orm.ActionExecutionJob.action_id == action.action_id),
            record.event_id == event_id,
            record.approval_cycle == cycle,
            record.decided_at.is_(None),
            or_(
                record.detail["adapter_binding"].is_not(None),
                record.detail["manual_draft"].is_not(None),
                action.idempotency_key.like("draft-%"),
            ),
        )
        .order_by(action.action_id)
        .with_for_update(of=action)
    )
    count = 0
    now = datetime.now(UTC)
    for row, pending in rows:
        snapshot = (pending.detail or {}).get("approval_evidence")
        if isinstance(snapshot, dict) and snapshot.get("investigation_version") == version:
            continue
        reason = "approval_evidence_changed" if snapshot else "approval_evidence_missing"
        expire_approval(pending, reason, now)
        row.status = ActionStatus.SUPERSEDED.value
        row.writeback_block_reason = reason
        row.updated_at = now
        count += 1
    if count:
        await session.flush()
    return count


def approval_status_label(status: ActionStatus) -> str:
    """Map persisted action status to API-facing approval label."""
    if status is ActionStatus.APPROVED:
        return "approved"
    if status is ActionStatus.REJECTED:
        return "rejected"
    return status.value


def _approval_operation(target_status: ActionStatus) -> ApprovalOperation:
    return "approve" if target_status is ActionStatus.APPROVED else "reject"


def _decision_status_for_operation(operation: ApprovalOperation) -> ActionStatus:
    """Map idempotency operation to persisted approval decision (not lifecycle)."""
    return ActionStatus.APPROVED if operation == "approve" else ActionStatus.REJECTED


def _normalize_approval_comment(comment: str | None) -> str:
    if comment is None:
        return ""
    return comment.strip()


def _approval_payload_hash(*, comment: str | None) -> str:
    material = {"comment": _normalize_approval_comment(comment)}
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode()).hexdigest()


def _idempotency_binding_from_record(
    record: ApprovalRecordORM,
    *,
    action_status: ActionStatus,
) -> _ApprovalIdempotencyBinding:
    detail = record.detail if isinstance(record.detail, dict) else {}
    stored = detail.get("idempotency")
    if isinstance(stored, dict) and stored.get("operation") and stored.get("payload_hash"):
        return _ApprovalIdempotencyBinding(
            operation=cast(ApprovalOperation, stored["operation"]),
            payload_hash=str(stored["payload_hash"]),
        )
    # Legacy rows without detail.idempotency: derive operation from decision-ish status.
    # Post-approve lifecycle (executing/…) still means the original decision was approve.
    if action_status is ActionStatus.REJECTED:
        operation: ApprovalOperation = "reject"
    elif action_status is ActionStatus.APPROVED or action_status in _POST_APPROVE_LIFECYCLE:
        operation = "approve"
    else:
        operation = "approve"
    return _ApprovalIdempotencyBinding(
        operation=operation,
        payload_hash=_approval_payload_hash(comment=record.comment),
    )


def _persist_idempotency_detail(
    record: ApprovalRecordORM,
    *,
    operation: ApprovalOperation,
    payload_hash: str,
) -> None:
    detail = dict(record.detail) if isinstance(record.detail, dict) else {}
    detail["idempotency"] = {
        "operation": operation,
        "payload_hash": payload_hash,
    }
    record.detail = detail


def _is_probe_operation(action: Action) -> bool:
    source = action.disposition_source_ref
    return (
        action.execution_owner is ExecutionOwner.XDR_MANAGED
        and source is not None
        and source.source_product in PROBE_PRODUCTS
        and action.tool_name in get_operation_catalog_port().operations()
    )


def evaluate_hard_gates(
    action: Action,
    *,
    manifest: CapabilityManifest,
) -> ApprovalDecision | None:
    """Return auto_reject/require_approval when hard gates fail; None if gates pass."""
    if action.execution_owner is None:
        # Overlay capability gap: persist owner=None as pending-manual, not AUTO_REJECT.
        return None
    # Rollback actions are generated from the trusted rollback mapping and run
    # through the local tool executor.  The source-provider response manifest
    # intentionally lists forward operations only, so applying it here would
    # make every generated compensation action impossible to approve.
    if (
        action.action_category is not ActionCategory.ROLLBACK
        and action.tool_name != TERMINAL_DISPOSITION_TOOL
    ):
        if action.tool_name not in manifest.allowed_operations and (
            action.tool_name == "UPDATE_IOC_RULES" or not _is_probe_operation(action)
        ):
            return ApprovalDecision(
                decision=ApprovalDecisionKind.AUTO_REJECT,
                rule_applied="capability_not_allowed",
                reason=f"tool {action.tool_name} not in provider manifest",
            )
        if action.action_template_snapshot is not None:
            supported, reason = manifest_supports_template_capabilities(
                manifest,
                action.action_template_snapshot.required_capabilities,
            )
            if not supported:
                return ApprovalDecision(
                    decision=ApprovalDecisionKind.AUTO_REJECT,
                    rule_applied="playbook_capability_unsupported",
                    reason=reason or "playbook template capability unsupported",
                )

    readiness = action.writeback_readiness
    if readiness is WritebackReadiness.PERMISSION_DENIED:
        return ApprovalDecision(
            decision=ApprovalDecisionKind.AUTO_REJECT,
            rule_applied="permission_denied",
            reason="disposition permission denied for target/source",
        )
    if readiness in {
        WritebackReadiness.CAPABILITY_UNSUPPORTED,
        WritebackReadiness.NOT_CONFIGURED,
    }:
        return ApprovalDecision(
            decision=ApprovalDecisionKind.AUTO_REJECT,
            rule_applied="capability_unsupported",
            reason=f"writeback readiness={readiness.value}",
        )
    if readiness in {
        WritebackReadiness.SOURCE_UNRESOLVED,
        WritebackReadiness.CAPABILITY_UNKNOWN,
        WritebackReadiness.CONNECTOR_UNAVAILABLE,
    }:
        return ApprovalDecision(
            decision=ApprovalDecisionKind.REQUIRE_APPROVAL,
            rule_applied="source_or_capability_gate",
            reason=f"writeback readiness={readiness.value} requires human review",
        )

    if action.action_level in AUTO_APPROVABLE_ACTION_LEVELS and not _is_probe_operation(action):
        if not manifest.supports_idempotency or not manifest.supports_lookup_by_idempotency:
            return ApprovalDecision(
                decision=ApprovalDecisionKind.REQUIRE_APPROVAL,
                rule_applied="provider_idempotency_missing",
                reason="provider lacks idempotency/lookup; manual approval required",
            )

    return None


def evaluate_level_rules(
    action: Action,
    *,
    confidence: float,
    severity: Severity,
    max_auto_level: ActionLevel | None = None,
) -> ApprovalDecision:
    """Apply ActionLevel rules after hard gates pass.

    Only L0/L1 may be policy-auto-approved. L2-L5 always require a human
    Principal approval regardless of confidence or severity (ISSUE-147 /
    #613 Phase 0): the previous L2 confidence and L3 severity+confidence
    auto-approve branches were a security fail-open, letting high-confidence
    side-effecting actions execute in the Mock full loop with no human
    evidence. ``confidence``/``severity`` are retained for signature
    compatibility and audit context only; they never unlock auto-approval.

    When ``max_auto_level`` is set (mock auto-response enabled), L0/L1 above
    the configured cap require human approval even after hard gates pass.
    """
    level = action.action_level

    if level in AUTO_APPROVABLE_ACTION_LEVELS:
        cap = max_auto_level if max_auto_level is not None else ActionLevel.L1
        if action_level_rank(level) > action_level_rank(cap):
            return ApprovalDecision(
                decision=ApprovalDecisionKind.REQUIRE_APPROVAL,
                rule_applied="level_exceeds_auto_cap",
                reason=(
                    f"{level.value} exceeds configured auto-approve cap {cap.value} (ISSUE-109)"
                ),
            )
        return ApprovalDecision(
            decision=ApprovalDecisionKind.AUTO_APPROVE,
            rule_applied="level_l0_l1",
            reason=f"{level.value} auto-approvable after gates",
        )

    if level is ActionLevel.L2:
        return ApprovalDecision(
            decision=ApprovalDecisionKind.REQUIRE_APPROVAL,
            rule_applied="level_l2_requires_human",
            reason="L2 requires human approval (confidence does not auto-approve)",
        )

    if level is ActionLevel.L3:
        return ApprovalDecision(
            decision=ApprovalDecisionKind.REQUIRE_APPROVAL,
            rule_applied="level_l3_requires_human",
            reason="L3 requires human approval (severity/confidence do not auto-approve)",
        )

    # L4/L5 always manual.
    return ApprovalDecision(
        decision=ApprovalDecisionKind.REQUIRE_APPROVAL,
        rule_applied="level_l4_l5_manual",
        reason=f"{level.value} requires human approval",
    )


def resolve_evaluate_confidence(
    risk_assessment: RiskAssessment | None,
    *,
    disposition_confidence: float | None = None,
) -> tuple[float, Severity]:
    if risk_assessment is not None:
        return float(risk_assessment.confidence), risk_assessment.severity
    conf = float(disposition_confidence or 0.0)
    return conf, Severity.LOW


class ApprovalEngine:
    """Evaluate, persist, and decide tiered approvals for response actions."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        event_bus: EventBus | None = None,
        state_machine: StateMachineService | None = None,
        context_store: EventContextStore | None = None,
        capability_manifest: CapabilityManifest | None = None,
        resume_investigation: ResumeHook | None = None,
        impact_assessment_service: Any | None = None,
        manual_resolution: Any | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._event_bus = event_bus
        self._state_machine = state_machine
        self._context_store = context_store
        if capability_manifest is None:
            self._manifest = get_operation_catalog_port().capability_manifest()
        else:
            self._manifest = capability_manifest
        self._resume = resume_investigation
        self._impact_assessment = impact_assessment_service
        self._manual_resolution = manual_resolution
        self._rollback_approval_handler: RollbackApprovalHook | None = None
        self._approval_required_published: set[str] = set()

    def set_rollback_approval_handler(self, handler: RollbackApprovalHook) -> None:
        """Register the post-approval Saga continuation without a DI cycle."""
        self._rollback_approval_handler = handler

    async def evaluate_plan(
        self,
        event_id: str,
        plan_revision: int,
        risk_assessment: RiskAssessment | None,
        *,
        disposition_confidence: float | None = None,
        approval_cycle: int = 0,
    ) -> EvaluatePlanResult:
        """Evaluate every response action for ``plan_revision`` before execution."""
        actions = await self._load_plan_response_actions(event_id, plan_revision)
        if not actions:
            return EvaluatePlanResult(
                needs_wait=False,
                plan_revision=plan_revision,
                evaluated_count=0,
            )
        for action in actions:
            await self.evaluate(
                action,
                risk_assessment,
                approval_cycle,
                disposition_confidence=disposition_confidence,
                advance_plan=False,
            )
        refreshed = await self._load_plan_response_actions(event_id, plan_revision)
        needs_wait = any(action.status is ActionStatus.WAITING_APPROVAL for action in refreshed)
        resume_deferred = False
        if not needs_wait:
            resume_status = await self._maybe_advance_plan(event_id, plan_revision)
            resume_deferred = resume_status == "deferred"
        return EvaluatePlanResult(
            needs_wait=needs_wait,
            plan_revision=plan_revision,
            evaluated_count=len(actions),
            resume_deferred=resume_deferred,
        )

    async def evaluate(
        self,
        action: Action,
        risk_assessment: RiskAssessment | None,
        approval_cycle: int,
        *,
        disposition_confidence: float | None = None,
        advance_plan: bool = True,
    ) -> ApprovalDecision:
        existing = await self._load_record(action.action_id, approval_cycle)
        if existing is not None:
            return ApprovalDecision(
                decision=ApprovalDecisionKind(existing.decision),
                rule_applied=str((existing.detail or {}).get("rule_applied", "existing_record")),
                reason=str((existing.detail or {}).get("reason", "existing approval record")),
            )

        # ISSUE-079: run impact assessment before hard gates so the result
        # flows into the approval record detail and approval_required payload.
        if self._impact_assessment is not None and action.impact_assessment is None:
            try:
                action.impact_assessment = await self._impact_assessment.assess(action)
            except Exception:
                logger.warning(
                    "Impact assessment failed for action=%s; continuing without it",
                    action.action_id,
                    exc_info=True,
                )

        gate = evaluate_hard_gates(action, manifest=self._manifest)
        if gate is not None:
            decision = gate
        elif action.disposition_source_ref and (
            action.disposition_source_ref.source_product in PROBE_PRODUCTS
        ):
            if _is_probe_operation(action) and get_settings().probe_autonomy_enabled:
                async with self._session_factory() as session, session.begin():
                    event = await session.get(
                        orm.SecurityEvent, action.event_id, with_for_update=True
                    )
                    row = await session.get(orm.Action, action.action_id, with_for_update=True)
                    if (not row or not event or row.status != "pending"
                            or probe_action_digest(row) != probe_action_digest(action)):
                        raise ApprovalDecisionConflictError("自动审批对象已变化")
                    decision = await self.stage_autonomy(
                        session, row, event, {"engine":"workflow"}, cycle=approval_cycle
                    )
                if decision.decision is ApprovalDecisionKind.REQUIRE_APPROVAL:
                    await self._ensure_event_waiting_approval(action.event_id)
                    await self._publish_approval_required(action, approval_cycle)
                await self._apply_evaluation(action, decision, advance_plan=advance_plan)
                return decision
            decision = ApprovalDecision(
                decision=ApprovalDecisionKind.REQUIRE_APPROVAL,
                rule_applied="probe_manual_only",
                reason="probe operation requires a human approval",
            )
        else:
            confidence, severity = resolve_evaluate_confidence(
                risk_assessment,
                disposition_confidence=disposition_confidence,
            )
            max_auto_level = resolve_runtime_max_auto_level(get_settings())
            decision = evaluate_level_rules(
                action,
                confidence=confidence,
                severity=severity,
                max_auto_level=max_auto_level,
            )

        await self._persist_evaluation(action, decision, approval_cycle)
        await self._apply_evaluation(action, decision, advance_plan=advance_plan)
        return decision

    async def approve(
        self,
        action_id: str,
        principal: Principal,
        comment: str | None,
        decision_id: str | None,
        *, expected_approval_id: str | None = None,
    ) -> ApprovalOutcome:
        return await self._decide(
            action_id,
            principal=principal,
            comment=comment,
            decision_id=decision_id,
            expected_approval_id=expected_approval_id,
            target_status=ActionStatus.APPROVED,
        )

    async def reject(
        self,
        action_id: str,
        principal: Principal,
        comment: str | None,
        decision_id: str | None,
        *, expected_approval_id: str | None = None,
    ) -> ApprovalOutcome:
        return await self._decide(
            action_id,
            principal=principal,
            comment=comment,
            decision_id=decision_id,
            expected_approval_id=expected_approval_id,
            target_status=ActionStatus.REJECTED,
        )

    async def handle_timeout(self, action_id: str, approval_cycle: int) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                row = await self._load_action_row(session, action_id, for_update=True)
                if row is None:
                    return
                if row.status != ActionStatus.WAITING_APPROVAL.value:
                    return
                record = await self._load_record_row(session, action_id, approval_cycle)
                if (
                    record is None
                    or record.decided_at is not None
                    or await get_endpoint_disposition_port().latest_approval(session, row)
                    is not record
                ):
                    return
                now = datetime.now(UTC)
                record.operator = SYSTEM_TIMEOUT_OPERATOR
                record.comment = "approval timeout"
                record.decision = ApprovalDecisionKind.AUTO_REJECT.value
                record.decided_at = now
                row.status = ActionStatus.REJECTED.value
                row.updated_at = now
                await session.flush()
                action = _action_from_orm(row)
        await self._publish_approval_updated(action, "rejected", SYSTEM_TIMEOUT_OPERATOR, None)
        if action.action_category is not ActionCategory.ROLLBACK:
            await self._maybe_advance_plan(action.event_id, action.plan_revision)

    async def _scan_expired_approval_records(
        self,
        session: AsyncSession,
        *,
        now: datetime | None = None,
    ) -> list[str]:
        """Reject expired waiting-approval records (no advisory lock)."""
        now = now or datetime.now(UTC)
        touched_events: list[str] = []
        rows = (
            await session.scalars(
                select(ApprovalRecordORM).where(
                    ApprovalRecordORM.decided_at.is_(None),
                    ApprovalRecordORM.timeout_at.is_not(None),
                    ApprovalRecordORM.timeout_at <= now,
                    ApprovalRecordORM.decision == ApprovalDecisionKind.REQUIRE_APPROVAL.value,
                )
            )
        ).all()
        for record in rows:
            action = await self._load_action_row(session, record.action_id, for_update=True)
            if action is None:
                continue
            if (
                action.status != ActionStatus.WAITING_APPROVAL.value
                or await get_endpoint_disposition_port().latest_approval(session, action)
                is not record
            ):
                continue
            record.operator = SYSTEM_TIMEOUT_OPERATOR
            record.comment = "approval timeout"
            record.decision = ApprovalDecisionKind.AUTO_REJECT.value
            record.decided_at = now
            action.status = ActionStatus.REJECTED.value
            action.updated_at = now
            if action.action_category != ActionCategory.ROLLBACK.value:
                touched_events.append(record.event_id)
        return touched_events

    async def scan_timeouts(self) -> list[str]:
        touched_events: list[str] = []
        async with self._session_factory() as session:
            locked = await session.scalar(text("SELECT pg_try_advisory_lock(580058)"))
            if not locked:
                logger.warning("scan_timeouts: advisory lock busy; skipping batch scan")
                return []
            try:
                touched_events = await self._scan_expired_approval_records(session)
                await session.commit()
            finally:
                await session.execute(text("SELECT pg_advisory_unlock(580058)"))

        for event_id in dict.fromkeys(touched_events):
            await self._maybe_advance_plan(event_id, await self._latest_revision(event_id))
        return touched_events

    async def stage_autonomy(
        self, session: AsyncSession, row: orm.Action, event: orm.SecurityEvent,
        assessment: dict[str, Any], *, cycle: int = 1,
        preview: dict[str, Any] | None = None, source_id: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> ApprovalDecision:
        from app.services.probe_autonomy import authorize, bind, record_decision

        action = _action_from_orm(row)
        gate = evaluate_hard_gates(action, manifest=self._manifest)
        reason, detail = await authorize(session, event, row, assessment, gate is None)
        decision = gate or ApprovalDecision(
            decision=(ApprovalDecisionKind.REQUIRE_APPROVAL if reason
                      else ApprovalDecisionKind.AUTO_APPROVE),
            rule_applied=reason or "probe_" + detail["tier"],
            reason=reason or "已核对策略、证据、目标、窗口和车队配额",
        )
        record = await self._upsert_record(session, action, decision, cycle)
        if preview:
            scope = (record.detail or {}).get("reviewed_scope", {})
            if any(scope.get(k) != preview.get(k)
                   for k in ("target_state_version", "revocation_version")):
                raise ApprovalDecisionConflictError("自动审批对象或授权已变化")
            extra: dict[str, Any] = {
                "manual_draft": preview,
                "source_record_id": source_id,
                "reason_sha256": _reason_digest(row),
            }
            if evidence is not None:
                extra["source_revision"] = evidence["source_revision"]
                extra["approval_evidence"] = evidence
            record.detail = {**(record.detail or {}), **extra}
        approved = decision.decision is ApprovalDecisionKind.AUTO_APPROVE
        if approved:
            principal = bind(record, row, detail, get_settings().probe_autonomy_subject)
            if detail.get("fact") and row.tool_name == "ADD_APP_RUNNING_CONTROL_RULE":
                from app.services.auto_investigate_policy import _normalized_snapshot

                record.detail = {
                    **(record.detail or {}),
                    "approved_application_evidence": _normalized_snapshot(event)[
                        "probe_policy_evidence"
                    ],
                }
        await record_decision(session, row, record, detail)
        if approved:
            row.auto_execute = True
            row.updated_at = datetime.now(UTC)
            await session.flush()
            await self._set_action_status(session, action, ActionStatus.APPROVED,
                                          has_approval_evidence=True)
            if preview:
                await self._enqueue_manual_draft(session, row, record, principal, record.decided_at)
        else:
            target = (ActionStatus.REJECTED if decision.decision is ApprovalDecisionKind.AUTO_REJECT
                      else ActionStatus.WAITING_APPROVAL)
            await self._set_action_status(session, action, target)
        return decision

    async def stage_manual_draft(self, session, row, preview, source_id, *, evidence=None):
        # 动作与审批记录使用创建方的同一事务，避免半成品。
        action = _action_from_orm(row)
        decision = ApprovalDecision(decision=ApprovalDecisionKind.REQUIRE_APPROVAL,
                                    rule_applied="probe_manual_only", reason="人工处置申请")
        record = await self._upsert_record(session, action, decision, 1)
        if any(record.detail.get("reviewed_scope", {}).get(k) != preview.get(k)
               for k in ("target_state_version", "revocation_version")):
            raise ApprovalDecisionConflictError("送审期间对象或授权发生变化")
        extra: dict[str, Any] = {
            "manual_draft": preview,
            "source_record_id": source_id,
            "reason_sha256": _reason_digest(row),
        }
        if evidence is not None:
            extra["source_revision"] = evidence["source_revision"]
            extra["approval_evidence"] = evidence
        record.detail = {**(record.detail or {}), **extra}
        await self._set_action_status(session, action, ActionStatus.WAITING_APPROVAL)
        await session.flush()
        return _action_from_orm(row)

    async def publish_manual_draft(self, action):
        # 通知失败不撤销已持久化的审批，列表仍可重载。
        try:
            await self._publish_approval_required(action, 1)
        except Exception:
            logging.getLogger(__name__).exception("人工处置审批通知失败 %s", action.action_id)

    async def _enqueue_manual_draft(
        self, session: AsyncSession, row: orm.Action, record: ApprovalRecordORM,
        principal: Any, now: datetime | None,
    ) -> None:
        if now is None or not record.detail:
            raise ApprovalDecisionConflictError("缺少审批时间或凭据")
        from app.adapters.factory import disposition_provider_name
        from app.api.v1.deps import get_disposition_sync
        from app.core.probe_access import probe_dispatch_allowed
        from app.models.ids import new_disposition_id, new_job_id
        from app.services.disposition_command_factory import DispositionCommandFactory

        action = _action_from_orm(row)
        locator = action.disposition_source_ref
        source_id = record.detail["source_record_id"]
        source = await session.get(orm.SourceObject, source_id)
        event = await session.get(orm.SecurityEvent, row.event_id, with_for_update=True)
        if (locator is None or source is None or event is None
                or source_id != event.current_primary_source_record_id
                or (event.closed_at is not None and row.action_category != "rollback")
                or row.superseded_by_revision is not None
                or any(getattr(locator, k) != getattr(source, k) for k in (
                    "source_product", "source_tenant_id", "connector_id", "source_kind", "source_object_id"))
                or not await probe_dispatch_allowed(session, row.event_id, row.action_id,
                    row.plan_revision, locator.connector_id, row.disposition_source_ref,
                    action_digest=probe_action_digest(row), approval_id=record.approval_id)):
            raise ApprovalDecisionConflictError("人工处置对象已变化或授权已撤销")
        command = DispositionCommandFactory().build_entity_action_submit(
            action, source_locator=locator, source_concurrency_token=source.current_concurrency_token,
            operator_id=principal.subject, disposition_id=new_disposition_id(), writeback_id="pending",
            closure_cycle=row.plan_revision, entity_action_code=row.tool_name,
        )
        settings = get_settings()
        job_id = new_job_id()
        session.add(orm.ActionExecutionJob(
            job_id=job_id, event_id=row.event_id, action_id=row.action_id,
            provider_name=disposition_provider_name(settings), idempotency_key=row.idempotency_key,
            status="running", claimed_by=principal.subject, started_at=now, attempt=1,
            lease_expires_at=now + timedelta(seconds=settings.action_execution_lease_seconds),
        ))
        await session.flush()
        row.execution_job_id = job_id
        await self._set_action_status(session, action, ActionStatus.EXECUTING, has_approval_evidence=True)
        sync = await get_disposition_sync()
        await sync.enqueue_command(session, command=command, event_id=row.event_id,
                                   source_record_id=source_id)

    async def require_manual_review(
        self,
        action_id: str,
        reason: str,
        approval_cycle: int,
    ) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                row = await self._load_action_row(session, action_id, for_update=True)
                if row is None:
                    raise ResourceNotFoundError(
                        "action not found",
                        details={"action_id": action_id},
                    )
                action = _action_from_orm(row)
                decision = ApprovalDecision(
                    decision=ApprovalDecisionKind.REQUIRE_APPROVAL,
                    rule_applied="manual_review",
                    reason=reason,
                )
                await self._upsert_record(session, action, decision, approval_cycle)
                await self._set_action_status(session, action, ActionStatus.WAITING_APPROVAL)
        await self._ensure_event_waiting_approval(action.event_id)
        await self._publish_approval_required(action, approval_cycle)

    async def is_plan_fully_decided(self, event_id: str, plan_revision: int) -> bool:
        actions = await self._load_plan_response_actions(event_id, plan_revision)
        if not actions:
            return True
        return all(action.status in _APPROVAL_TERMINAL for action in actions)

    async def _decide(
        self,
        action_id: str,
        *,
        principal: Principal,
        comment: str | None,
        decision_id: str | None,
        target_status: ActionStatus,
        expected_approval_id: str | None,
    ) -> ApprovalOutcome:
        operation = _approval_operation(target_status)
        payload_hash = _approval_payload_hash(comment=comment)

        # Resolve retries before taking the decision row lock.  This both keeps
        # the original idempotency contract and allows a retry to finish a
        # rollback whose approval committed before the process was interrupted.
        if decision_id:
            async with self._session_factory() as replay_session:
                replay_row = await self._load_action_row(replay_session, action_id)
                if replay_row is not None:
                    replay_action = _action_from_orm(replay_row)
                    replay_outcome = await self._resolve_idempotent_replay(
                        replay_session,
                        action_id=action_id,
                        decision_id=decision_id,
                        operation=operation,
                        payload_hash=payload_hash,
                        action_row=replay_row,
                        expected_approval_id=expected_approval_id,
                        principal=principal,
                    )
                    if replay_outcome is not None:
                        if replay_action.action_category is ActionCategory.ROLLBACK:
                            return await self._finish_rollback_decision(
                                replay_action,
                                principal=principal,
                                target_status=target_status,
                                outcome=replay_outcome,
                            )
                        return replay_outcome

        expired_issue: str | None = None
        async with self._session_factory() as session:
            async with session.begin():
                await lock_review_event(session, action_id)
                row = await self._load_action_row(session, action_id, for_update=True)
                if row is None:
                    raise ResourceNotFoundError(
                        "action not found",
                        details={"action_id": action_id},
                    )
                action = _action_from_orm(row)

                if action.status is ActionStatus.SUPERSEDED and row.writeback_block_reason:
                    raise ApprovalDecisionConflictError(
                        "证据或处置对象已变化，须重新预览",
                        details={"action_id": action_id, "reason": row.writeback_block_reason},
                    )

                record = await self._load_pending_record_row(session, action_id)

                if record is not None and record.decided_at is not None:
                    raise ApprovalDecisionConflictError(
                        "approval already decided by another operator",
                        details={
                            "action_id": action_id,
                            "current_operator": record.operator,
                            "current_status": row.status,
                        },
                    )

                if action.status is not ActionStatus.WAITING_APPROVAL:
                    if action.status in _APPROVAL_TERMINAL:
                        prior_decision = await session.scalar(
                            select(ApprovalRecordORM.approval_id).where(
                                ApprovalRecordORM.action_id == action_id,
                                ApprovalRecordORM.decided_at.is_not(None),
                            )
                        )
                        if prior_decision is not None:
                            raise ApprovalDecisionConflictError(
                                "approval already decided by another operator",
                                details={
                                    "action_id": action_id,
                                    "current_status": action.status.value,
                                },
                            )
                    raise InvalidStateTransitionError(
                        "action is not waiting for approval",
                        current=action.status.value,
                        target=target_status.value,
                        details={"action_id": action_id},
                    )

                if record is None:
                    raise ResourceNotFoundError(
                        "approval record missing",
                        details={"action_id": action_id},
                    )

                if decision_id:
                    conflict = await session.scalar(
                        select(ApprovalRecordORM.approval_id).where(
                            ApprovalRecordORM.decision_id == decision_id,
                            ApprovalRecordORM.action_id != action_id,
                        )
                    )
                    if conflict is not None:
                        raise ApprovalDecisionConflictError(
                            "decision_id already used",
                            details={"decision_id": decision_id},
                        )

                now = datetime.now(UTC)
                disposition_port = get_endpoint_disposition_port()
                if (await disposition_port.latest_approval(session, row) is not record
                        or (expected_approval_id is not None and
                            (expected_approval_id or (record.detail or {}).get("reviewed_scope")) and
                            record.approval_id != expected_approval_id)):
                    raise ApprovalDecisionConflictError("审批页面已过期，请重新加载当前轮次")
                manual = bool((record.detail or {}).get("manual_draft"))
                if manual and record.timeout_at and now >= record.timeout_at:
                    raise ApprovalDecisionConflictError("草案审批已过期")
                issue = (
                    await approval_evidence_issue(session, action, record)
                    if target_status is ActionStatus.APPROVED
                    else None
                )
                if issue:
                    expire_approval(record, issue, now)
                    await self._set_action_status(session, action, ActionStatus.SUPERSEDED)
                    row.writeback_block_reason = issue
                    await session.flush()
                    await self._sync_wm_records(session, row.event_id)
                    expired_issue = issue
                else:
                    if target_status is ActionStatus.APPROVED:
                        gate = evaluate_hard_gates(action, manifest=self._manifest)
                        if gate is not None:
                            raise InvalidStateTransitionError(
                                "approval blocked: capability or policy changed; "
                                "re-evaluate required",
                                current=action.status.value,
                                target=target_status.value,
                                details={
                                    "action_id": action_id,
                                    "rule_applied": gate.rule_applied,
                                    "reason": gate.reason,
                                },
                            )
                        if isinstance(record.detail, dict):
                            validate_approval_binding(action, record.detail)
                            frozen = record.detail.get("probe_action_sha256")
                            if frozen is not None and frozen != probe_action_digest(row):
                                raise InvalidStateTransitionError(
                                    "approval blocked: reviewed operation or target changed",
                                    current=action.status.value,
                                    target=target_status.value,
                                    details={"action_id": action_id},
                                )
                    record.operator = principal.subject
                    record.comment = comment
                    record.decided_at = now
                    record.decision_id = decision_id
                    _persist_idempotency_detail(
                        record,
                        operation=operation,
                        payload_hash=payload_hash,
                    )
                    if target_status is ActionStatus.APPROVED:
                        disposition_port = get_endpoint_disposition_port()
                        approval_freeze = disposition_port.approval_freeze
                        reviewed_scope = disposition_port.reviewed_scope
                        from app.core.probe_access import event_is_in_scope, probe_access_policy

                        evt_ref = await session.scalar(select(orm.SecurityEvent.creation_source_ref)
                            .where(orm.SecurityEvent.event_id == action.event_id))
                        scope = {}
                        source = action.disposition_source_ref
                        probe = isinstance(evt_ref, dict) and evt_ref.get("source_product") in PROBE_PRODUCTS
                        if probe or (source and source.source_product in PROBE_PRODUCTS):
                            did = (evt_ref or {}).get("connector_id")
                            policy = probe_access_policy()
                            if (not probe or not did or not source or not policy
                                    or not event_is_in_scope(evt_ref, policy, policy.grants_for(principal).respond)
                                    or not event_is_in_scope(row.disposition_source_ref, policy, {did})
                                    or (row.tool_name == "COLLECT_EVIDENCE" and not policy.can(principal, "evidence", did))
                                    or (record.timeout_at and now >= record.timeout_at)
                                    or record.detail.get("probe_action_sha256") != probe_action_digest(row)):
                                raise ApprovalDecisionConflictError("审批轮次、对象或权限已变化")
                            scope = await reviewed_scope(session, did, row.tool_name, row.parameters or {})
                            if (not all(scope.values()) or scope != record.detail.get("reviewed_scope")
                                    or (manual and any(record.detail["manual_draft"].get(k) != v
                                                       for k, v in scope.items()))):
                                raise ApprovalDecisionConflictError("设备目标或授权版本改变，请重新预览并审批")
                        freeze = approval_freeze(
                            approved_at_ms=int(now.timestamp() * 1000),
                            business_ttl_seconds=int(get_settings().approval_timeout_minutes) * 60,
                            **scope,
                        )
                        freeze["approval_id"] = record.approval_id
                        if probe and row.tool_name == "UPDATE_IOC_RULES":
                            freeze["ioc_baseline"] = (
                                await get_endpoint_disposition_port().freeze_ioc_baseline(session, did)
                            )
                        record.detail = {
                            **(record.detail or {}),
                            "probe_action_sha256": probe_action_digest(row),
                            "approval_freeze": freeze,
                        }
                    validate_action_status_transition(
                        action.action_category,
                        action.status,
                        target_status,
                        execution_phase=action.execution_phase,
                        action_level=action.action_level,
                        has_approval_evidence=True,
                    )
                    row.status = target_status.value
                    row.updated_at = now
                    await session.flush()
                    decided_action = _action_from_orm(row)
                    if manual and target_status is ActionStatus.APPROVED:
                        await self._enqueue_manual_draft(session, row, record, principal, now)

        if expired_issue:
            raise ApprovalDecisionConflictError(
                "证据或处置对象已变化，须重新预览",
                details={"action_id": action_id, "reason": expired_issue},
            )

        outcome = "approved" if target_status is ActionStatus.APPROVED else "rejected"
        await self._publish_approval_updated(
            decided_action,
            outcome,
            principal.subject,
            comment,
        )
        outcome_result = ApprovalOutcome(
            persisted_status=target_status,
            decision_id=decision_id,
        )
        if manual:
            # 独立人工操作不推进或恢复模型工作流。
            return outcome_result
        if decided_action.action_category is ActionCategory.ROLLBACK:
            return await self._finish_rollback_decision(
                decided_action,
                principal=principal,
                target_status=target_status,
                outcome=outcome_result,
            )
        resume_status = await self._maybe_advance_plan(
            decided_action.event_id,
            decided_action.plan_revision,
        )
        return ApprovalOutcome(
            resume_status=resume_status,
            resume_degraded=resume_status == "failed",
            persisted_status=target_status,
            decision_id=decision_id,
        )

    async def _finish_rollback_decision(
        self,
        action: Action,
        *,
        principal: Principal,
        target_status: ActionStatus,
        outcome: ApprovalOutcome,
    ) -> ApprovalOutcome:
        """Execute an approved rollback; rejected rollback keeps the Saga held."""
        if target_status is not ActionStatus.APPROVED:
            return outcome
        handler = self._rollback_approval_handler
        if handler is None:
            logger.error(
                "rollback approval handler missing action=%s event=%s",
                action.action_id,
                action.event_id,
            )
            return ApprovalOutcome(
                resume_status="failed",
                resume_degraded=True,
                persisted_status=outcome.persisted_status,
                decision_id=outcome.decision_id,
                idempotent_replay=outcome.idempotent_replay,
            )
        try:
            resume_status = await handler(action.action_id, principal.subject)
        except Exception:
            logger.exception(
                "approved rollback continuation failed action=%s event=%s",
                action.action_id,
                action.event_id,
            )
            resume_status = "failed"
        if resume_status == "deferred":
            await self._enqueue_approval_plan_resume(action.event_id)
        return ApprovalOutcome(
            resume_status=resume_status,
            resume_degraded=resume_status == "failed",
            persisted_status=outcome.persisted_status,
            decision_id=outcome.decision_id,
            idempotent_replay=outcome.idempotent_replay,
        )

    async def _resolve_idempotent_replay(
        self,
        session: AsyncSession,
        *,
        action_id: str,
        decision_id: str,
        operation: ApprovalOperation,
        payload_hash: str,
        action_row: orm.Action,
        expected_approval_id: str | None,
        principal: Principal,
    ) -> ApprovalOutcome | None:
        replay = await session.scalar(
            select(ApprovalRecordORM).where(
                ApprovalRecordORM.decision_id == decision_id,
                ApprovalRecordORM.decided_at.is_not(None),
            )
        )
        if replay is None:
            return None
        if replay.action_id != action_id:
            raise ApprovalDecisionConflictError(
                "decision_id already used",
                details={"decision_id": decision_id},
            )
        if (replay.detail or {}).get("expired_at"):
            raise ApprovalDecisionConflictError(
                "审批已失效，请重新预览",
                details={"action_id": action_id, "reason": replay.detail.get("expiry_reason")},
            )
        if (replay.detail or {}).get("reviewed_scope") is not None:
            latest_approval = get_endpoint_disposition_port().latest_approval
            from app.core.probe_access import probe_access_policy, probe_dispatch_allowed

            locator = action_row.disposition_source_ref or {}
            did = locator.get("connector_id")
            policy = probe_access_policy()
            if ((expected_approval_id is not None and replay.approval_id != expected_approval_id)
                    or not did or replay.operator != principal.subject or policy is None
                    or not policy.can(principal, "respond", did)
                    or await latest_approval(session, action_row) is not replay
                    or (operation == "approve" and not await probe_dispatch_allowed(
                        session, action_row.event_id, action_id, action_row.plan_revision, did, locator,
                        action_digest=probe_action_digest(action_row), approval_id=replay.approval_id))):
                raise ApprovalDecisionConflictError("审批轮次、操作人或授权已改变")
        stored = _idempotency_binding_from_record(
            replay,
            action_status=ActionStatus(action_row.status),
        )
        if stored.operation != operation or stored.payload_hash != payload_hash:
            raise ApprovalDecisionConflictError(
                "decision_id replay operation or payload mismatch",
                details={
                    "decision_id": decision_id,
                    "action_id": action_id,
                    "expected_operation": stored.operation,
                    "requested_operation": operation,
                },
            )
        decision_status = _decision_status_for_operation(stored.operation)
        return ApprovalOutcome(
            persisted_status=decision_status,
            decision_id=decision_id,
            idempotent_replay=True,
        )

    async def _persist_evaluation(
        self,
        action: Action,
        decision: ApprovalDecision,
        approval_cycle: int,
    ) -> None:
        async with self._session_factory() as session:
            async with session.begin():
                await lock_review_event(session, action.action_id)
                # ISSUE-079: persist impact_assessment via ImpactAssessmentService.
                if action.impact_assessment is not None and self._impact_assessment is not None:
                    await self._impact_assessment.persist_evaluation(session, action)

                await self._upsert_record(session, action, decision, approval_cycle)
                if decision.decision is ApprovalDecisionKind.AUTO_APPROVE:
                    await self._set_action_status(
                        session,
                        action,
                        ActionStatus.APPROVED,
                        has_approval_evidence=True,
                    )
                elif decision.decision is ApprovalDecisionKind.AUTO_REJECT:
                    await self._set_action_status(session, action, ActionStatus.REJECTED)
                else:
                    await self._set_action_status(session, action, ActionStatus.WAITING_APPROVAL)
        if decision.decision is ApprovalDecisionKind.REQUIRE_APPROVAL:
            await self._ensure_event_waiting_approval(action.event_id)
            await self._publish_approval_required(action, approval_cycle)

    async def _apply_evaluation(
        self,
        action: Action,
        decision: ApprovalDecision,
        *,
        advance_plan: bool = True,
    ) -> None:
        if advance_plan and decision.decision in {
            ApprovalDecisionKind.AUTO_APPROVE,
            ApprovalDecisionKind.AUTO_REJECT,
        }:
            await self._maybe_advance_plan(action.event_id, action.plan_revision)

    async def _upsert_record(
        self,
        session: AsyncSession,
        action: Action,
        decision: ApprovalDecision,
        approval_cycle: int,
    ) -> ApprovalRecordORM:
        existing = await self._load_record_row(session, action.action_id, approval_cycle)
        timeout_at = None
        if decision.decision is ApprovalDecisionKind.REQUIRE_APPROVAL:
            minutes = get_settings().approval_timeout_minutes
            timeout_at = datetime.now(UTC) + timedelta(minutes=minutes)

        detail = {
            "rule_applied": decision.rule_applied,
            "reason": decision.reason,
            **build_approval_binding_detail(action),
            "probe_action_sha256": probe_action_digest(action),
            "impact_assessment": (
                action.impact_assessment.model_dump(mode="json")
                if action.impact_assessment is not None
                else None
            ),
        }
        source = action.disposition_source_ref
        if source and source.source_product in PROBE_PRODUCTS:
            detail["reviewed_scope"] = await get_endpoint_disposition_port().reviewed_scope(
                session, source.connector_id, action.tool_name, action.parameters or {}
            )
        if (
            decision.decision is ApprovalDecisionKind.REQUIRE_APPROVAL
            and decision.rule_applied != "probe_manual_only"
            and source is not None
        ):
            event_row = await session.get(orm.SecurityEvent, action.event_id)
            if event_row is not None and (event_row.evidence_digest or event_row.primary_conflict):
                evidence = await _current_evidence(session, action)
                if evidence is None:
                    raise ApprovalDecisionConflictError(
                        "证据已变化，请重新调查",
                        details={"action_id": action.action_id},
                    )
                detail["approval_evidence"] = evidence
                detail["reason_sha256"] = _reason_digest(action)
        now = datetime.now(UTC)
        if existing is not None:
            existing.decision = decision.decision.value
            existing.detail = detail
            existing.timeout_at = timeout_at
            row = existing
        else:
            row = ApprovalRecordORM(
                approval_id=new_approval_id(),
                action_id=action.action_id,
                event_id=action.event_id,
                plan_revision=action.plan_revision,
                approval_cycle=approval_cycle,
                required_level=action.action_level.value,
                decision=decision.decision.value,
                operator=(
                    APPROVAL_ENGINE_OPERATOR
                    if decision.decision is not ApprovalDecisionKind.REQUIRE_APPROVAL
                    else None
                ),
                decided_at=(
                    now if decision.decision is not ApprovalDecisionKind.REQUIRE_APPROVAL else None
                ),
                detail=detail,
                requested_at=now,
                timeout_at=timeout_at,
            )
            session.add(row)
        await session.flush()
        await self._sync_wm_records(session, action.event_id)
        return row

    async def _set_action_status(
        self,
        session: AsyncSession,
        action: Action,
        target: ActionStatus,
        *,
        has_approval_evidence: bool = False,
    ) -> None:
        validate_action_status_transition(
            action.action_category,
            action.status,
            target,
            execution_phase=action.execution_phase,
            action_level=action.action_level,
            has_approval_evidence=has_approval_evidence or target is ActionStatus.APPROVED,
        )
        await session.execute(
            update(orm.Action)
            .where(orm.Action.action_id == action.action_id)
            .values(status=target.value, updated_at=datetime.now(UTC))
        )

    async def _ensure_event_waiting_approval(self, event_id: str) -> None:
        if self._state_machine is None:
            return
        status = await self._event_status(event_id)
        if status is None:
            return
        if status in {EventStatus.WAITING_APPROVAL, EventStatus.EXECUTING_RESPONSE}:
            return
        if status is EventStatus.PLANNING_RESPONSE:
            await self._state_machine.transition(
                event_id,
                EventStatus.WAITING_APPROVAL,
                operator=APPROVAL_ENGINE_OPERATOR,
                reason="approval_required",
            )

    async def _maybe_advance_plan(
        self,
        event_id: str,
        plan_revision: int,
    ) -> Literal["ok", "failed", "skipped", "deferred"] | None:
        if not await self.is_plan_fully_decided(event_id, plan_revision):
            return None
        actions = await self._load_plan_response_actions(event_id, plan_revision)
        approved = [a for a in actions if a.status is ActionStatus.APPROVED]
        rejected = [a for a in actions if a.status is ActionStatus.REJECTED]
        deferred = [a for a in actions if a.tool_name == TERMINAL_DISPOSITION_TOOL]
        deferred_approved = any(a.status is ActionStatus.APPROVED for a in deferred)
        deferred_rejected = any(a.status is ActionStatus.REJECTED for a in deferred)
        required = any(a.writeback_required for a in actions)

        target: EventStatus | None = None
        if approved and (not required or deferred_approved):
            target = EventStatus.EXECUTING_RESPONSE
        elif rejected and not approved:
            target = EventStatus.REPORTING
        elif required and deferred_rejected:
            target = EventStatus.REPORTING
        elif approved:
            target = EventStatus.REPORTING

        if target is not None and self._state_machine is not None:
            status = await self._event_status(event_id)
            if status in {EventStatus.WAITING_APPROVAL, EventStatus.PLANNING_RESPONSE}:
                try:
                    await self._state_machine.transition(
                        event_id,
                        target,
                        operator=APPROVAL_ENGINE_OPERATOR,
                        reason="plan_fully_decided",
                    )
                except Exception:
                    logger.warning(
                        "plan advance transition failed event=%s target=%s",
                        event_id,
                        target.value,
                        exc_info=True,
                    )
                    return "failed"

        if self._resume is not None:
            if is_in_investigation_graph(event_id=event_id):
                logger.debug(
                    "defer resume_investigation while graph active event=%s",
                    event_id,
                )
                await self._enqueue_approval_plan_resume(event_id)
                return "deferred"
            try:
                resume_result = await self._resume(event_id)
            except Exception as exc:
                from app.orchestration.graph_resume_observability import GraphResumeFailedError

                if isinstance(exc, GraphResumeFailedError):
                    logger.warning(
                        "resume_investigation hook failed event=%s error_type=%s",
                        event_id,
                        exc.error_type,
                    )
                    return "failed"
                logger.warning(
                    "resume_investigation hook failed event=%s",
                    event_id,
                    exc_info=True,
                )
                return "failed"
            if resume_result == "deferred":
                await self._enqueue_approval_plan_resume(event_id)
                return "deferred"
            if resume_result == "skipped":
                logger.warning(
                    "resume_investigation skipped after plan advance event=%s",
                    event_id,
                )
                return "failed"
            return "ok"
        logger.warning(
            "resume_investigation not injected; approval facts persisted event=%s",
            event_id,
        )
        return "skipped"

    async def _enqueue_approval_plan_resume(self, event_id: str) -> None:
        service = self._manual_resolution
        if service is None:
            logger.warning(
                "approval_plan_resume intent not injected; wake may be lost event=%s",
                event_id,
            )
            return
        enqueue = getattr(service, "enqueue_approval_plan_resume_intent", None)
        if enqueue is None:
            logger.warning(
                "approval_plan_resume enqueue missing on manual_resolution event=%s",
                event_id,
            )
            return
        try:
            record = await enqueue(event_id)
        except Exception:
            logger.warning(
                "failed to enqueue approval_plan_resume intent event=%s",
                event_id,
                exc_info=True,
            )
            return
        schedule = getattr(service, "schedule_dispatch", None)
        if schedule is None:
            return
        intent_id = getattr(record, "intent_id", None)
        try:
            schedule(
                event_id=event_id,
                intent_id=intent_id,
                trigger="approval_plan_resume",
            )
        except Exception:
            logger.warning(
                "failed to schedule approval_plan_resume dispatch event=%s",
                event_id,
                exc_info=True,
            )

    async def _event_status(self, event_id: str) -> EventStatus | None:
        async with self._session_factory() as session:
            raw = await session.scalar(
                select(orm.SecurityEvent.status).where(orm.SecurityEvent.event_id == event_id)
            )
            return EventStatus(raw) if raw else None

    async def _publish_approval_required(self, action: Action, approval_cycle: int) -> None:
        key = f"{action.action_id}:{approval_cycle}"
        if key in self._approval_required_published:
            return
        if self._event_bus is None:
            self._approval_required_published.add(key)
            return
        minutes = get_settings().approval_timeout_minutes
        deadline = datetime.now(UTC) + timedelta(minutes=minutes)
        payload = {
            "action_id": action.action_id,
            "action_name": action.action_name,
            "summary": action.reason or action.action_name,
            "target_count": 1 if action.target else 0,
            "deadline": deadline.isoformat(),
            "impact_assessment": (
                action.impact_assessment.model_dump(mode="json")
                if action.impact_assessment is not None
                else None
            ),
        }
        if await self._event_bus.publish_event(action.event_id, "approval_required", payload):
            self._approval_required_published.add(key)

    async def _publish_approval_updated(
        self,
        action: Action,
        decision: str,
        operator: str,
        comment: str | None,
    ) -> None:
        if self._event_bus is None:
            return
        await self._event_bus.publish_event(
            action.event_id,
            "approval_updated",
            {
                "action_id": action.action_id,
                "decision": decision,
                "approver": operator,
                "comment": comment or "",
            },
        )

    async def _sync_wm_records(self, session: AsyncSession, event_id: str) -> None:
        if self._context_store is None:
            return
        from app.services.context_service import append_context_journal_in_session

        rows = (
            await session.scalars(
                select(ApprovalRecordORM).where(ApprovalRecordORM.event_id == event_id)
            )
        ).all()
        payload = [_record_to_model(row).model_dump(mode="json") for row in rows]
        await append_context_journal_in_session(
            session,
            event_id,
            "approval_records",
            payload,
        )

    async def _load_record(self, action_id: str, approval_cycle: int) -> ApprovalRecordORM | None:
        async with self._session_factory() as session:
            return await self._load_record_row(session, action_id, approval_cycle)

    async def _load_pending_record_row(
        self,
        session: AsyncSession,
        action_id: str,
    ) -> ApprovalRecordORM | None:
        return cast(
            ApprovalRecordORM | None,
            await session.scalar(
                select(ApprovalRecordORM)
                .where(
                    ApprovalRecordORM.action_id == action_id,
                    ApprovalRecordORM.decided_at.is_(None),
                )
                .order_by(ApprovalRecordORM.approval_cycle.desc())
                .limit(1)
            ),
        )

    async def _load_record_row(
        self,
        session: AsyncSession,
        action_id: str,
        approval_cycle: int,
    ) -> ApprovalRecordORM | None:
        return cast(
            ApprovalRecordORM | None,
            await session.scalar(
                select(ApprovalRecordORM).where(
                    ApprovalRecordORM.action_id == action_id,
                    ApprovalRecordORM.approval_cycle == approval_cycle,
                )
            ),
        )

    async def _load_action_row(
        self,
        session: AsyncSession,
        action_id: str,
        *,
        for_update: bool = False,
    ) -> orm.Action | None:
        stmt = select(orm.Action).where(orm.Action.action_id == action_id)
        if for_update:
            stmt = stmt.with_for_update()
        return cast(orm.Action | None, await session.scalar(stmt))

    async def _load_plan_response_actions(
        self,
        event_id: str,
        plan_revision: int,
    ) -> list[Action]:
        async with self._session_factory() as session:
            rows = (
                await session.scalars(
                    select(orm.Action).where(
                        orm.Action.event_id == event_id,
                        orm.Action.plan_revision == plan_revision,
                        orm.Action.action_category == ActionCategory.RESPONSE.value,
                        orm.Action.superseded_by_revision.is_(None),
                        orm.Action.status != ActionStatus.SUPERSEDED.value,
                    )
                )
            ).all()
            return [_action_from_orm(row) for row in rows]

    async def _latest_revision(self, event_id: str) -> int:
        async with self._session_factory() as session:
            value = await session.scalar(
                select(orm.Action.plan_revision)
                .where(orm.Action.event_id == event_id)
                .order_by(orm.Action.plan_revision.desc())
                .limit(1)
            )
            return int(value or 0)


def _record_to_model(row: ApprovalRecordORM) -> ApprovalRecord:
    return ApprovalRecord(
        approval_id=row.approval_id,
        action_id=row.action_id,
        event_id=row.event_id,
        plan_revision=row.plan_revision,
        approval_cycle=row.approval_cycle,
        decision_id=row.decision_id,
        required_level=ActionLevel(row.required_level),
        decision=ApprovalDecisionKind(row.decision),
        operator=row.operator,
        comment=row.comment,
        detail=row.detail or {},
        requested_at=row.requested_at,
        decided_at=row.decided_at,
        timeout_at=row.timeout_at,
    )
