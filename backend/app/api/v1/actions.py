"""Action approval / adjudication endpoints."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query, Response
from pydantic import BaseModel
from sqlalchemy import and_, func, select, true, tuple_

from app.api.v1 import autonomy
from app.api.v1 import schemas as s
from app.api.v1.deps import (
    ActionExecutionDep,
    ApprovalEngineDep,
    RollbackServiceDep,
    _get_session_factory,
)
from app.core.auth import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_APPROVER,
    ROLE_DISPOSITION_OPERATOR,
    Principal,
    ReadPrincipal,
    require_roles,
)
from app.core.config import Settings, get_settings
from app.core.errors import InternalError, ShadowTraceError, ValidationError
from app.db import models as orm
from app.models.enums import ActionStatus
from app.models.rollback_result import RollbackResult
from app.services.action_mapper import action_from_orm
from app.services.approval_engine import ApprovalOutcome, approval_status_label
from app.services.business_scope import action_filter, event_filter, scope_for, source_filter
from app.services.effect_review import waiting_for_effect

router = APIRouter(tags=["actions"])

_DECISION_STATUSES = frozenset({ActionStatus.APPROVED, ActionStatus.REJECTED})


class PendingApproval(s.ListedAction):
    deadline: datetime | None
    revision_decided: int
    revision_total: int


class PendingApprovalPage(s.PageMeta):
    items: list[PendingApproval]


class EffectReviewItem(BaseModel):
    action_id: str
    event_id: str
    job_id: str
    tool_name: str
    target_type: str | None
    target: str | None
    accepted_at: datetime
    review_since: datetime
    status: str
    effect_verification_status: str | None
    writeback_status: str | None


class EffectReviewPage(s.PageMeta):
    items: list[EffectReviewItem]


@router.get("/actions/effect-review", response_model=EffectReviewPage)
async def list_effect_reviews(
    principal: ReadPrincipal,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    page: Annotated[int, Query(ge=1, le=2_147_483_647)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 20,
    event_id: Annotated[str | None, Query(min_length=1)] = None,
) -> EffectReviewPage:
    """按当前受理记录列出已超期的独立效果读回，不提供重发入口。"""
    response.headers["Cache-Control"] = "private, no-store"
    scope = scope_for(principal, settings)
    action, job, box = orm.Action, orm.ActionExecutionJob, orm.DispositionOutbox
    query = (
        select(
            action.action_id,
            action.event_id,
            job.job_id,
            action.tool_name,
            action.target_type,
            action.target,
            func.coalesce(box.delivered_at, box.created_at).label("accepted_at"),
            job.updated_at.label("review_since"),
            action.status,
            action.effect_verification_status,
            action.writeback_status,
        )
        .select_from(action)
        .join(job, job.job_id == action.execution_job_id)
        .join(box, box.action_id == action.action_id)
        .join(orm.SecurityEvent, orm.SecurityEvent.event_id == action.event_id)
        .join(orm.SourceObject, orm.SourceObject.source_record_id == box.source_record_id)
        .where(
            waiting_for_effect(),
            event_filter(scope),
            action_filter(scope),
            source_filter(scope),
        )
    )
    if scope is not None:
        query = query.where(action.disposition_source_ref["source_tenant_id"].astext == scope[0])
    if event_id is not None:
        query = query.where(action.event_id == event_id)
    pending = query.cte("pending_effect_reviews")
    count = select(func.count().label("total")).select_from(pending).subquery()
    batch = (
        select(pending)
        .order_by(pending.c.review_since, pending.c.action_id)
        .offset((page - 1) * page_size)
        .limit(page_size)
        .subquery()
    )
    stmt = (
        select(count.c.total, batch)
        .select_from(count)
        .outerjoin(batch, true())
        .order_by(batch.c.review_since, batch.c.action_id)
    )
    async with _get_session_factory()() as session:
        rows = (await session.execute(stmt)).all()
    items = [
        EffectReviewItem(
            action_id=action_id,
            event_id=evt_id,
            job_id=job_id,
            tool_name=tool_name,
            target_type=target_type,
            target=target,
            accepted_at=accepted_at,
            review_since=review_since,
            status=status,
            effect_verification_status=effect_verification_status,
            writeback_status=writeback_status,
        )
        for (
            _total,
            action_id,
            evt_id,
            job_id,
            tool_name,
            target_type,
            target,
            accepted_at,
            review_since,
            status,
            effect_verification_status,
            writeback_status,
        ) in rows
        if action_id is not None
    ]
    return EffectReviewPage(
        page=page,
        page_size=page_size,
        total=rows[0][0] if rows else 0,
        items=items,
    )


@router.get("/approvals/pending", response_model=PendingApprovalPage)
async def list_pending_approvals(
    principal: ReadPrincipal,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    page: Annotated[int, Query(ge=1, le=2_147_483_647)] = 1,
    page_size: Annotated[int, Query(ge=1, le=200)] = 20,
    event_id: Annotated[str | None, Query(min_length=1)] = None,
) -> PendingApprovalPage:
    """Count and page authorized waiting actions in the same database snapshot."""
    response.headers["Cache-Control"] = "private, no-store"
    scope = scope_for(principal, settings)
    visible_action = action_filter(scope)

    action, record = orm.Action, orm.ApprovalRecordORM
    waiting = ActionStatus.WAITING_APPROVAL.value
    query = (
        select(action.action_id, action.event_id, action.plan_revision, action.updated_at)
        .join(orm.SecurityEvent, orm.SecurityEvent.event_id == action.event_id)
        .where(action.status == waiting, event_filter(scope), visible_action)
    )
    if event_id is not None:
        query = query.where(action.event_id == event_id)
    pending = query.cte("pending")
    count = select(func.count().label("total")).select_from(pending).subquery()
    batch = (
        select(pending)
        .order_by(pending.c.updated_at, pending.c.action_id)
        .offset((page - 1) * page_size)
        .limit(page_size)
        .cte("batch")
    )

    # Count all approval actions in each visible revision, including other pages.
    progress = (
        select(
            action.event_id,
            action.plan_revision,
            func.count().filter(action.status != waiting).label("decided"),
            func.count().label("total"),
        )
        .where(
            tuple_(action.event_id, action.plan_revision).in_(
                select(batch.c.event_id, batch.c.plan_revision)
            ),
            action.status.in_([waiting, *(status.value for status in _DECISION_STATUSES)]),
            visible_action,
        )
        .group_by(action.event_id, action.plan_revision)
        .subquery()
    )
    # Rank before checking decided_at: never fall back to an older open cycle.
    cycles = (
        select(
            record.action_id,
            record.approval_id,
            record.timeout_at,
            record.decided_at,
            func.row_number()
            .over(partition_by=record.action_id, order_by=record.approval_cycle.desc())
            .label("position"),
        )
        .join(
            batch,
            and_(
                record.action_id == batch.c.action_id,
                record.event_id == batch.c.event_id,
                record.plan_revision == batch.c.plan_revision,
            ),
        )
        .subquery()
    )
    # Anchor on the count so an out-of-range page still returns the real total.
    stmt = (
        select(
            count.c.total,
            action,
            cycles.c.approval_id,
            cycles.c.timeout_at,
            progress.c.decided,
            progress.c.total,
        )
        .select_from(count)
        .outerjoin(batch, true())
        .outerjoin(action, action.action_id == batch.c.action_id)
        .outerjoin(
            progress,
            and_(
                progress.c.event_id == batch.c.event_id,
                progress.c.plan_revision == batch.c.plan_revision,
            ),
        )
        .outerjoin(
            cycles,
            and_(
                cycles.c.action_id == batch.c.action_id,
                cycles.c.position == 1,
                cycles.c.decided_at.is_(None),
            ),
        )
        .order_by(batch.c.updated_at, batch.c.action_id)
    )
    async with _get_session_factory()() as session:
        rows = (await session.execute(stmt)).all()
    return PendingApprovalPage(
        page=page,
        page_size=page_size,
        total=rows[0][0],
        items=[
            PendingApproval(
                **action_from_orm(row).model_dump(),
                approval_id=approval_id,
                deadline=deadline,
                revision_decided=decided,
                revision_total=total,
            )
            for _, row, approval_id, deadline, decided, total in rows
            if row is not None
        ],
    )


def _project_decision_status(outcome: ApprovalOutcome, *, action_id: str) -> str:
    """Project API status from engine persisted decision only (ISSUE-281)."""
    status = outcome.persisted_status
    if status is None or status not in _DECISION_STATUSES:
        raise InternalError(
            "approval outcome missing persisted decision status",
            details={
                "action_id": action_id,
                "persisted_status": None if status is None else status.value,
            },
        )
    return approval_status_label(status)


@router.post("/actions/{action_id}/approve", response_model=s.ActionOperationResponse)
async def approve_action(
    action_id: str,
    body: s.ActionApproveRequest,
    principal: Annotated[Principal, require_roles(ROLE_APPROVER)],
    engine: ApprovalEngineDep,
) -> s.ActionOperationResponse:
    outcome = await engine.approve(
        action_id,
        principal,
        body.comment,
        body.decision_id,
        expected_approval_id=body.approval_id or "",
    )
    await engine.scan_timeouts()
    status = _project_decision_status(outcome, action_id=action_id)
    return s.ActionOperationResponse(
        action_id=action_id,
        status=status,
        decision_id=outcome.decision_id or body.decision_id,
        message=status,
        resume_status=outcome.resume_status,
        degraded=outcome.resume_degraded if outcome.resume_degraded else None,
    )


@router.post("/actions/{action_id}/reject", response_model=s.ActionOperationResponse)
async def reject_action(
    action_id: str,
    body: s.ActionRejectRequest,
    principal: Annotated[Principal, require_roles(ROLE_APPROVER)],
    engine: ApprovalEngineDep,
) -> s.ActionOperationResponse:
    outcome = await engine.reject(
        action_id,
        principal,
        body.comment,
        body.decision_id,
        expected_approval_id=body.approval_id or "",
    )
    await engine.scan_timeouts()
    status = _project_decision_status(outcome, action_id=action_id)
    return s.ActionOperationResponse(
        action_id=action_id,
        status=status,
        decision_id=outcome.decision_id or body.decision_id,
        message=status,
        resume_status=outcome.resume_status,
        degraded=outcome.resume_degraded if outcome.resume_degraded else None,
    )


@router.post("/actions/{action_id}/resolve-unknown", response_model=s.ActionOperationResponse)
async def resolve_unknown_action(
    action_id: str,
    body: s.ResolveUnknownRequest,
    principal: Annotated[Principal, require_roles(ROLE_ADMIN)],
    execution: ActionExecutionDep,
) -> s.ActionOperationResponse:
    action = await execution.resolve_unknown(
        action_id,
        body.resolution,
        principal=principal.subject,
        comment=body.comment,
        evidence_ref=body.evidence_ref,
        operation_id=body.operation_id,
    )
    return s.ActionOperationResponse(
        action_id=action_id,
        status=action.status.value,
        message="resolved",
    )


@router.post("/events/{event_id}/action-drafts", response_model=s.ActionDraftResponse)
async def create_action_draft(
    event_id: str,
    body: s.ActionDraftRequest,
    principal: Annotated[
        Principal,
        require_roles(ROLE_ANALYST, ROLE_APPROVER, ROLE_DISPOSITION_OPERATOR, ROLE_ADMIN),
    ],
    engine: ApprovalEngineDep,
) -> s.ActionDraftResponse:
    """P0-02：受权分析员从事件创建操作草案，冻结目标与摘要后送入既有审批/outbox。"""
    from app.core.probe_access import probe_access_policy
    from app.db.session import get_session_factory
    from app.services.action_draft_service import (
        ActionDraftService,
        DraftRejectedError,
        DraftValidationError,
    )

    service = ActionDraftService(get_session_factory(), engine)
    try:
        result = await service.create_draft(
            event_id=event_id,
            device_id=body.device_id,
            operation_code=body.operation_code,
            target_type=body.target_type,
            target=body.target,
            parameters=body.parameters,
            principal=principal,
            access_policy=probe_access_policy(),
            reason=body.reason,
            preview_only=body.preview_only,
            preview_hash=body.preview_hash,
            request_id=body.request_id,
        )
    except DraftRejectedError as exc:
        err = ShadowTraceError(
            "action draft rejected", error_code="draft_rejected", details={"reason": exc.reason}
        )
        err.status_code = 409
        raise err from exc
    except DraftValidationError as exc:
        raise ValidationError(
            "action draft parameters invalid", details={"reason": str(exc)}
        ) from exc
    return s.ActionDraftResponse(
        action_id=result["action_id"],
        preview=s.ActionDraftPreview(**result["preview"]),
        idempotent=result["idempotent"],
    )


@router.post("/actions/{action_id}/rollback")
async def rollback_action(
    action_id: str, body: autonomy.Reason, principal: autonomy.Operator, service: RollbackServiceDep
) -> RollbackResult:
    await autonomy.scope(principal, action_id=action_id)
    result: RollbackResult = await service.rollback_action(
        action_id, principal.subject, body.reason, probe=True
    )
    return result


@router.get("/fleet/circuit-breaker")
async def circuit_state(principal: autonomy.Admin) -> dict[str, Any]:
    return await autonomy.breaker(principal)


@router.post("/fleet/circuit-breaker/reset")
async def circuit_reset(body: autonomy.Reason, principal: autonomy.Admin) -> dict[str, Any]:
    return await autonomy.breaker(principal, body)
