"""实体命令已受理但效果仍未知时的持久复核状态。"""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import ColumnElement, and_, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import models as orm
from app.models.enums import (
    ActionCategory,
    ActionStatus,
    DispositionIntentKind,
    ExecutionJobStatus,
    ExecutionOwner,
    OutboxDeliveryStatus,
    WritebackStatus,
)
from app.models.workflow import validate_action_status_transition, validate_job_status_transition

EFFECT_TIMEOUT = "effect_readback_timeout"


def waiting_for_effect() -> ColumnElement[bool]:
    """只恢复已经有受理屏障、且因本地等待超期进入未知的任务。"""
    return and_(
        orm.Action.status == ActionStatus.UNKNOWN.value,
        orm.Action.execution_owner == ExecutionOwner.XDR_MANAGED.value,
        orm.ActionExecutionJob.status == ExecutionJobStatus.UNKNOWN.value,
        orm.ActionExecutionJob.provider_code == EFFECT_TIMEOUT,
        orm.ActionExecutionJob.job_id == orm.Action.execution_job_id,
        orm.ActionExecutionJob.action_id == orm.Action.action_id,
        orm.ActionExecutionJob.event_id == orm.Action.event_id,
        orm.DispositionOutbox.action_id == orm.Action.action_id,
        orm.DispositionOutbox.event_id == orm.Action.event_id,
        orm.DispositionOutbox.intent_kind == DispositionIntentKind.ENTITY_ACTION_SUBMIT.value,
        orm.DispositionOutbox.delivery_status == OutboxDeliveryStatus.DELIVERED.value,
        orm.DispositionOutbox.latest_writeback_status == WritebackStatus.ACCEPTED.value,
        orm.DispositionOutbox.superseded_by_disposition_id.is_(None),
    )


async def mark_overdue(
    session: AsyncSession,
    outbox_id: str,
    action_id: str,
    job_id: str,
    *,
    now: datetime,
    timeout: timedelta,
) -> None:
    # 与完成路径保持作业、动作、发件箱的锁顺序。不可使用每轮都更新的 updated_at 计时。
    job = await session.get(orm.ActionExecutionJob, job_id, with_for_update=True)
    action = await session.get(orm.Action, action_id, with_for_update=True)
    outbox = await session.get(orm.DispositionOutbox, outbox_id, with_for_update=True)
    if (
        job is None
        or action is None
        or outbox is None
        or job.job_id != action.execution_job_id
        or job.action_id != action.action_id
        or action.action_id != outbox.action_id
        or not job.event_id == action.event_id == outbox.event_id
        or action.execution_owner != ExecutionOwner.XDR_MANAGED.value
        or action.status != ActionStatus.EXECUTING.value
        or job.status not in {ExecutionJobStatus.RUNNING.value, ExecutionJobStatus.QUEUED.value}
        or outbox.intent_kind != DispositionIntentKind.ENTITY_ACTION_SUBMIT.value
        or outbox.delivery_status != OutboxDeliveryStatus.DELIVERED.value
        or outbox.latest_writeback_status != WritebackStatus.ACCEPTED.value
        or outbox.superseded_by_disposition_id is not None
        or (outbox.delivered_at or outbox.created_at) + timeout > now
    ):
        return
    validate_action_status_transition(
        ActionCategory(action.action_category), ActionStatus.EXECUTING, ActionStatus.UNKNOWN
    )
    if job.status == ExecutionJobStatus.QUEUED.value:
        # 历史上供应商给出任务号时可能保留 queued，受理已确认其进入执行期。
        validate_job_status_transition(ExecutionJobStatus.QUEUED, ExecutionJobStatus.RUNNING)
    validate_job_status_transition(ExecutionJobStatus.RUNNING, ExecutionJobStatus.UNKNOWN)
    # 超期本身没有完成证据，不占用目标结果的唯一槽位。人工可以复核，后台仍仅查单。
    action.status = ActionStatus.UNKNOWN.value
    action.effect_verification_status = "unverifiable"
    action.updated_at = now
    job.status = ExecutionJobStatus.UNKNOWN.value
    job.claimed_by = None
    job.lease_expires_at = None
    job.updated_at = now
    job.provider_code = EFFECT_TIMEOUT
    job.provider_message = "实体命令已受理，等待独立效果读回超期"
    session.add(
        orm.EventAuditLog(
            event_id=action.event_id,
            from_status=ActionStatus.EXECUTING.value,
            to_status=ActionStatus.UNKNOWN.value,
            operator="DispositionSyncService",
            reason=f"{EFFECT_TIMEOUT}:{action.action_id}:{job.job_id}",
        )
    )


async def listed_acceptance(
    session: AsyncSession, event_id: str, action_ids: list[str]
) -> dict[tuple[str, str, str], tuple[datetime, datetime | None]]:
    """以单页动作 ID 批量补充本地受理时间与超期标记。"""
    action, job, box = orm.Action, orm.ActionExecutionJob, orm.DispositionOutbox
    rows = await session.execute(
        select(
            action.action_id,
            job.job_id,
            action.status,
            func.coalesce(box.delivered_at, box.created_at),
            waiting_for_effect(),
            job.updated_at,
        )
        .select_from(action)
        .join(job, job.job_id == action.execution_job_id)
        .join(box, box.action_id == action.action_id)
        .where(
            action.event_id == event_id,
            action.action_id.in_(action_ids),
            job.action_id == action.action_id,
            job.event_id == event_id,
            box.event_id == event_id,
            box.intent_kind == DispositionIntentKind.ENTITY_ACTION_SUBMIT.value,
            box.delivery_status == OutboxDeliveryStatus.DELIVERED.value,
            box.latest_writeback_status == WritebackStatus.ACCEPTED.value,
            box.superseded_by_disposition_id.is_(None),
            job.raw_result["writeback_id"].astext == box.writeback_id,
        )
    )
    return {
        (action_id, job_id, status): (accepted, updated if review else None)
        for action_id, job_id, status, accepted, review, updated in rows
    }
