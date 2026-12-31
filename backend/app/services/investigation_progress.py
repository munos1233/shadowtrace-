"""按组织读回调查意图。只在账本上确定轮次、收件和终态。"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import Principal
from app.core.config import Settings, TaskMode
from app.db.models import InvestigationIntent as Intent
from app.db.models import SecurityEvent as Event
from app.models.enums import EventStatus, InvestigationIntentStatus
from app.models.investigation_intent import INTENT_KIND_HTTP_INVESTIGATE, TERMINAL_INTENT_STATUSES

TaskState = Literal["PENDING", "STARTED", "RETRY", "SUCCESS", "FAILURE", "SKIPPED", "UNKNOWN"]
_STATES: dict[InvestigationIntentStatus, TaskState] = {
    InvestigationIntentStatus.PENDING: "PENDING",
    InvestigationIntentStatus.CLAIMED: "PENDING",
    InvestigationIntentStatus.ENQUEUED: "PENDING",
    InvestigationIntentStatus.STARTED: "STARTED",
    InvestigationIntentStatus.RETRY: "RETRY",
    InvestigationIntentStatus.TERMINAL: "SUCCESS",
    InvestigationIntentStatus.DEAD: "FAILURE",
    InvestigationIntentStatus.SKIPPED: "SKIPPED",
}


class TaskResponse(BaseModel):
    """state 是调查任务的执行进度，event_status 单独反映事件的业务状态。"""

    event_id: str
    intent_id: str
    revision: int = Field(ge=1)
    task_id: str
    task_mode: TaskMode | None = Field(description="受理时冻结的运行模式，历史未记录时为 null")
    state: TaskState
    intent_status: InvestigationIntentStatus
    event_status: EventStatus


def tenant_required(settings: Settings) -> bool:
    return settings.is_production() or settings.source_mode.strip().lower() in {
        "adapter",
        "trusted_audit",
    }


def may_read_event(principal: Principal, settings: Settings, tenant: object) -> bool:
    if not principal.has_read_access():
        return False
    if principal.tenant_id:
        return tenant == principal.tenant_id
    return not tenant_required(settings)


async def read_progress(
    session: AsyncSession,
    principal: Principal,
    settings: Settings,
    *,
    task_id: str | None = None,
    intent_id: str | None = None,
    active_http_event: str | None = None,
) -> TaskResponse | None:
    """单次索引查询。按任务号只取当前轮，按意图号可继续跟踪重试后的新轮次。"""
    from app.services.investigation_intent_service import deterministic_investigation_task_id

    if sum(key is not None for key in (task_id, intent_id, active_http_event)) != 1:
        raise ValueError("调查进度需要一个定位键")
    if not principal.has_read_access() or (not principal.tenant_id and tenant_required(settings)):
        return None
    tenant = Event.creation_source_ref["source_tenant_id"].astext
    stmt = (
        select(
            Intent.event_id,
            Intent.intent_id,
            Intent.revision,
            Intent.broker_task_id,
            Intent.task_mode,
            Intent.status,
            Event.status.label("event_status"),
        )
        .join(Event, Event.event_id == Intent.event_id)
        .where(Intent.requested_tenant_id.is_(None) | (Intent.requested_tenant_id == tenant))
    )
    if principal.tenant_id:
        stmt = stmt.where(tenant == principal.tenant_id)
    if task_id is not None:
        stmt = stmt.where(Intent.broker_task_id == task_id)
    elif intent_id is not None:
        stmt = stmt.where(Intent.intent_id == intent_id)
    else:
        stmt = stmt.where(
            Intent.event_id == active_http_event,
            Intent.intent_kind == INTENT_KIND_HTTP_INVESTIGATE,
            Intent.status.not_in(tuple(TERMINAL_INTENT_STATUSES)),
        ).order_by(Intent.updated_at.desc(), Intent.intent_id.desc())
    row = (await session.execute(stmt.limit(1))).one_or_none()
    if row is None or row.revision < 1:
        return None
    expected = deterministic_investigation_task_id(row.intent_id, row.revision)
    if row.broker_task_id is not None and row.broker_task_id != expected:
        return None
    status = InvestigationIntentStatus(row.status)
    return TaskResponse(
        event_id=row.event_id,
        intent_id=row.intent_id,
        revision=row.revision,
        task_id=expected,
        task_mode=row.task_mode,
        state=_STATES[status],
        intent_status=status,
        event_status=row.event_status,
    )
