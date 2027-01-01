"""Platform statistics endpoint (ISSUE-085 SOC dashboard).

Aggregates event distributions and three orthogonal disposition rates:
action execution success, effect verification, and required writeback
confirmation. Never exposes a single folded ``action_success_rate``.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, Response
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1 import schemas as s
from app.api.v1.dashboard_scope import mark_scope
from app.core.auth import ReadPrincipal
from app.core.config import Settings, get_settings
from app.core.errors import DependencyUnavailableError
from app.db import models as orm
from app.models.enums import (
    ActionCategory,
    ActionExecutionPhase,
    ActionStatus,
    EventStatus,
    WritebackStatus,
)
from app.services.business_scope import Scope, action_filter, event_filter, scope_for

logger = logging.getLogger(__name__)

router = APIRouter(tags=["stats"])

# Terminal execution outcomes that can be scored as success/failure.
_JUDGEABLE_ACTION_STATUSES = (
    ActionStatus.SUCCESS.value,
    ActionStatus.FAILED.value,
    ActionStatus.PARTIAL_SUCCESS.value,
)

# Effect verification numerator status.
# Denominator = executed *entity-effect* actions that still need / needed
# verification (SUCCESS | PARTIAL_SUCCESS), including rows whose effect stamp
# is still null so incomplete Verify does not inflate the rate to 100%.
# Matches VerifyAgent phase-1: SYSTEM / VERIFICATION are self-verifying and
# POST_VERIFY disposition is a writeback KPI, not an entity-effect stamp.
_EFFECT_VERIFIED_STATUSES = ("verified", "readback_verified")
_EFFECT_NEED_VERIFICATION_STATUSES = (
    ActionStatus.SUCCESS.value,
    ActionStatus.PARTIAL_SUCCESS.value,
)
_EFFECT_ENTITY_CATEGORIES = (
    ActionCategory.RESPONSE.value,
    ActionCategory.ROLLBACK.value,
)
_EFFECT_ENTITY_PHASE = ActionExecutionPhase.IMMEDIATE.value


def _try_get_session_factory() -> async_sessionmaker[AsyncSession] | None:
    """Return the session factory, or None if DB wiring is unavailable."""
    try:
        from app.api.v1.deps import _get_session_factory

        return _get_session_factory()
    except (ImportError, ModuleNotFoundError, RuntimeError, ValueError, TypeError, OSError):
        logger.warning("Stats session factory unavailable", exc_info=True)
        return None


def _rate(numerator: int, denominator: int) -> s.RateStat:
    if denominator <= 0:
        return s.RateStat(rate=None, numerator=numerator, denominator=0)
    return s.RateStat(
        rate=round(numerator / denominator, 6),
        numerator=numerator,
        denominator=denominator,
    )


async def _aggregate_stats(session: AsyncSession, *, scope: Scope = None) -> s.StatsResponse:
    """Run aggregation queries (event dims + action rates + hourly trend)."""
    now = datetime.now(UTC)
    window_start = now - timedelta(hours=24)

    # 范围先于分组、分页和比率计算。所有事件指标共享同一条授权条件。
    visible = event_filter(scope)
    event = orm.SecurityEvent
    closed = event.status == EventStatus.CLOSED.value
    event_rows = (
        await session.execute(
            select(
                orm.SecurityEvent.status,
                orm.SecurityEvent.severity,
                orm.SecurityEvent.event_type,
                func.count().label("cnt"),
                func.count().filter(event.external_unsynced.is_(True)).label("unsynced"),
                func.count(event.closed_at).filter(closed).label("timed"),
                func.sum(func.extract("epoch", event.closed_at - event.created_at))
                .filter(closed)
                .label("seconds"),
            )
            .where(visible)
            .group_by(
                orm.SecurityEvent.status,
                orm.SecurityEvent.severity,
                orm.SecurityEvent.event_type,
            )
        )
    ).all()

    by_status: dict[str, int] = {}
    by_severity: dict[str, int] = {}
    by_event_type: dict[str, int] = {}
    total_events = 0
    external_unsynced_events = 0
    timed_events = 0
    total_seconds = 0.0
    for status, severity, event_type, cnt, unsynced, timed, seconds in event_rows:
        external_unsynced_events += int(unsynced)
        timed_events += int(timed)
        total_seconds += float(seconds or 0)
        n = int(cnt)
        total_events += n
        by_status[status] = by_status.get(status, 0) + n
        by_severity[severity] = by_severity.get(severity, 0) + n
        by_event_type[event_type] = by_event_type.get(event_type, 0) + n

    closed_events = by_status.get(EventStatus.CLOSED.value, 0)
    open_events = total_events - closed_events

    # 只对有结束时间的已结事件取平均，不能对不同大小的分组平均数再取平均。
    avg_investigation_seconds = total_seconds / timed_events if timed_events else None

    # 待处理数量与三项比率共享授权后的动作集合，避免跨租户或跨设备动作计入。
    applicable = (
        orm.Action.writeback_required.is_(True),
        orm.Action.writeback_applicable.is_(True),
    )
    needs_verification = (
        orm.Action.status.in_(_EFFECT_NEED_VERIFICATION_STATUSES),
        orm.Action.action_category.in_(_EFFECT_ENTITY_CATEGORIES),
        orm.Action.execution_phase == _EFFECT_ENTITY_PHASE,
    )
    rate_row = (
        await session.execute(
            select(
                func.count()
                .filter(orm.Action.status == ActionStatus.WAITING_APPROVAL.value)
                .label("pending_approvals"),
                func.count()
                .filter(
                    *applicable,
                    orm.Action.writeback_status.in_(
                        (
                            WritebackStatus.PENDING.value,
                            WritebackStatus.SENDING.value,
                            WritebackStatus.ACCEPTED.value,
                        )
                    ),
                )
                .label("pending_writebacks"),
                func.count()
                .filter(orm.Action.status == ActionStatus.SUCCESS.value)
                .label("action_success_num"),
                func.count()
                .filter(orm.Action.status.in_(_JUDGEABLE_ACTION_STATUSES))
                .label("action_success_den"),
                func.count()
                .filter(
                    *needs_verification,
                    orm.Action.effect_verification_status.in_(_EFFECT_VERIFIED_STATUSES),
                )
                .label("effect_num"),
                func.count().filter(*needs_verification).label("effect_den"),
                # Closed-loop writeback KPI: only applicable required actions
                # (§4.5) — REJECTED / never-approved SUPERSEDED stay out.
                func.count()
                .filter(
                    *applicable,
                    orm.Action.writeback_status == WritebackStatus.CONFIRMED.value,
                )
                .label("wb_num"),
                func.count().filter(*applicable).label("wb_den"),
            )
            .select_from(orm.Action)
            .join(event, event.event_id == orm.Action.event_id)
            .where(visible, action_filter(scope))
        )
    ).one()

    action_execution_success_rate = _rate(
        int(rate_row.action_success_num or 0),
        int(rate_row.action_success_den or 0),
    )
    effect_verification_rate = _rate(
        int(rate_row.effect_num or 0),
        int(rate_row.effect_den or 0),
    )
    writeback_confirmation_rate = _rate(
        int(rate_row.wb_num or 0),
        int(rate_row.wb_den or 0),
    )

    # --- Hourly event counts for last 24h (trend chart) --------------------
    hour_bucket = func.date_trunc("hour", event.created_at, "UTC")
    hourly_rows = (
        await session.execute(
            select(hour_bucket.label("hour"), func.count().label("cnt"))
            .where(visible, event.created_at.between(window_start, now))
            .group_by(hour_bucket)
            .order_by(hour_bucket)
        )
    ).all()
    counts_by_hour: dict[datetime, int] = {}
    for hour, cnt in hourly_rows:
        if hour is None:
            continue
        key = hour if hour.tzinfo is not None else hour.replace(tzinfo=UTC)
        counts_by_hour[key] = int(cnt)

    # Fill every hour in the window so the chart has a continuous series.
    events_last_24h: list[s.HourlyEventCount] = []
    # Align to hour boundaries.
    cursor = window_start.replace(minute=0, second=0, microsecond=0)
    end_hour = now.replace(minute=0, second=0, microsecond=0)
    while cursor <= end_hour:
        events_last_24h.append(
            s.HourlyEventCount(
                hour=cursor.isoformat().replace("+00:00", "Z"),
                count=counts_by_hour.get(cursor, 0),
            )
        )
        cursor += timedelta(hours=1)

    return s.StatsResponse(
        total_events=total_events,
        by_status=by_status,
        by_severity=by_severity,
        by_event_type=by_event_type,
        action_execution_success_rate=action_execution_success_rate,
        effect_verification_rate=effect_verification_rate,
        writeback_confirmation_rate=writeback_confirmation_rate,
        avg_investigation_seconds=avg_investigation_seconds,
        events_last_24h=events_last_24h,
        open_events=open_events,
        closed_events=closed_events,
        pending_approvals=rate_row.pending_approvals,
        pending_writebacks=rate_row.pending_writebacks,
        external_unsynced_events=external_unsynced_events,
    )


@router.get("/stats", response_model=s.StatsResponse)
async def get_stats(
    principal: ReadPrincipal,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
) -> s.StatsResponse:
    """Return SOC dashboard aggregations (ISSUE-085)."""
    scope = scope_for(principal, settings)
    mark_scope(response, principal, scope)
    sf = _try_get_session_factory()
    if sf is None:
        raise DependencyUnavailableError(
            "stats database session factory unavailable",
            details={"endpoint": "/api/v1/stats"},
        )
    try:
        async with sf() as session, session.begin():
            # 三次聚合使用同一个只读快照。并发接入或更正不能令单次响应自相矛盾。
            await session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
            return await _aggregate_stats(session, scope=scope)
    except DependencyUnavailableError:
        raise
    except (SQLAlchemyError, OSError, TimeoutError, RuntimeError) as exc:
        logger.warning("Stats aggregation failed: %s", exc, exc_info=True)
        raise DependencyUnavailableError(
            "stats aggregation failed",
            details={"endpoint": "/api/v1/stats"},
        ) from exc
