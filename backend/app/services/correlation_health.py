"""只在授权运维请求时统计队列。无输入、定时等待和处理故障分别显示。"""

from datetime import datetime
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import models as m


async def snapshot(
    db: AsyncSession, tenant: str | None, *, connected: bool | None = None
) -> dict[str, Any]:
    if not tenant:
        return {"status": "unscoped"}
    if not db.in_transaction():
        await db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
    now = (await db.execute(select(func.now()))).scalar_one()

    def age(stamp: datetime | None) -> int | None:
        return max(0, int((now - stamp).total_seconds() * 1000)) if stamp else None

    async def latest(table: Any, column: Any) -> datetime | None:
        return await db.scalar(select(func.max(column)).where(table.source_tenant_id == tenant))

    entry, fail, retry = m.CorrelationEntry, m.BehaviorObservationProjectionFailure, m.ShadowRetry
    ready = entry.ready_at <= now
    waiting = entry.ready_at > now
    later = waiting & (entry.attempts == 0)
    queue = (
        (
            await db.execute(
                select(
                    func.count().label("pending"),
                    func.count().filter(ready).label("ready"),
                    func.count().filter(later).label("scheduled"),
                    func.count().filter(waiting & (entry.attempts > 0)).label("backoff"),
                    func.count().filter(entry.attempts > 0).label("retrying"),
                    func.count().filter(entry.rebuild).label("rebuild"),
                    func.min(entry.queued_at).filter(~later).label("oldest"),
                    func.min(entry.ready_at).filter(ready).label("oldest_due"),
                ).where(entry.source_tenant_id == tenant, entry.ready_at.is_not(None))
            )
        )
        .one()
        ._asdict()
    )
    queue["oldest_ms"] = age(queue.pop("oldest"))
    queue["overdue_ms"] = age(queue.pop("oldest_due"))
    projection = (
        (
            await db.execute(
                select(
                    func.count().filter(fail.status == "pending_retry").label("retry"),
                    func.count().filter(fail.status == "dead_letter").label("dead"),
                    func.min(fail.created_at).label("oldest"),
                ).where(
                    fail.source_tenant_id == tenant,
                    fail.status.in_(("pending_retry", "dead_letter")),
                )
            )
        )
        .one()
        ._asdict()
    )
    projection["oldest_ms"] = age(projection.pop("oldest"))
    retry_count, first = (
        await db.execute(
            select(func.count(), func.min(retry.queued_at)).where(retry.source_tenant_id == tenant)
        )
    ).one()
    row = await db.get(m.CorrelationProgress, tenant)
    stats = row.stats if row else {}
    from app.services.shadow_governance import snapshot as shadow_snapshot

    shadow = await shadow_snapshot(db, tenant, now=now)
    if queue["ready"] or queue["backoff"]:
        shadow["coverage_complete"] = False
        if shadow["status"] == "caught_up":
            shadow["status"] = "backlog"
    received = await latest(m.SourceObject, m.SourceObject.created_at)
    projected = await latest(m.BehaviorObservation, m.BehaviorObservation.created_at)
    completed = row.completed_at if row else None
    published = await latest(m.CrossDomainIncident, m.CrossDomainIncident.updated_at)
    times = dict(received=received, projected=projected, completed=completed, published=published)
    # 各阶段并非一一对应，不用时间差推算丢失量或把无新案件当作故障。
    failed = (
        projection["dead"]
        or retry_count
        or stats.get("shadow_failed")
        or shadow["status"] == "failed"
    )
    behind = (
        queue["ready"]
        or queue["backoff"]
        or projection["retry"]
        or stats.get("shadow", {}).get("limited_rules")
        or shadow["status"] == "degraded"
    )
    return {
        "status": "failed"
        if failed
        else "backlog"
        if behind
        else "scheduled"
        if queue["scheduled"]
        else "caught_up",
        "snapshot_at": now,
        "last_batch_at": row.sampled_at if row else None,
        "connected": connected,
        "stages": times,
        "age_ms": {k: age(v) for k, v in times.items()},
        "queue": queue,
        "projection": projection,
        "last_batch": stats,
        "input_queue_status": "backlog"
        if queue["ready"] or queue["backoff"]
        else "scheduled"
        if queue["scheduled"]
        else "caught_up",
        "shadow_retry": retry_count,
        "shadow_oldest_ms": age(first),
        "shadow_governance": shadow,
    }
