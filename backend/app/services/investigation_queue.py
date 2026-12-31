"""队列快照只冻结已授权编号的顺序。每次翻页、导出仍用实时授权及当前事实取数。"""

import hashlib
import json
import secrets
from datetime import timedelta
from typing import Any

from fastapi import HTTPException
from sqlalchemy import String, cast, delete, func, insert, select, text
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.auth import Principal
from app.db.models import QueueSnapshot as Snapshot

TTL = timedelta(minutes=15)
MAX_SNAPSHOTS = 12


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, default=str, sort_keys=True).encode()).hexdigest()


async def page_of(
    db: AsyncSession,
    combined: Any,
    *,
    principal: Principal,
    devices: frozenset[str] | None,
    filters: list[object],
    page: int,
    size: int,
    token: str | None,
) -> tuple[list[str], tuple[int, int, int], str | None, bool]:
    # 短事务有多种授权子查询，避免为每次翻页重复编译执行计划。只影响本次只读业务查询。
    await db.execute(text("SET LOCAL jit=off"))
    actor = digest([principal.tenant_id, principal.subject])
    scope = digest([actor, sorted(devices) if devices is not None else None, filters, size])
    # 旧客户端只传页号。限定在本人同一授权、页长和筛选条件下最近一次打开的队列。
    # 新客户端显式携带快照，可在多个标签页独立浏览，避免给写请求引入 Cookie。
    if not token and page > 1:
        token = await db.scalar(
            select(Snapshot.token)
            .where(
                Snapshot.actor == actor, Snapshot.scope == scope, Snapshot.expires_at > func.now()
            )
            .order_by(Snapshot.expires_at.desc(), Snapshot.token)
            .limit(1)
        )
    start = min((page - 1) * size, 2**31 - 1 - size)
    c = combined.c
    ordered = (
        select(combined)
        .order_by(
            c.closed,
            c.escalated.desc(),
            c.late.desc(),
            c.score.desc(),
            c.last_seen.desc(),
            c.incident_id,
        )
        .subquery()
        .c
    )
    # 单次授权扫描生成顺序、三类计数和变更标记。大数组留在数据库，接口只读取本页。
    agg = select(
        func.count().filter(ordered.family == "probe").label("probe"),
        func.count().filter(ordered.family == "cross").label("cross"),
        func.count().filter(ordered.family == "alert").label("alert"),
        cast(func.array_agg(ordered.incident_id), ARRAY(String)).label("ids"),
        func.md5(
            func.string_agg(
                func.concat_ws(
                    "/",
                    ordered.incident_id,
                    ordered.version,
                    ordered.state,
                    ordered.revision,
                    ordered.score,
                    ordered.late,
                ),
                ",",
            )
        ).label("signature"),
    ).cte("authorized")
    a = agg.c
    changed = False
    if token:
        saved = Snapshot
        stmt = (
            select(
                saved.family_counts[1].label("probe"),
                saved.family_counts[2].label("cross"),
                saved.family_counts[3].label("alert"),
                saved.ordered_ids[start + 1 : start + size].label("ids"),
                (a.signature != saved.signature).label("changed"),
                (
                    ~select(func.unnest(saved.ordered_ids))
                    .correlate(saved)
                    .except_(select(func.unnest(a.ids)).correlate(agg))
                    .exists()
                ).label("valid"),
            )
            .select_from(agg)
            .join(saved, saved.token == token)
            .where(saved.actor == actor, saved.scope == scope, saved.expires_at > func.now())
        )
        result = (await db.execute(stmt)).first()
        if not result or not result.valid:
            raise HTTPException(409, "调查队列已过期或可见范围变化，请刷新首页")
        changed = result.changed
    else:
        # 单次执行授权聚合，避免无论单页或多页都重复扫描 combined/authorized。
        read = (
            await db.execute(
                select(
                    a.probe,
                    a.cross,
                    a.alert,
                    a.ids,
                    a.signature,
                )
            )
        ).one()
        total = int(read.probe or 0) + int(read.cross or 0) + int(read.alert or 0)
        all_ids = list(read.ids or [])
        page_ids = all_ids[start : start + size]
        if total <= size:
            return page_ids, (read.probe, read.cross, read.alert), token, changed
        if total > size:
            key = secrets.token_urlsafe(24)
            await db.execute(
                insert(Snapshot).values(
                    token=key,
                    actor=actor,
                    scope=scope,
                    expires_at=func.now() + TTL,
                    ordered_ids=all_ids,
                    signature=read.signature,
                    family_counts=[read.probe, read.cross, read.alert],
                )
            )
            token = key
            # 仅在新建快照时顺带清理过期/超额令牌，避免稳态读请求在 queue_snapshot 上竞争写锁。
            expired = select(Snapshot.token).where(Snapshot.expires_at <= func.now()).limit(64)
            excess = (
                select(Snapshot.token)
                .where(Snapshot.actor == actor)
                .order_by(Snapshot.expires_at.desc(), Snapshot.token)
                .offset(MAX_SNAPSHOTS)
            )
            stale = (
                select(Snapshot.token)
                .where(Snapshot.token.in_(expired.union_all(excess)))
                .with_for_update(skip_locked=True)
            )
            await db.execute(
                delete(Snapshot)
                .where(Snapshot.token.in_(stale))
                .execution_options(synchronize_session=False)
            )
        return page_ids, (read.probe, read.cross, read.alert), token, changed
    return result.ids or [], (result.probe, result.cross, result.alert), token, changed
