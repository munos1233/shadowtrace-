"""租户内由数据库行锁串行化批准和复位，Redis 的窗口使用服务端时钟。"""

import asyncio
import hashlib
import json
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from redis.exceptions import RedisError
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.container import get_runtime_container
from app.db.models.autonomy import FleetAudit, FleetState

_RESERVE = """
local t=redis.call('TIME')
local now=t[1]*1000+math.floor(t[2]/1000)
redis.call('ZREMRANGEBYSCORE',KEYS[1],'-inf',now-600000)
redis.call('ZREMRANGEBYSCORE',KEYS[2],'-inf',now-300000)
if redis.call('ZSCORE',KEYS[1],ARGV[1]) then return 0 end
if redis.call('ZCARD',KEYS[1])>=tonumber(ARGV[3]) then return 1 end
if ARGV[4]=='1' then
 local n=redis.call('ZCARD',KEYS[2])
 if not redis.call('ZSCORE',KEYS[2],ARGV[2]) then n=n+1 end
 if n>=tonumber(ARGV[5]) or n>tonumber(ARGV[6]) then return 2 end
 redis.call('ZADD',KEYS[2],now,ARGV[2])
 redis.call('PEXPIRE',KEYS[2],300001)
end
redis.call('ZADD',KEYS[1],now,ARGV[1])
redis.call('PEXPIRE',KEYS[1],600001)
return 0
"""


async def locked(db: AsyncSession, tenant: str) -> FleetState:
    await db.execute(insert(FleetState).values(tenant=tenant).on_conflict_do_nothing())
    return (
        await db.scalars(
            select(FleetState)
            .where(FleetState.tenant == tenant)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).one()


async def audit(
    db: AsyncSession,
    state: FleetState,
    kind: str,
    actor: str,
    detail: str,
    device: str = "",
    key: str = "",
) -> None:
    db.add(
        FleetAudit(
            key=key or uuid4().hex,
            tenant=state.tenant,
            generation=state.generation,
            kind=kind,
            actor=actor,
            detail=detail,
            device=device,
        )
    )
    await db.flush()


async def reset(db: AsyncSession, tenant: str, actor: str, reason: str) -> FleetState:
    state = await locked(db, tenant)
    state.generation += 1
    state.reason = ""
    state.changed_at = datetime.now(UTC)
    await audit(db, state, "reset", actor, reason)
    return state


async def trip(db: AsyncSession, state: FleetState, reason: str) -> str:
    if not state.reason:
        state.reason = reason
        state.changed_at = datetime.now(UTC)
        await audit(db, state, "trip", "fleet-breaker", reason)
        # NOTIFY 仅在提交后投递，告警历史即使无人在线也可查询。
        await db.execute(
            select(
                func.pg_notify(
                    "fleet_breaker_alert",
                    json.dumps(
                        {"tenant": state.tenant, "generation": state.generation, "reason": reason}
                    ),
                )
            )
        )
    return state.reason


async def reserve(
    db: AsyncSession, tenant: str, device: str, action: str, *, mutating: bool, online: int
) -> tuple[str, int]:
    cfg = get_settings()
    state = await locked(db, tenant)
    generation = state.generation
    if state.reason:
        return state.reason, generation
    key = "admit:" + action
    existing = await db.get(FleetAudit, key)
    if existing:
        if (existing.tenant, existing.device, existing.generation) == (tenant, device, generation):
            return "", generation
        return "stale_reservation", generation
    # 持久计数兜底，Redis 重启或键被逐出也不能重新领取额度。
    now = func.clock_timestamp()
    scope = (FleetAudit.tenant == tenant, FleetAudit.generation == generation)
    count = await db.scalar(
        select(func.count())
        .select_from(FleetAudit)
        .where(
            *scope,
            FleetAudit.device == device,
            FleetAudit.kind.in_(("read", "control")),
            FleetAudit.stamp > now - timedelta(minutes=10),
        )
    )
    if (count or 0) >= cfg.fleet_device_limit:
        return await trip(db, state, "device_rate"), generation
    if mutating:
        devices = set(
            await db.scalars(
                select(FleetAudit.device)
                .distinct()
                .where(
                    *scope,
                    FleetAudit.kind == "control",
                    FleetAudit.stamp > now - timedelta(minutes=5),
                )
            )
        )
        devices.add(device)
        if len(devices) >= cfg.fleet_device_threshold or len(devices) > online * cfg.fleet_fraction:
            return await trip(db, state, "fleet_impact"), generation
    prefix = "fleet:{" + hashlib.sha256(tenant.encode()).hexdigest() + ":" + str(generation) + "}:"
    try:
        async with asyncio.timeout(1):
            redis = get_runtime_container().get_redis().get_client()
            result = await redis.eval(
                _RESERVE,
                2,
                prefix + "d:" + device,
                prefix + "impact",
                action,
                device,
                cfg.fleet_device_limit,
                int(mutating),
                cfg.fleet_device_threshold,
                online * cfg.fleet_fraction,
            )
    except (RedisError, OSError, TimeoutError):
        return await trip(db, state, "counter_unavailable"), generation
    if result:
        return await trip(db, state, "device_rate" if result == 1 else "fleet_impact"), generation
    await audit(
        db,
        state,
        "control" if mutating else "read",
        cfg.probe_autonomy_subject,
        action,
        device,
        key,
    )
    return "", generation


async def outcome(
    db: AsyncSession, tenant: str, device: str, action: str, kind: str, generation: int
) -> None:
    state = await locked(db, tenant)
    if generation != state.generation:
        return
    key = "outcome:" + action
    previous = await db.get(FleetAudit, key)
    if previous:
        if previous.kind not in {"success", "rollback"} or kind != "failed":
            return
        # 冲突回执不能沿用早先的成功统计。另记一条不可变的冲突记录。
        key = "conflict:" + action
        if await db.get(FleetAudit, key):
            return
    await audit(db, state, kind, "receipt", action, device, key)
    cfg = get_settings()
    items = list(
        await db.scalars(
            select(FleetAudit.kind)
            .where(
                FleetAudit.tenant == tenant,
                FleetAudit.generation == generation,
                FleetAudit.kind.in_(("failed", "success", "rollback")),
                FleetAudit.stamp > func.clock_timestamp() - timedelta(minutes=5),
            )
            .order_by(FleetAudit.stamp.desc(), FleetAudit.key)
        )
    )
    if len(items) >= cfg.fleet_failure_streak and all(
        item == "failed" for item in items[: cfg.fleet_failure_streak]
    ):
        await trip(db, state, "consecutive_failures")
    elif len(items) >= cfg.fleet_min_outcomes and (
        1 - items.count("success") / len(items) > cfg.fleet_failure_fraction
    ):
        await trip(db, state, "failure_or_rollback_ratio")
