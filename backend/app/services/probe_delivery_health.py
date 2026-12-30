"""审批写入、消费者运行、网关领取和执行回执是不同的事实。"""

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert

from app.core.config import TaskMode
from app.db.models import DispositionOutbox as Box
from app.db.models import ProbeDeliveryHealth as Pulse
from app.db.models import SourceObject as Source

CONSUMER = "disposition_outboxes"


async def completed(factory, claimed: int):
    # 仅定时消费者在整轮无异常后更新。抢到行不代表设备执行成功。
    async with factory() as db, db.begin():
        now = func.clock_timestamp()
        values = dict(completed_at=now, claimed=claimed)
        if claimed:
            values["last_claim_at"] = now
        await db.execute(
            insert(Pulse)
            .values(consumer=CONSUMER, **values)
            .on_conflict_do_update(index_elements=[Pulse.consumer], set_=values)
        )


def pending_query():
    locator = Box.command_payload["source_locator"]
    return (
        select(Box.action_id, Box.created_at)
        .join(Source, Source.source_record_id == Box.source_record_id)
        .where(
            Box.delivery_status == "ready",
            Box.intent_kind == "entity_action_submit",
            Box.probe_command_id.is_(None),
            Box.superseded_by_disposition_id.is_(None),
            Source.source_product.in_(("ohos_probe", "ohos_edr_probe")),
            Source.source_tenant_id == locator["source_tenant_id"].astext,
            Source.source_product == locator["source_product"].astext,
            Source.connector_id == locator["connector_id"].astext,
            Source.source_kind == locator["source_kind"].astext,
            Source.source_object_id == locator["source_object_id"].astext,
        )
        .order_by(Box.created_at)
    )


def _age(time, now):
    return max(0, int((now - time).total_seconds())) if time else None


def _reason(pulse, age, settings, now):
    limit = max(15, 3 * settings.outbox_delivery_reconcile_interval_s)
    if not settings.outbox_delivery_reconcile_enabled:
        return "schedule_disabled"
    if not pulse:
        return (
            "consumer_missing" if settings.task_mode == TaskMode.CELERY else "scheduler_unobserved"
        )
    if _age(pulse.completed_at, now) > limit or pulse.completed_at > now:
        return "consumer_stale"
    if age is not None and age > limit:
        return "ready_backlog"
    return None


async def _pulse_and_time(db):
    # 完成时间以 PostgreSQL 时钟写入。用同一时钟读回，避免跨主机偏差误判。
    row = (
        await db.execute(select(Pulse, func.clock_timestamp()).where(Pulse.consumer == CONSUMER))
    ).one_or_none()
    if row is None:
        return None, await db.scalar(select(func.clock_timestamp()))
    return row[0], row[1]


async def health(db, settings, policy):
    query = pending_query()
    if policy:
        query = query.where(
            Source.source_tenant_id == policy.tenant_id, Source.connector_id.in_(policy.devices)
        )
    first = (await db.execute(query.limit(1))).first()
    pulse, now = await _pulse_and_time(db)
    age = _age(first.created_at, now) if first else None
    reason = _reason(pulse, age, settings, now)
    return {
        "status": "degraded" if reason else "ok",
        "reason": reason,
        "last_consumer_success_at": pulse.completed_at.isoformat() if pulse else None,
        "last_claim_at": pulse.last_claim_at.isoformat() if pulse and pulse.last_claim_at else None,
        "last_round_claimed": pulse.claimed if pulse else None,
        "oldest_ready_age_s": age,
    }


async def waiting(db, settings, event_id, device, tenant):
    rows = (
        await db.execute(
            pending_query()
            .where(
                Box.event_id == event_id,
                Source.source_tenant_id == tenant,
                Source.connector_id == device,
            )
            .limit(128)
        )
    ).all()
    if not rows:
        return []
    pulse, now = await _pulse_and_time(db)
    return [
        {
            "action_id": row.action_id,
            "status": "awaiting_schedule",
            "ready_age_s": age,
            "reason": _reason(pulse, age, settings, now),
        }
        for row in rows
        for age in [_age(row.created_at, now)]
    ]
