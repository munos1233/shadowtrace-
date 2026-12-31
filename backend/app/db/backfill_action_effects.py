"""只使用已归档的独立读回证据补齐历史动作的效果状态，默认只读。"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.db import models as orm
from app.models.enums import (
    ActionStatus,
    DispositionIntentKind,
    ExecutionOwner,
    WritebackStatus,
)
from app.services.action_mapper import action_from_orm
from app.services.disposition_sync_service import verified_sdk_effect
from app.services.execution_job_persistence import job_from_row, load_target_results_for_job


async def _proof(
    session: AsyncSession, action: orm.Action, job: orm.ActionExecutionJob, *, apply: bool
) -> bool:
    boxes = (
        select(orm.DispositionOutbox)
        .where(
            orm.DispositionOutbox.action_id == action.action_id,
            orm.DispositionOutbox.intent_kind == DispositionIntentKind.ENTITY_ACTION_SUBMIT.value,
            orm.DispositionOutbox.superseded_by_disposition_id.is_(None),
        )
        .limit(2)
    )
    outboxes = list(await session.scalars(boxes.with_for_update() if apply else boxes))
    if len(outboxes) != 1:
        return False
    outbox = outboxes[0]
    receipt = await session.scalar(
        select(orm.DispositionReceipt)
        .where(orm.DispositionReceipt.writeback_id == outbox.writeback_id)
        .order_by(orm.DispositionReceipt.sequence.desc())
        .limit(1)
    )
    remote = (job.raw_result or {}).get("provider_writeback_id")
    if (
        receipt is None
        or receipt.simulated
        or receipt.status != WritebackStatus.ACCEPTED.value
        or receipt.action_id != action.action_id
        or receipt.source_record_id != outbox.source_record_id
        or receipt.disposition_id != outbox.disposition_id
        or receipt.provider_job_id != job.provider_job_id
        or not isinstance(remote, str)
        or not remote.strip()
        or remote != (receipt.raw_result or {}).get("provider_writeback_id")
    ):
        return False
    targets = await load_target_results_for_job(session, job.job_id, job.attempt)
    # 只读数据库中的命令和结果，不构造供应商实例或重新执行。
    return (
        verified_sdk_effect(
            action_from_orm(action), job_from_row(job, target_results=targets), outboxes
        )
        is True
    )


async def repair_page(
    sessions: async_sessionmaker[AsyncSession],
    *,
    after: str = "",
    limit: int = 100,
    apply: bool = False,
) -> dict[str, Any]:
    if not 1 <= limit <= 500:
        raise ValueError("limit must be in 1..500")
    items: list[dict[str, str]] = []
    async with sessions() as session, session.begin():
        if not apply:
            await session.execute(
                text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            )
        rows = (
            await session.execute(
                select(orm.Action.action_id, orm.Action.execution_job_id)
                .where(
                    orm.Action.action_id > after,
                    orm.Action.status == ActionStatus.SUCCESS.value,
                    orm.Action.execution_owner == ExecutionOwner.XDR_MANAGED.value,
                    orm.Action.superseded_by_revision.is_(None),
                    or_(
                        orm.Action.effect_verification_status.is_(None),
                        orm.Action.effect_verification_status == "unverifiable",
                    ),
                )
                .order_by(orm.Action.action_id)
                .limit(limit + 1)
            )
        ).all()
        for action_id, job_id in rows[:limit]:
            decision = "insufficient_evidence"
            job = (
                await session.get(orm.ActionExecutionJob, job_id, with_for_update=apply)
                if job_id
                else None
            )
            action = await session.get(orm.Action, action_id, with_for_update=apply)
            if action and job and action.effect_verification_status in {None, "unverifiable"}:
                try:
                    proved = await _proof(session, action, job, apply=apply)
                except (TypeError, ValueError, AttributeError):
                    proved = False
                if proved:
                    decision = "eligible"
                    if apply:
                        decision = "repaired"
                        action.effect_verification_status = "verified"
                        action.updated_at = datetime.now(UTC)
                        session.add(
                            orm.EventAuditLog(
                                event_id=action.event_id,
                                from_status=action.status,
                                to_status=action.status,
                                operator="ActionEffectBackfill",
                                reason=f"archived_effect_verified:{action_id}:{job_id}",
                            )
                        )
            items.append({"action_id": action_id, "decision": decision})
    return {
        "apply": apply,
        "items": items,
        "next_after": items[-1]["action_id"] if len(rows) > limit else None,
    }


async def _run(args: argparse.Namespace) -> None:
    from app.core.config import get_settings
    from app.db.session import get_session_factory, reset_session_provider_async

    settings = get_settings()
    if settings.disposition_adapter_kind.strip().lower() != "adapter":
        raise SystemExit("需要指定案发站点的 SDK 适配器与版本")
    try:
        result = await repair_page(
            get_session_factory(), after=args.after, limit=args.limit, apply=args.apply
        )
        print(json.dumps(result, ensure_ascii=False))
    finally:
        await reset_session_provider_async()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--after", default="")
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    if not os.environ.get("DATABASE_URL"):
        parser.error("必须显式设置独立站点的 DATABASE_URL")
    if not 1 <= args.limit <= 500:
        parser.error("--limit 必须在 1 到 500 之间")
    asyncio.run(_run(args))


if __name__ == "__main__":
    main()
