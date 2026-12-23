"""按命令复核历史投影。默认只读，每条命令一个事务，按输出游标续跑。"""

from __future__ import annotations

import argparse
import asyncio
import json

from sqlalchemy import select, text

from app.adapters.ohos_probe.dispatch import ProbeCommandDispatcher
from app.adapters.ohos_probe.receipt_consensus import command_consensus
from app.adapters.ohos_probe.receipt_correction import recheck_work
from app.adapters.registry import DispositionAdapterRegistry
from app.core.config import get_settings
from app.core.redis_client import RedisClient
from app.db import models as orm
from app.db.session import dispose_session_provider, get_session_factory
from app.services.context_service import EventContextStore, append_context_journal_in_session
from app.services.disposition_sync_service import DispositionSyncService


async def repair_page(factory, *, apply=False, after="", limit=100):
    if not 1 <= limit <= 500:
        raise ValueError("每批应为 1 至 500 条命令")
    # 无发送适配器、消息总线或工作流。只在纠正时重算数据库摘要并追加日志。
    store = EventContextStore(RedisClient(url=get_settings().redis_url), factory)
    service = DispositionSyncService(
        factory, context_store=store, adapter_registry=DispositionAdapterRegistry()
    )
    dispatcher = ProbeCommandDispatcher(service)
    outbox = orm.DispositionOutbox
    async with factory() as db:
        keys = (
            await db.execute(
                select(outbox.outbox_id, outbox.probe_command_id)
                .where(outbox.probe_command_id > after, outbox.probe_claimed_at.is_not(None))
                .order_by(outbox.probe_command_id)
                .limit(limit + 1)
            )
        ).all()
    result = dict(
        mode="apply" if apply else "preview",
        scanned=0,
        conflicts=0,
        projections=0,
        investigations=0,
        next=None,
        affected=[],
    )
    for key, cid in keys[:limit]:
        async with factory() as db, db.begin():
            if apply:
                box = await dispatcher._locked_outbox(db, key)
            else:
                await db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
                box = await db.get(outbox, key)
            if not box or box.probe_command_id != cid or not box.probe_claimed_at:
                continue
            result["scanned"] += 1
            group = await command_consensus(db, box.probe_device_id, cid, box.event_id)
            conflict = bool(group and group.conflict)
            changed = False
            if conflict:
                result["conflicts"] += 1
            # 先查调查记录，和在线路径共用同一修订逻辑。
            steps = (box.probe_command_body or {}).get("operations") or []
            reviews = 0
            if conflict or any(
                step.get("op") in ("ISOLATE_HOST", "RELEASE_HOST_ISOLATION")
                for step in steps
                if isinstance(step, dict)
            ):
                reviews = await recheck_work(db, box, conflict=conflict, apply=apply)
                result["investigations"] += reviews
            if conflict:
                changed = await dispatcher.correct_conflict(db, box, apply=apply)
                if changed:
                    result["projections"] += 1
                if changed and apply:
                    await db.flush()
                    event = await db.get(orm.SecurityEvent, box.event_id)
                    summary = await store._merge_writeback_summary(db, event)
                    if summary:
                        await append_context_journal_in_session(
                            db, box.event_id, "writeback_summary", summary.model_dump(mode="json")
                        )
            if changed or reviews:
                result["affected"].append(dict(command_id=cid, conflict=conflict, reviews=reviews))
    if len(keys) > limit:
        result["next"] = keys[limit - 1][1]
    return result


async def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="纠正数据库，保留原始凭据")
    parser.add_argument("--after", default="")
    parser.add_argument("--limit", type=int, default=100)
    parser.add_argument("--all", action="store_true", help="持续分页直至结束")
    args = parser.parse_args()
    try:
        while True:
            page = await repair_page(
                get_session_factory(), apply=args.apply, after=args.after, limit=args.limit
            )
            print(json.dumps(page, ensure_ascii=False), flush=True)
            if not args.all or not page["next"]:
                break
            args.after = page["next"]
    finally:
        await dispose_session_provider()


if __name__ == "__main__":
    asyncio.run(main())
