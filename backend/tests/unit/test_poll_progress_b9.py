"""真实 SDK、调度器、来源入库和断点。只在隔离库跑，不访问外部服务。"""

import asyncio
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select, update

from app.adapters import extension, factory, sdk
from app.db import models as m
from app.ingestion.ingestion_scheduler import IngestionScheduler
from app.ingestion.source_ingester import SourceIngester
from tests.unit.test_auto_admission import desk as desk
from tests.unit.test_auto_admission import sdk_package as sdk_package

pytestmark = pytest.mark.asyncio
INC = sdk.SourceObjectKind.INCIDENT
LOG = sdk.SourceObjectKind.LOG
START = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)


def stamp(second):
    return START + timedelta(seconds=second)


def item(desk, second, key=None):
    record = desk.item.model_copy(deep=True)
    record.reference.source_updated_at = stamp(second) if second is not None else None
    record.reference.source_object_id = key or f"record-{second}"
    record.reference.source_concurrency_token = f"v-{second}"
    return record


def page(*records, kind=INC, next_cursor=None):
    return sdk.SourcePage(
        object_kind=kind,
        items=list(records),
        next_cursor=next_cursor,
        has_more=next_cursor is not None,
        server_time=stamp(86400),
    )


def reader(desk, **options):
    settings = desk.settings.model_copy(update=options)
    return SourceIngester(desk.events, desk.db, settings=settings)


async def poll(desk, **options):
    return await reader(desk, **options).poll(
        factory.build_source_adapter(desk.settings), [INC], 50
    )


@pytest.mark.parametrize("times", [[1, 2, 3, 4, 5], [5, 4, 3, 2, 1], [1, 2, 3, 4, 5, None]])
async def test_whole_scan_survives_restart_after_each_page(desk, times):
    calls = []

    async def pages(_, *, cursor, updated_after, **kw):
        calls.append((cursor, updated_after))
        pos = int(cursor or 0)
        t = times[pos]
        return page(
            *([item(desk, t)] if t else []),
            next_cursor=str(pos + 1) if pos + 1 < len(times) else None,
        )

    desk.plugin.source.list_objects = pages
    total = 0
    for i in range(len(times)):
        result = await poll(desk, ingestion_max_pages=1)
        total += result.accepted
        assert not result.errors and result.pages == 1
        assert result.pending == result.budget_exhausted == (i + 1 < len(times))
        assert calls[-1] == (str(i) if i else None, None)
        if result.pending:
            exported = result.model_dump(mode="json")
            assert exported["watermark_after"] == {"updated_after": None, "pending": True}
            assert "scan_max" not in str(exported["kind_summaries"])
            wm = result.watermark_after
            assert wm["updated_after"] is wm["scan_after"] is None
            assert wm["scan_max"] == stamp(max(times[: i + 1])).isoformat()
    assert total == 5
    assert result.watermark_after == {"cursor": None, "updated_after": stamp(5).isoformat()}


async def test_same_timestamp_late_correction_and_snapshot_updates(desk):
    # 模拟源端严格大于及冻结快照，扫描期间插入同秒新 ID 和回填历史更正。
    records = [item(desk, 1, "corrected"), item(desk, 5, "other")]
    snapshot = []
    bounds = []

    async def pages(_, *, cursor, updated_after, **kw):
        bounds.append(updated_after)
        if cursor is None:
            snapshot[:] = [
                r
                for r in records
                if not updated_after or r.reference.source_updated_at > updated_after
            ]
        pos = int(cursor or 0)
        return page(
            *snapshot[pos : pos + 1], next_cursor=str(pos + 1) if pos + 1 < len(snapshot) else None
        )

    desk.plugin.source.list_objects = pages
    assert (await poll(desk)).accepted == 2
    corrected = item(desk, 4, "corrected")
    corrected.title = "Revised access"
    records[:] = [corrected, item(desk, 5, "same-time")]
    first = await poll(desk, ingestion_overlap_s=1, ingestion_max_pages=1)
    assert first.pending and first.accepted == 1
    records.append(item(desk, 6, "arrived-during-scan"))
    second = await poll(desk)
    assert second.accepted == 1 and not second.pending
    assert bounds[-2:] == [stamp(4) - timedelta(microseconds=1)] * 2
    third = await poll(desk)
    assert third.accepted == third.duplicate == 1
    assert bounds[-1] == stamp(5) - timedelta(microseconds=1)
    assert third.watermark_after["updated_after"] == stamp(6).isoformat()
    async with desk.db() as db:
        row = await db.scalar(select(m.SourceObject).filter_by(source_object_id="corrected"))
        assert row.current_source_updated_at == stamp(4) and row.current_state_version == 2
        assert await db.scalar(select(func.count()).select_from(m.SourceObject)) == 4


async def test_crash_before_checkpoint_and_parallel_cas(desk, monkeypatch):
    desk.item.reference.source_updated_at = stamp(1)
    adapter = factory.build_source_adapter(desk.settings)
    ingester = reader(desk)

    async def interrupted(**_):
        raise RuntimeError("lost process after persistence")

    monkeypatch.setattr(ingester, "_commit_checkpoint", interrupted)
    with pytest.raises(RuntimeError, match="lost process"):
        await ingester.poll(adapter, [INC], 50)
    result = await poll(desk)
    assert result.duplicate == 1 and result.accepted == 0
    entered, release = asyncio.Event(), asyncio.Event()

    async def pages(*args, **kw):
        if not entered.is_set():
            entered.set()
            await release.wait()
            return page(item(desk, 8))
        return page(item(desk, 9))

    desk.plugin.source.list_objects = pages
    stale = asyncio.create_task(poll(desk))
    await asyncio.wait_for(entered.wait(), 5)
    try:
        current = await poll(desk)
        assert not current.errors
    finally:
        release.set()
    losing = await stale
    assert losing.degraded and losing.errors[-1]["error_category"] == "checkpoint_conflict"
    async with desk.db() as db:
        rows = (await db.scalars(select(m.SourceCheckpoint))).all()
        assert len(rows) == 1 and rows[0].watermark == current.watermark_after
        assert rows[0].status == "online"


async def test_legacy_cursor_rewinds_and_untimed_page_never_advances(desk):
    calls = []

    async def pages(_kinds, *, cursor, updated_after, **kw):
        calls.append((cursor, updated_after))
        if len(calls) == 1:
            return page(item(desk, 1))
        return page(item(desk, None), next_cursor="end") if not cursor else page(item(desk, 9))

    desk.plugin.source.list_objects = pages
    completed = (await poll(desk)).watermark_after
    async with desk.db.begin() as db:
        await db.execute(
            update(m.SourceCheckpoint).values(cursor="old", watermark=completed | {"cursor": "old"})
        )
    result = await poll(desk)
    assert calls[1] == (None, stamp(1) - timedelta(microseconds=1))
    assert result.watermark_after == completed and result.accepted == 2


async def test_expired_snapshot_recovers_without_publishing_incomplete_max(desk):
    calls = []

    async def pages(_kinds, *, cursor, updated_after, **kw):
        calls.append((cursor, updated_after))
        if cursor:
            raise sdk.CursorExpiredError()
        return page(item(desk, 7), next_cursor="expiring" if len(calls) == 1 else None)

    desk.plugin.source.list_objects = pages
    expired = await poll(desk)
    assert expired.degraded and expired.errors[-1]["error_category"] == "cursor_expired"
    result = await poll(desk)
    assert result.watermark_before == {"cursor": None, "updated_after": None}
    assert calls == [(None, None), ("expiring", None), (None, None)]
    assert result.duplicate == 1 and result.watermark_after["updated_after"] == stamp(7).isoformat()


async def test_cursor_cycle_is_bounded_even_when_resumed_across_polls(desk):
    async def pages(_kinds, *, cursor, **kw):
        return page(next_cursor="A" if cursor != "A" else "B")

    desk.plugin.source.list_objects = pages
    for _ in range(5):
        result = await poll(desk, ingestion_max_pages=1)
        assert result.pages == 1 and not result.watermark_after["updated_after"]
        if result.degraded:
            break
    assert result.degraded and result.errors[-1]["error_category"] == "cursor_loop"


@pytest.mark.parametrize("slow", [False, True])
async def test_fairness_across_scheduler_instances_and_network_timeout(desk, monkeypatch, slow):
    calls = []

    async def pages(kinds, *, cursor, **kw):
        calls.append((kinds[0], cursor))
        if kinds[0] == LOG:
            return page(kind=LOG)
        if slow:
            await asyncio.sleep(60)
        return page(next_cursor=str(int(cursor or "0") + 1))

    desk.plugin.source.list_objects = pages

    async def run(max_pages):
        settings = desk.settings.model_copy(
            update=dict(
                ingestion_scheduler_enabled=True,
                ingestion_max_pages=max_pages,
                ingestion_poll_budget_s=1 if slow else 30,
            )
        )
        scheduler = IngestionScheduler(
            session_factory=desk.db, event_service=desk.events, settings=settings
        )
        monkeypatch.setattr(
            scheduler,
            "_build_source_adapter",
            lambda _: extension.ScopedSource(replace(desk.plugin, object_kinds=(INC, LOG))),
        )
        result = await asyncio.wait_for(scheduler.run_once(), 8)
        assert result.status == "completed" and result.summary.pending
        assert result.summary.budget_exhausted and result.summary.pages == 1
        return result.summary

    first = await run(5 if slow else 1)
    assert first.degraded == slow and first.kind_summaries["log"].pending
    second = await run(1)
    assert calls == [(INC, None), (LOG, None)]
    assert not second.kind_summaries["log"].pending and not second.errors
    if not slow:
        await run(1)
        assert calls[-1] == (INC, "1")
