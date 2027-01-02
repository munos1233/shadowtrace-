"""连接池失效要整体重试；损坏的单项仍可拆分隔离。"""

from collections import defaultdict

import pytest
from sqlalchemy import select
from sqlalchemy.exc import DBAPIError, PendingRollbackError

from app.db import models as m
from app.services import correlation_worker as worker
from tests.unit.test_correlation_capacity import _enqueue, _verify
from tests.unit.test_p2_cross_domain import audit_db as audit_db

pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize("stage", ["advance_shadow", "_apply"])
@pytest.mark.parametrize("failure", ["disconnected", "invalid", "serialization"])
async def test_restart_keeps_entire_transaction(audit_db, monkeypatch, stage, failure):
    expected = defaultdict(list)
    n = await _enqueue(audit_db, 0, 4, 1, ["org"], expected)
    original = getattr(worker, stage)
    calls = 0

    async def fail(*args, **kwargs):
        nonlocal calls
        calls += 1
        await original(*args, **kwargs)
        if failure == "invalid":
            raise PendingRollbackError()
        cause = Exception("transaction")
        if failure == "serialization":
            cause.sqlstate = "40001"
        raise DBAPIError("select", {}, cause, connection_invalidated=failure == "disconnected")

    with monkeypatch.context() as patch:
        patch.setattr(worker, stage, fail)
        with pytest.raises((PendingRollbackError, DBAPIError)):
            await worker.drain_once(audit_db)
    assert calls == 1
    async with audit_db() as db:
        assert list(await db.scalars(select(m.CorrelationEntry.attempts))) == [0] * n
        assert not await db.scalar(select(m.CorrelationProgress))
        assert not await db.scalar(select(m.ShadowRetry))
        assert not await db.scalar(select(m.CrossDomainIncident))
    await audit_db.kw["bind"].dispose()
    assert await worker.drain_once(audit_db) == n
    assert await _verify(audit_db, expected) == n // 2


async def test_bad_item_is_still_isolated(audit_db, monkeypatch):
    expected = defaultdict(list)
    n = await _enqueue(audit_db, 0, 2, 1, ["org"], expected)
    bad = expected["org", "long"][0]
    original = worker._apply

    async def one_bad_row(db, ids):
        if bad in ids:
            raise ValueError("bad item")
        return await original(db, ids)

    with monkeypatch.context() as patch:
        patch.setattr(worker, "_apply", one_bad_row)
        assert await worker.drain_once(audit_db) == n
    async with audit_db() as db:
        entry = (await db.scalars(select(m.CorrelationEntry))).one()
        assert entry.observation_id == bad and entry.attempts == 1
        assert (await db.get(m.CorrelationProgress, "org")).stats["processed"] == n - 1


async def test_commit_markers_stop_at_segment_cap(audit_db, monkeypatch):
    monkeypatch.setattr(worker, "BATCH", 4)
    monkeypatch.setattr(worker, "LOOKAHEAD", 6)
    monkeypatch.setattr(worker, "COVERAGE_SEGMENTS", 2)
    expected = defaultdict(list)
    n = await _enqueue(audit_db, 0, 14, 0, ["org"], expected)
    assert await worker.drain_once(audit_db) == 4
    async with audit_db() as db:
        markers = list(await db.scalars(select(m.CorrelationEntry.covered_revision)))
        assert len(markers) == n - 4
        assert markers.count(1) == markers.count(None) == 12
    await audit_db.kw["bind"].dispose()
    for _ in range(6):
        assert await worker.drain_once(audit_db) == 4
    assert not await worker.drain_once(audit_db)
    assert await _verify(audit_db, expected) == n // 2
