"""覆盖标记只能省掉同一发布轮次的重复组装，不能跳过新事实或重建。"""

from collections import defaultdict

import pytest
from sqlalchemy import func, select

from app.db import models as m
from app.ingestion.audit_sources import audit_entity_refs
from app.services import correlation_worker as worker
from app.services import incident_publication as publication
from tests.unit.test_correlation_capacity import _enqueue, _observation, _verify
from tests.unit.test_p2_cross_domain import audit_db as audit_db

pytestmark = pytest.mark.asyncio


async def _covered(factory, monkeypatch):
    expected = defaultdict(list)
    await _enqueue(factory, 0, 1, 0, ["lab"], expected)
    with monkeypatch.context() as patch:
        patch.setattr(worker, "BATCH", 1)
        assert await worker.drain_once(factory) == 1
    # 首批只确认登录。已参与发布的上传仍留在队列，重开连接后才能消费。
    await factory.kw["bind"].dispose()
    async with factory() as db:
        entry = (await db.scalars(select(m.CorrelationEntry))).one()
        assert entry.observation_id == expected["lab", "long"][1]
        assert entry.covered_revision == 1
    assert await _verify(factory, expected) == 1
    return expected


async def _consume(factory, count):
    assert await worker.drain_once(factory) == count
    async with factory() as db:
        assert not await db.scalar(select(m.CorrelationEntry))
        stats = (await db.get(m.CorrelationProgress, "lab")).stats
        assert stats["processed"] == count and not stats["failed"] and not stats["shadow_failed"]
        return stats["session_load"]


@pytest.mark.parametrize("mode", ["restart", "clock", "rebuild", "retry"])
async def test_coverage_after_restart(audit_db, monkeypatch, mode):
    expected = await _covered(audit_db, monkeypatch)
    async with audit_db() as db, db.begin():
        if mode == "clock":
            scope = ("lab", "alice")
            await publication.reserve(db, "cross", {scope}, expected={scope: 1})
        elif mode in ("rebuild", "retry"):
            entry = (await db.scalars(select(m.CorrelationEntry))).one()
            if mode == "rebuild":
                entry.rebuild = True
            else:
                entry.attempts = 1
    load = await _consume(audit_db, 1)
    assert load["coalesced_rows"] == int(mode == "restart")
    assert load["session_rows"] == (0 if mode == "restart" else 2)
    assert await _verify(audit_db, expected) == 1
    async with audit_db() as db:
        assert not await db.scalar(select(m.IncidentRevision))


@pytest.mark.parametrize("mode", ["reassigned", "withdrawn"])
async def test_covered_upload_and_correction_in_same_batch(audit_db, monkeypatch, mode):
    ids = (await _covered(audit_db, monkeypatch))["lab", "long"]
    row = _observation("audit-correction", "lab", "long", 1, 1)
    row.source_revision = 2
    row.supersedes_observation_id = row.source_object_id = ids[1]
    row.source_ref.update(source_revision=2, source_object_id=ids[1])
    row.provenance["source_record_id"] = ids[1]
    if mode == "reassigned":
        row.normalized_attributes["account_id"] = "bob"
    else:
        row.action = row.category = None
        row.normalized_attributes = dict(
            account_id="alice",
            session_id="long",
            audit_issuer="main",
            withdrawn=True,
            behavior_policy=2,
        )
    row.entity_refs = [
        r.model_dump(mode="json") for r in audit_entity_refs(row.normalized_attributes)
    ]
    async with audit_db() as db, db.begin():
        db.add(row)
        await db.flush()
        db.add(
            m.CorrelationEntry(
                observation_id=row.observation_id, source_tenant_id="lab", ready_at=func.now()
            )
        )
    assert (await _consume(audit_db, 2))["coalesced_rows"] == 0
    async with audit_db() as db:
        assert not await db.scalar(select(m.CrossDomainIncident))
        assert not await db.scalar(select(m.CandidateDetection))
        archive = (await db.scalars(select(m.IncidentRevision))).one()
        assert archive.reason == "withdrawn" and archive.snapshot["observation_ids"] == ids
        assert set(archive.snapshot["candidate_evidence"]) == set(archive.snapshot["candidate_ids"])


async def test_page_boundary_preserves_whole_sessions_and_account_clock(audit_db, monkeypatch):
    monkeypatch.setattr(worker, "SESSION_PAGE_ROWS", 2)
    expected = defaultdict(list)
    count = await _enqueue(audit_db, 0, 3, 3, ["lab"], expected)
    load = await _consume(audit_db, count)
    assert load["session_rows"] == 12 and load["session_pages"] == 4
    assert load["peak_page_rows"] == 6
    assert await _verify(audit_db, expected) == 6
    async with audit_db() as db:
        assert await publication.snapshot(db, "cross") == {("lab", "alice"): 4}
        assert not await db.scalar(select(m.IncidentRevision))
