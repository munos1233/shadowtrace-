"""P0-2：生产 autoflush=False 下迟到补证不得撞唯一约束，已入库来源必须能回 ACK。"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.db import models as orm
from app.services.event_service import EventService, _CreateBundle
from app.services.readonly_review import (
    consume_readonly_reviews,
    plan_readonly_review,
    recheck_late_evidence,
    recheck_source_record,
)
from tests.unit.test_investigation_closure_batch3 import TENANT, _connector, _source
from tests.unit.test_p1_4_incidents import incident_db as _incident_db
from tests.unit.test_readonly_review_batch4 import _event

incident_db = _incident_db


def _production_factory(incident_db):
    bind = incident_db.kw["bind"]
    return async_sessionmaker(bind, expire_on_commit=False, autoflush=False)


async def _seed_waiting_alert(factory, event_id: str = "crit-late"):
    event = _event(event_id, "board-a", "critical", "aggregate_without_attribution")
    event.raw_alert_snapshot["normalized"].pop("representative_sources_ready", None)
    event.occurred_at = datetime.now(UTC)
    async with factory() as db, db.begin():
        db.add(_connector("board-a"))
        db.add(
            _source(
                f"src-{event_id}",
                event_id,
                "board-a",
                event_name="RANSOMWARE_ACTIVITY",
                payload={"representativeIds": ["late-a", "late-b"]},
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id=event_id,
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                occurred_at=event.occurred_at,
                creation_source_ref={
                    **event.creation_source_ref,
                    "source_kind": "alert",
                    "source_object_id": event_id,
                },
                current_primary_source_record_id=f"src-{event_id}",
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        await db.flush()
        db.add(
            orm.SourceEventLink(
                source_record_id=f"src-{event_id}",
                event_id=event_id,
                role="primary",
                promotion_status="promoted",
            )
        )
        stored = await db.get(orm.SecurityEvent, event_id)
        planned = await plan_readonly_review(db, stored, now=event.occurred_at)
        assert planned.status == "waiting_evidence"
    return event


@pytest.mark.asyncio
async def test_late_sources_under_autoflush_false_complete_without_duplicate(incident_db):
    factory = _production_factory(incident_db)
    event = await _seed_waiting_alert(factory)
    async with factory() as db, db.begin():
        first = _source("src-late-a", "late-a", "board-a", payload={"fileObjectId": "obj-a"})
        db.add(first)
        await recheck_late_evidence(db, first, now=event.occurred_at)
        second = _source("src-late-b", "late-b", "board-a", payload={"fileObjectId": "obj-b"})
        db.add(second)
        result = await recheck_late_evidence(db, second, now=event.occurred_at)
        assert result["completed"] == 1
        rows = list(
            await db.scalars(
                select(orm.ProbeReadonlyReview).where(
                    orm.ProbeReadonlyReview.event_id == "crit-late"
                )
            )
        )
        fingerprints = [row.evidence_fingerprint for row in rows if row.status != "superseded"]
        assert len(fingerprints) == len(set(fingerprints))
        current = max(rows, key=lambda row: row.version)
        assert current.status == "adopted"
        again = await recheck_late_evidence(db, second, now=event.occurred_at)
        assert again["completed"] == 0
        assert await db.scalar(
            select(func.count()).select_from(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "crit-late",
                orm.ProbeReadonlyReview.status != "superseded",
            )
        ) == 1


@pytest.mark.asyncio
async def test_recheck_source_record_commits_under_production_session(incident_db):
    factory = _production_factory(incident_db)
    event = await _seed_waiting_alert(factory, "crit-src")
    async with factory() as db, db.begin():
        db.add(_source("src-late-a", "late-a", "board-a", payload={"fileObjectId": "obj-a"}))
        db.add(_source("src-late-b", "late-b", "board-a", payload={"fileObjectId": "obj-b"}))
    result = await recheck_source_record(factory, "src-late-b")
    assert result is not None
    async with factory() as db:
        current = await db.scalar(
            select(orm.ProbeReadonlyReview)
            .where(orm.ProbeReadonlyReview.event_id == "crit-src")
            .order_by(orm.ProbeReadonlyReview.version.desc())
        )
        assert current.status == "adopted"
        source = await db.get(orm.SourceObject, "src-late-b")
        assert source is not None
        assert event.event_id == "crit-src"


@pytest.mark.asyncio
async def test_concurrent_plan_keeps_one_fingerprint(incident_db):
    factory = _production_factory(incident_db)
    event = _event("crit-race", "board-a", "critical", "aggregate_without_attribution")
    async with factory() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id="crit-race",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                creation_source_ref=event.creation_source_ref,
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )

    async def _plan():
        async with factory() as db, db.begin():
            stored = await db.get(orm.SecurityEvent, "crit-race")
            return await plan_readonly_review(db, stored)

    import asyncio

    first, second = await asyncio.gather(_plan(), _plan(), return_exceptions=True)
    assert not isinstance(first, Exception)
    assert not isinstance(second, Exception)
    async with factory() as db:
        count = await db.scalar(
            select(func.count()).select_from(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "crit-race"
            )
        )
        assert count == 1


@pytest.mark.asyncio
async def test_waiting_head_does_not_block_late_ready_event(incident_db):
    factory = _production_factory(incident_db)
    now = datetime.now(UTC)
    async with factory() as db, db.begin():
        db.add(_connector("board-a"))
        for index in range(20):
            event = _event(f"wait-{index}", "board-a", "critical", "aggregate_without_attribution")
            event.raw_alert_snapshot["normalized"].pop("representative_sources_ready", None)
            db.add(
                orm.SecurityEvent(
                    event_id=event.event_id,
                    event_type="A2_FILE",
                    title="wait",
                    severity="critical",
                    occurred_at=now,
                    creation_source_ref=event.creation_source_ref,
                    raw_alert_snapshot=event.raw_alert_snapshot,
                )
            )
            await db.flush()
            stored = await db.get(orm.SecurityEvent, event.event_id)
            planned = await plan_readonly_review(db, stored, now=now)
            assert planned.status == "waiting_evidence"
        ready = _event("ready-late", "board-a", "critical", "aggregate_without_attribution")
        ready.raw_alert_snapshot["normalized"].pop("representative_sources_ready", None)
        db.add(
            _source(
                "src-ready-late",
                "ready-late",
                "board-a",
                event_name="RANSOMWARE_ACTIVITY",
                payload={"representativeIds": ["ready-src"]},
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id="ready-late",
                event_type="A2_FILE",
                title="ready",
                severity="critical",
                occurred_at=now,
                creation_source_ref={
                    **ready.creation_source_ref,
                    "source_kind": "alert",
                    "source_object_id": "ready-late",
                },
                current_primary_source_record_id="src-ready-late",
                raw_alert_snapshot=ready.raw_alert_snapshot,
            )
        )
        await db.flush()
        db.add(
            orm.SourceEventLink(
                source_record_id="src-ready-late",
                event_id="ready-late",
                role="primary",
                promotion_status="promoted",
            )
        )
        stored = await db.get(orm.SecurityEvent, "ready-late")
        planned = await plan_readonly_review(db, stored, now=now)
        assert planned.status == "waiting_evidence"
        source = _source("src-ready-src", "ready-src", "board-a", payload={"fileObjectId": "obj"})
        db.add(source)
        result = await recheck_late_evidence(db, source, now=now)
        current = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "ready-late",
                orm.ProbeReadonlyReview.status != "superseded",
            )
        )
        assert current.status == "adopted"
        assert result["completed"] >= 1
        waiting = await db.scalar(
            select(func.count()).select_from(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id.like("wait-%"),
                orm.ProbeReadonlyReview.status == "waiting_evidence",
            )
        )
        assert waiting == 20


@pytest.mark.asyncio
async def test_ingest_returns_accepted_when_recheck_fails(monkeypatch):
    service = EventService.__new__(EventService)
    service._session_factory = object()
    service._store = SimpleNamespace(delete_cached_context=AsyncMock())
    service._investigation_intent = None
    service._post_create_side_effects = AsyncMock()
    service._ingest_with_unique_retry = AsyncMock(
        return_value=_CreateBundle(
            event=None,
            source_record_id="src-ack-1",
            created=False,
            source_object_id="late-a",
        )
    )

    async def boom(*_args, **_kwargs):
        raise RuntimeError("uq_probe_readonly_review_work")

    monkeypatch.setattr("app.services.readonly_review.recheck_source_record", boom)
    result = await EventService.ingest_source_object(service, SimpleNamespace())
    assert result.accepted is True
    assert result.source_record_id == "src-ack-1"
    await asyncio.sleep(0)
