"""第三批：就绪任务不被等待队列堵住，闭案结束工作，指纹恢复可重开，同组只留一份复核。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import func, select

from app.db import models as orm
from app.services.investigation_group import refresh_groups
from app.services.readonly_review import consume_readonly_reviews, plan_readonly_review
from tests.unit.test_investigation_closure_batch3 import (
    BATCH,
    BOOT,
    TENANT,
    _alert_event,
    _connector,
    _source,
)
from tests.unit.test_p1_4_incidents import incident_db as _incident_db
from tests.unit.test_readonly_review_batch4 import _event

incident_db = _incident_db


@pytest.mark.asyncio
async def test_ready_review_runs_after_twenty_waiting_items(incident_db):
    now = datetime.now(UTC)
    async with incident_db() as db, db.begin():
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
        ready = _event("ready-now", "board-a", "critical", "aggregate_without_attribution")
        db.add(
            orm.SecurityEvent(
                event_id="ready-now",
                event_type="A2_FILE",
                title="ready",
                severity="critical",
                occurred_at=now,
                creation_source_ref=ready.creation_source_ref,
                raw_alert_snapshot=ready.raw_alert_snapshot,
            )
        )
        await db.flush()
        stored = await db.get(orm.SecurityEvent, "ready-now")
        planned = await plan_readonly_review(db, stored, now=now)
        assert planned.status == "pending_review"
        result = await consume_readonly_reviews(db, now=now)
        current = await db.scalar(
            select(orm.ProbeReadonlyReview).where(orm.ProbeReadonlyReview.event_id == "ready-now")
        )
        assert current.status == "adopted"
        assert current.attempt_count >= 1
        assert result["completed"] >= 1
        waiting = await db.scalar(
            select(func.count()).select_from(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id.like("wait-%"),
                orm.ProbeReadonlyReview.status == "waiting_evidence",
            )
        )
        assert waiting == 20


@pytest.mark.asyncio
async def test_closed_event_does_not_stay_claimed(incident_db):
    event = _event("crit-closed", "board-a", "critical", "aggregate_without_attribution")
    async with incident_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id="crit-closed",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                status="closed",
                closed_at=datetime.now(UTC),
                creation_source_ref=event.creation_source_ref,
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        stored = await db.get(orm.SecurityEvent, "crit-closed")
        planned = await plan_readonly_review(db, stored)
        assert planned is not None
        first = await consume_readonly_reviews(db)
        second = await consume_readonly_reviews(db)
        current = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "crit-closed"
            )
        )
        assert current.status == "superseded"
        assert current.reason == "event_closed"
        assert current.attempt_count >= 1
        assert first["claimed"] == 0
        assert second["claimed"] == 0


@pytest.mark.asyncio
async def test_fingerprint_restore_reactivates_original_review(incident_db):
    event = _event("crit-fp", "board-a", "critical", "aggregate_without_attribution")
    async with incident_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id="crit-fp",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                creation_source_ref=event.creation_source_ref,
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        stored = await db.get(orm.SecurityEvent, "crit-fp")
        first = await plan_readonly_review(db, stored)
        changed = _event("crit-fp", "board-a", "critical", "aggregate_without_attribution")
        changed.raw_alert_snapshot["normalized"]["verified_object_count"] = 4
        stored.raw_alert_snapshot = changed.raw_alert_snapshot
        second = await plan_readonly_review(db, stored)
        assert second.review_id != first.review_id
        stored.raw_alert_snapshot = event.raw_alert_snapshot
        restored = await plan_readonly_review(db, stored)
        assert restored.review_id == first.review_id
        assert restored.status != "superseded"
        latest = await db.scalar(
            select(orm.ProbeReadonlyReview)
            .where(orm.ProbeReadonlyReview.event_id == "crit-fp")
            .order_by(orm.ProbeReadonlyReview.version.desc())
        )
        current = await consume_readonly_reviews(db, event_id="crit-fp")
        done = await db.get(orm.ProbeReadonlyReview, restored.review_id)
        assert done.status == "adopted"
        assert current["completed"] == 1
        assert latest.review_id in {first.review_id, second.review_id}


@pytest.mark.asyncio
async def test_grouped_events_share_one_readonly_work(incident_db):
    now = datetime.now(UTC)
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        events = []
        for index, event_id in enumerate(("grp-a", "grp-b")):
            source_id = f"src-{event_id}"
            ref = f"{event_id}-obj"
            db.add(
                _source(
                    source_id,
                    event_id,
                    "board-a",
                    event_name="RANSOMWARE_ACTIVITY",
                    payload={"representativeIds": [ref]},
                )
            )
            db.add(
                _source(
                    f"src-{ref}",
                    ref,
                    "board-a",
                    payload={"fileObjectId": "2049:1"},
                )
            )
            event = _alert_event(
                event_id,
                "board-a",
                "critical",
                "ransomware_combined",
                source_id=source_id,
                occurred=now + timedelta(milliseconds=index),
                objects=["2049:1"],
            )
            db.add(event)
            events.append(event)
        await db.flush()
        for event in events:
            db.add(
                orm.SourceEventLink(
                    source_record_id=f"src-{event.event_id}",
                    event_id=event.event_id,
                    role="primary",
                    promotion_status="promoted",
                )
            )
        await refresh_groups(db, TENANT, "board-a")
        planned = []
        for event in events:
            stored = await db.get(orm.SecurityEvent, event.event_id)
            planned.append(await plan_readonly_review(db, stored, now=now))
        keys = {row.object_key for row in planned if row is not None}
        assert len(keys) == 1
        assert await db.scalar(select(func.count()).select_from(orm.ProbeReadonlyReview)) == 1


@pytest.mark.asyncio
async def test_mock_mode_records_local_readonly_engine(incident_db):
    event = _event("crit-local", "board-a", "critical", "aggregate_without_attribution")
    async with incident_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id="crit-local",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                creation_source_ref=event.creation_source_ref,
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        stored = await db.get(orm.SecurityEvent, "crit-local")
        await plan_readonly_review(db, stored)
        result = await consume_readonly_reviews(db, event_id="crit-local")
        current = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "crit-local"
            )
        )
        assert current.status == "adopted"
        assert current.assessment["engine"] == "local_readonly"
        assert result["local_readonly"] == 1
        assert result["model"] == 0


@pytest.mark.asyncio
async def test_configured_model_assessment_is_recorded(incident_db, monkeypatch):
    event = _event("crit-model", "board-a", "critical", "aggregate_without_attribution")

    async def fake_model(_event, readiness):
        return {
            "valid": True,
            "conclusion": "suspicious",
            "automatic_action_allowed": False,
            "include_response_execution": False,
            "engine": "model",
            "model": "unit-model",
            "explanation": "代表来源已齐，写者仍未知",
        }

    monkeypatch.setattr("app.services.readonly_review._model_assessment", fake_model)
    async with incident_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id="crit-model",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                creation_source_ref=event.creation_source_ref,
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        stored = await db.get(orm.SecurityEvent, "crit-model")
        await plan_readonly_review(db, stored)
        result = await consume_readonly_reviews(db, event_id="crit-model")
        current = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "crit-model"
            )
        )
        assert current.assessment["engine"] == "model"
        assert current.assessment["model"] == "unit-model"
        assert result["model"] == 1
        assert result["local_readonly"] == 0
