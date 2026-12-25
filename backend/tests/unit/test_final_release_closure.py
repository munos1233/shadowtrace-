"""终版闭环回归测试：覆盖 P0-1、P1-1~4 与 P2 全部残余缺陷修复。"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import event as sa_event
from sqlalchemy import func, literal, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker

from app.api.v1 import incidents
from app.core.auth import ROLE_ANALYST, Principal
from app.db import models as orm
from app.services import event_alert_groups as board
from app.services import file_activity_case as fac
from app.services import investigation_queue
from app.services.investigation_group import refresh_groups, sync_groups_if_needed
from app.services.readonly_review import (
    _model_assessment,
    citing_events,
    consume_readonly_reviews,
    consume_readonly_reviews_detached,
    plan_readonly_review,
    recheck_late_evidence,
)
from tests.unit.test_file_activity_batch1 import DIR, START as FAC_START, _plain_record
from tests.unit.test_investigation_closure_batch3 import (
    TENANT,
    _alert_event,
    _connector,
    _source,
)
from tests.unit.test_p1_4_incidents import incident_db as _incident_db
from tests.unit.test_query_performance_batch4 import _src
from tests.unit.test_readonly_review_batch4 import _event

incident_db = _incident_db


def _autoflush_false_factory(incident_db):
    return async_sessionmaker(
        incident_db.kw["bind"], expire_on_commit=False, autoflush=False
    )


@pytest.mark.asyncio
async def test_citing_events_isolates_devices_on_shared_source_object_id(incident_db):
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        db.add(_connector("board-b"))
        src_a = _source("src-a-shared", "shared-obj-1", "board-a")
        src_b = _source("src-b-shared", "shared-obj-1", "board-b")
        db.add_all([src_a, src_b])
        db.add(
            orm.SecurityEvent(
                event_id="evt-a-1",
                event_type="A2_FILE",
                title="A",
                severity="critical",
                creation_source_ref={
                    "source_tenant_id": TENANT,
                    "connector_id": "board-a",
                    "source_product": "ohos_edr_probe",
                    "source_object_id": "shared-obj-1",
                },
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id="evt-b-1",
                event_type="A2_FILE",
                title="B",
                severity="critical",
                creation_source_ref={
                    "source_tenant_id": TENANT,
                    "connector_id": "board-b",
                    "source_product": "ohos_edr_probe",
                    "source_object_id": "shared-obj-1",
                },
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id="evt-other-tenant",
                event_type="A2_FILE",
                title="T2",
                severity="critical",
                creation_source_ref={
                    "source_tenant_id": "other-tenant",
                    "connector_id": "board-a",
                    "source_product": "ohos_edr_probe",
                    "source_object_id": "shared-obj-1",
                },
            )
        )
        await db.flush()
        matched = await citing_events(db, src_a)
        assert [row.event_id for row in matched] == ["evt-a-1"]


@pytest.mark.asyncio
async def test_model_assessment_adopts_insufficient_and_rejects_empty_timeline(
    monkeypatch,
):
    from app.services import probe_review, readonly_review
    from app.adapters.ohos_probe import timeline as tl

    monkeypatch.setattr(
        readonly_review,
        "get_settings",
        lambda: SimpleNamespace(
            llm_mode="openai_compatible",
            budget_enabled=False,
            global_token_budget=100_000,
            event_token_budget=10_000,
            per_agent_token_cap=10_000,
            event_cost_budget_usd=5.0,
        ),
    )
    event = _event("evt-llm", "board-a", "critical", "aggregate_without_attribution")
    readiness = readonly_review.SourceReadiness(expected=2, arrived=2, conflict=0, ready=True)

    # Empty timeline must raise instead of silently falling back to local_readonly.
    monkeypatch.setattr(tl, "read_probe_timeline", AsyncMock(return_value=None))
    with pytest.raises(RuntimeError, match="probe_timeline_unavailable"):
        await _model_assessment(event, readiness)

    # Valid model output with honest "insufficient" conclusion must be valid (adopted).
    fake_timeline = SimpleNamespace(entries=[(SimpleNamespace(), SimpleNamespace())])
    monkeypatch.setattr(tl, "read_probe_timeline", AsyncMock(return_value=fake_timeline))
    monkeypatch.setattr(probe_review, "snapshot", lambda *a, **kw: ({}, set()))
    monkeypatch.setattr(
        probe_review,
        "assess",
        AsyncMock(
            return_value={
                "conclusion": "insufficient",
                "model": "deepseek-flash",
                "explanation": "弱归因证据不足",
                "alternative": "正常备份",
                "next_check": "核对写入进程",
                "references": [1],
            }
        ),
    )
    fake_client = SimpleNamespace(aclose=AsyncMock())
    monkeypatch.setattr(
        "app.core.llm.factory.get_llm_client", lambda **kw: fake_client
    )
    monkeypatch.setattr(
        "app.api.v1.deps._get_wm",
        AsyncMock(return_value=SimpleNamespace(for_writer=lambda *_: None)),
    )
    monkeypatch.setattr("app.api.v1.deps._get_redis", lambda: None)

    result = await _model_assessment(event, readiness)
    assert result is not None
    assert result["valid"] is True
    assert result["conclusion"] == "insufficient"
    assert result["references"] == [1]
    assert result["engine"] == "model"
    assert result["model"] == "deepseek-flash"
    fake_client.aclose.assert_awaited_once()


@pytest.mark.asyncio
async def test_detached_consume_releases_lock_before_model_call(incident_db, monkeypatch):
    factory = _autoflush_false_factory(incident_db)
    event = _event("crit-detached", "board-a", "critical", "aggregate_without_attribution")
    async with factory() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id="crit-detached",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                creation_source_ref=event.creation_source_ref,
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        await db.flush()
        stored = await db.get(orm.SecurityEvent, "crit-detached")
        await plan_readonly_review(db, stored)

    observed_during_call: dict = {}

    async def fake_model(ev, readiness):
        # Verify row is already committed as in_progress in another session (no open writer lock).
        async with factory() as check:
            row = await check.scalar(
                select(orm.ProbeReadonlyReview).where(
                    orm.ProbeReadonlyReview.event_id == ev.event_id
                )
            )
            observed_during_call["status"] = row.status
        return {
            "valid": readiness.ready and readiness.conflict == 0,
            "conclusion": "insufficient",
            "engine": "model",
            "model": "deepseek-flash",
            "explanation": "只读核验完成",
            "references": [1],
        }

    monkeypatch.setattr("app.services.readonly_review._model_assessment", fake_model)
    stats = await consume_readonly_reviews_detached(factory, event_id="crit-detached")
    assert observed_during_call["status"] == "in_progress"
    assert stats["completed"] == 1
    assert stats["model"] == 1
    async with factory() as db:
        row = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "crit-detached"
            )
        )
        assert row.status == "adopted"
        assert row.assessment["engine"] == "model"


@pytest.mark.asyncio
async def test_group_merge_supersedes_single_review_and_ui_surfaces_group_review(incident_db):
    now = datetime.now(UTC)
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        for idx, eid in enumerate(("m-a", "m-b")):
            db.add(
                _source(
                    f"src-{eid}",
                    eid,
                    "board-a",
                    event_name="RANSOMWARE_ACTIVITY",
                    payload={"representativeIds": [f"{eid}-rep"]},
                )
            )
            db.add(
                _source(
                    f"src-{eid}-rep",
                    f"{eid}-rep",
                    "board-a",
                    payload={"fileObjectId": "2049:99"},
                )
            )
            db.add(
                _alert_event(
                    eid,
                    "board-a",
                    "critical",
                    "ransomware_combined",
                    source_id=f"src-{eid}",
                    occurred=now + timedelta(milliseconds=idx),
                    objects=["2049:99"],
                )
            )
        await db.flush()
        # Plan E1 BEFORE grouping to create a single-event review.
        ev_a = await db.get(orm.SecurityEvent, "m-a")
        pre = await plan_readonly_review(db, ev_a, now=now)
        assert pre.object_key == "board-a:m-a"
        # Now merge into a group and re-plan E2.
        await refresh_groups(db, TENANT, "board-a")
        ev_b = await db.get(orm.SecurityEvent, "m-b")
        grouped = await plan_readonly_review(db, ev_b, now=now)
        assert grouped.object_key.startswith("board-a:group:")
        await db.flush()
        refreshed_pre = await db.get(orm.ProbeReadonlyReview, pre.review_id)
        assert refreshed_pre.status == "superseded"
        assert refreshed_pre.reason == "merged_into_group"
        await consume_readonly_reviews(db, now=now, event_id="m-b")

        item = SimpleNamespace(
            incident_id="alert-m-a",
            event_id="m-a",
            device_id="board-a",
            publication_version=1,
            title="combined",
            initial_grade="critical",
            probe_grade="critical",
            assessment={},
            risk_score=90,
            first_seen=now,
            last_seen=now,
        )
        payloads = await incidents._alert_payloads_in_session(db, [(item, {})])
        assert payloads[0]["readonly_review"] is not None
        assert payloads[0]["readonly_review"]["status"] == "adopted"


@pytest.mark.asyncio
async def test_active_in_progress_leases_do_not_starve_pending_review(incident_db):
    now = datetime.now(UTC)
    async with incident_db() as db, db.begin():
        for idx in range(20):
            ev = _event(f"busy-{idx}", "board-a", "critical", "aggregate_without_attribution")
            db.add(
                orm.SecurityEvent(
                    event_id=ev.event_id,
                    event_type="A2_FILE",
                    title="busy",
                    severity="critical",
                    occurred_at=now - timedelta(seconds=60 - idx),
                    creation_source_ref=ev.creation_source_ref,
                    raw_alert_snapshot=ev.raw_alert_snapshot,
                )
            )
            await db.flush()
            planned = await plan_readonly_review(
                db, await db.get(orm.SecurityEvent, ev.event_id), now=now
            )
            planned.status = "in_progress"
            planned.claim_owner = "other-worker"
            planned.claim_expires_at = now + timedelta(seconds=25)
        ready = _event("ready-after-busy", "board-a", "critical", "aggregate_without_attribution")
        db.add(
            orm.SecurityEvent(
                event_id="ready-after-busy",
                event_type="A2_FILE",
                title="ready",
                severity="critical",
                occurred_at=now,
                creation_source_ref=ready.creation_source_ref,
                raw_alert_snapshot=ready.raw_alert_snapshot,
            )
        )
        await db.flush()
        await plan_readonly_review(
            db, await db.get(orm.SecurityEvent, "ready-after-busy"), now=now
        )
        stats = await consume_readonly_reviews(db, now=now)
        assert stats["claimed"] == 1
        assert stats["completed"] == 1
        done = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "ready-after-busy"
            )
        )
        assert done.status == "adopted"


@pytest.mark.asyncio
async def test_sync_groups_if_needed_detects_close_and_late_source(incident_db):
    now = datetime.now(UTC)
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        for eid in ("sg-1", "sg-2"):
            db.add(
                _source(
                    f"src-{eid}",
                    eid,
                    "board-a",
                    event_name="RANSOMWARE_ACTIVITY",
                    payload={"representativeIds": [f"{eid}-rep"]},
                )
            )
            db.add(
                _alert_event(
                    eid,
                    "board-a",
                    "critical",
                    "ransomware_combined",
                    source_id=f"src-{eid}",
                    occurred=now - timedelta(minutes=5),
                    objects=["2049:7"],
                )
            )
        await db.flush()
        # Seed a newer unrelated group so latest_group > latest_event.
        db.add(
            orm.ProbeInvestigationGroup(
                group_id="igrp-newer",
                source_tenant_id=TENANT,
                device_id="board-a",
                boot_id="11111111-2222-3333-4444-555555555555",
                batch_key="newer",
                primary_event_id="sg-1",
                member_event_ids=["sg-1", "other"],
                object_ids=["2049:7"],
                split=False,
                version=1,
            )
        )
        await db.flush()
    async with incident_db() as db, db.begin():
        # Add late representative sources in a subsequent transaction after newer group existed.
        db.add(_source("src-sg-1-rep", "sg-1-rep", "board-a", payload={"fileObjectId": "2049:7"}))
        db.add(_source("src-sg-2-rep", "sg-2-rep", "board-a", payload={"fileObjectId": "2049:7"}))
    changed = await sync_groups_if_needed(incident_db, TENANT, "board-a")
    assert changed >= 1
    async with incident_db() as db, db.begin():
        ev = await db.get(orm.SecurityEvent, "sg-1")
        ev.status = "closed"
        ev.closed_at = datetime.now(UTC) + timedelta(seconds=10)
        ev.updated_at = datetime.now(UTC) + timedelta(seconds=10)
    await sync_groups_if_needed(incident_db, TENANT, "board-a")
    async with incident_db() as db:
        groups = list(await db.scalars(select(orm.ProbeInvestigationGroup)))
        assert len(groups) == 0


@pytest.mark.asyncio
async def test_investigation_queue_executes_combined_once(incident_db):
    principal = Principal(subject="analyst", tenant_id=TENANT, roles=[ROLE_ANALYST])
    combined = select(
        literal("alert-1").label("incident_id"),
        literal("alert").label("family"),
        literal(False).label("closed"),
        literal(False).label("escalated"),
        literal(False).label("late"),
        literal(90).label("score"),
        literal(datetime.now(UTC)).label("last_seen"),
        literal(1).label("version"),
        literal("open").label("state"),
        literal(1).label("revision"),
    ).subquery()
    sqls: list[str] = []

    def _capture(_conn, _cursor, statement, *_args):
        if "WITH authorized AS" in statement:
            sqls.append(statement)

    engine = incident_db.kw["bind"]
    sa_event.listen(engine.sync_engine, "before_cursor_execute", _capture)
    try:
        async with incident_db() as db, db.begin():
            page_ids, counts, _token, _changed = await investigation_queue.page_of(
                db,
                combined,
                principal=principal,
                devices=frozenset({"board-a"}),
                filters={},
                page=1,
                size=20,
                token=None,
            )
        assert page_ids == ["alert-1"]
        assert counts == (0, 0, 1)
        assert len(sqls) == 1
    finally:
        sa_event.remove(engine.sync_engine, "before_cursor_execute", _capture)


@pytest.mark.asyncio
async def test_recheck_unrelated_source_skips_refresh_groups(incident_db, monkeypatch):
    called = False

    async def _spy(*_a, **_kw):
        nonlocal called
        called = True
        return 0

    monkeypatch.setattr("app.services.investigation_group.refresh_groups", _spy)
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        plain = _src("plain-fork", "plain-fork", event_name="PROC_FORK")
        db.add(plain)
        result = await recheck_late_evidence(db, plain)
        assert result["planned"] == 0
        assert called is False


@pytest.mark.asyncio
async def test_unstamped_telemetry_floor_bucket_weight_and_members(incident_db):
    ts = datetime(2026, 12, 25, 10, 7, 0, tzinfo=UTC)
    expected_bucket = int(ts.timestamp()) // board.BUCKET_SECONDS
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        row = _src("unstamped-1", "unstamped-1", at=ts, event_name="PROC_EXEC", weight=50)
        db.add(row)
        await db.flush()
        await db.execute(
            text(
                "UPDATE source_object SET board_seen_at = NULL, board_last_at = NULL, "
                "board_bucket = NULL, board_weight = NULL, board_clock_segment = NULL "
                "WHERE source_record_id = 'unstamped-1'"
            )
        )
    scope = (TENANT, frozenset({"board-a"}))
    async with incident_db() as db:
        groups = await board.list_groups(
            db, scope, board.GroupFilters(category="telemetry", page_size=20, include_total=True)
        )
        assert groups.total == 1
        item = groups.items[0]
        assert int(item.group_id.split(".")[1]) == expected_bucket
        assert item.occurrence_count == 50
        members = await board.list_members(
            db, scope, board.BoardFilters(page=1, page_size=20), item.group_id
        )
        assert members.total == 1
        assert members.items[0].event_id == "unstamped-1"


def test_writer_full_view_does_not_truncate_single_object_above_eight():
    rows = [
        _plain_record(
            idx,
            FAC_START,
            pid=100 + idx,
            process_start_ticks=200 + idx,
            process_exec_generation=1,
            process_observer_id=f"obs-{idx}",
            writer_attribution="kernel_event",
            object_id="2049:single",
        )
        for idx in range(1, 12)
    ]
    preview = fac.writer_attribution(rows, preview=True)
    full = fac.writer_attribution(rows, preview=False)
    assert len(preview["candidates"]) == 8
    assert len(full["candidates"]) == 11


def test_evidence_records_do_not_fake_source_record_id_and_check_subset():
    members = [
        {
            "observation_id": "obs-1",
            "source_object_id": "ext-src-1",
            "source_record_id": None,
            "object_id": "obj-1",
            "observed_at": FAC_START,
            "kind": "close_write",
        }
    ]
    _vals, src_recs = fac._evidence_records("sources", members)
    _vals, obs_recs = fac._evidence_records("observations", members)
    assert src_recs[0]["source_record_id"] is None
    assert obs_recs[0]["source_record_id"] is None

    case = SimpleNamespace(
        observation_count=1,
        source_object_count=1,
        object_count=1,
        observation_ids=["wrong-obs"],
        source_object_ids=["ext-src-1"],
        object_ids=["obj-1"],
    )
    assert fac._published_counts_match(case, members) is False


@pytest.mark.asyncio
async def test_dirty_bucket_telemetry_uses_stamped_columns_without_normalized_jsonb(incident_db):
    from sqlalchemy.dialects import postgresql

    ts = datetime(2026, 12, 25, 10, 7, 0, tzinfo=UTC)
    scope = (TENANT, frozenset({"board-a"}))
    filters = board.GroupFilters(category="telemetry", page=1, page_size=20, include_total=True)
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        row = _src("dirty-1", "dirty-1", at=ts, event_name="PROC_EXEC", weight=7)
        db.add(row)
        await db.flush()
        bucket = int(row.board_bucket)
        c = board._telemetry_rows(
            scope, filters, bucket_keys=[(TENANT, "board-a", bucket)], include_unstamped=False
        ).c
        compiled = str(
            select(*board.telemetry_key_columns(c)).compile(
                dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}
            )
        )
        assert "board_seen_at IS NOT NULL" in compiled
        assert "source_object.normalized" not in compiled
        fast_items = await board._telemetry_live_buckets(
            db, scope, filters, [(TENANT, "board-a", bucket)]
        )
        live_page = await board.list_telemetry_groups_live(db, scope, filters)
        assert len(fast_items) == len(live_page.items) == 1
        assert fast_items[0].group_id == live_page.items[0].group_id
        assert fast_items[0].occurrence_count == live_page.items[0].occurrence_count == 7


@pytest.mark.asyncio
async def test_waiting_evidence_updates_arrived_in_place_without_version_churn(incident_db):
    factory = _autoflush_false_factory(incident_db)
    now = datetime.now(UTC)
    rep_ids = [f"churn-rep-{i}" for i in range(5)]
    event = _event("crit-churn", "board-a", "critical", "aggregate_without_attribution")
    event.raw_alert_snapshot["normalized"].pop("representative_sources_ready", None)
    async with factory() as db, db.begin():
        db.add(_connector("board-a"))
        db.add(
            _source(
                "src-crit-churn",
                "crit-churn",
                "board-a",
                event_name="RANSOMWARE_ACTIVITY",
                payload={"representativeIds": rep_ids},
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id="crit-churn",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                occurred_at=now,
                creation_source_ref={
                    **event.creation_source_ref,
                    "source_kind": "alert",
                    "source_object_id": "crit-churn",
                },
                current_primary_source_record_id="src-crit-churn",
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        await db.flush()
        db.add(
            orm.SourceEventLink(
                source_record_id="src-crit-churn",
                event_id="crit-churn",
                role="primary",
                promotion_status="promoted",
            )
        )
        stored = await db.get(orm.SecurityEvent, "crit-churn")
        planned = await plan_readonly_review(db, stored, now=now)
        assert planned.status == "waiting_evidence"
        assert planned.snapshot["arrived"] == 0

    for idx, rep_id in enumerate(rep_ids[:4], start=1):
        async with factory() as db, db.begin():
            src = _source(f"src-{rep_id}", rep_id, "board-a", payload={"fileObjectId": f"obj-{idx}"})
            db.add(src)
            await recheck_late_evidence(db, src, now=now)
            rows = list(
                await db.scalars(
                    select(orm.ProbeReadonlyReview).where(
                        orm.ProbeReadonlyReview.event_id == "crit-churn"
                    )
                )
            )
            assert len(rows) == 1
            assert rows[0].status == "waiting_evidence"
            assert rows[0].snapshot["arrived"] == idx

    async with factory() as db, db.begin():
        last = _source(f"src-{rep_ids[4]}", rep_ids[4], "board-a", payload={"fileObjectId": "obj-5"})
        db.add(last)
        await recheck_late_evidence(db, last, now=now)
        rows = list(
            await db.scalars(
                select(orm.ProbeReadonlyReview)
                .where(orm.ProbeReadonlyReview.event_id == "crit-churn")
                .order_by(orm.ProbeReadonlyReview.version)
            )
        )
        assert len(rows) == 2
        assert [r.status for r in rows] == ["superseded", "adopted"]
        assert rows[1].snapshot["arrived"] == 5
