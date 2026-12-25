"""201daf7 深度复审全量收口回归测试（租约 fencing、队列反饥饿、恢复、口径统一、分组水位、跨域快照、scoped 推送、脏桶分页）。"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.dialects import postgresql

from app.core import probe_access, socketio_events, socketio_manager
from app.core.auth import Principal, can_join_global_broadcast
from app.core.socketio_events import GLOBAL_ROOM, SCOPED_ROOM, SOCKETIO_NAMESPACE
from app.core.socketio_manager import SocketIOManager
from app.db import models as orm
from app.services import event_alert_groups as board
from app.services import file_activity_case as fac
from app.services import investigation_group as groups
from app.services import readonly_review as rr
from tests.unit.test_file_activity_batch1 import START as FILE_START, _plain_record
from tests.unit.test_investigation_closure_batch3 import (
    BOOT,
    OTHER_BOOT,
    TENANT,
    _connector,
    _seed_stage,
    _source,
)
from tests.unit.test_late_evidence_ack import _production_factory, _seed_waiting_alert
from tests.unit.test_p1_4_incidents import incident_db as _incident_db
from tests.unit.test_query_performance_batch4 import _src
from tests.unit.test_readonly_review_batch4 import _event
from tests.unit.test_transfer_scope import MIB, fact, verdict

incident_db = _incident_db


def _critical(eid: str) -> orm.SecurityEvent:
    ev = _event(eid, "board-a", "critical", "aggregate_without_attribution")
    return orm.SecurityEvent(
        event_id=eid,
        event_type="A2_FILE",
        title="combined",
        severity="critical",
        creation_source_ref=ev.creation_source_ref,
        raw_alert_snapshot=ev.raw_alert_snapshot,
        occurred_at=datetime.now(UTC),
    )


@pytest.mark.asyncio
async def test_lease_fencing_prevents_stale_publish_and_stale_fail(incident_db, monkeypatch):
    monkeypatch.setattr(
        rr,
        "get_settings",
        lambda: SimpleNamespace(llm_mode="mock", readonly_review_enabled=True),
    )
    factory = _production_factory(incident_db)
    async with factory() as db, db.begin():
        ev = _critical("fence-1")
        db.add(ev)
        await db.flush()
        await rr.plan_readonly_review(db, ev)

    now = datetime.now(UTC)
    entered, release = asyncio.Event(), asyncio.Event()
    calls: list[str] = []

    async def stub(ev, _ready):
        calls.append(ev.event_id)
        if len(calls) == 1:
            entered.set()
            await release.wait()
            return {"valid": True, "conclusion": "suspicious", "engine": "old_worker"}
        return {"valid": True, "conclusion": "insufficient", "engine": "new_worker"}

    monkeypatch.setattr(rr, "_model_assessment", stub)
    old_task = asyncio.create_task(
        rr.consume_readonly_reviews_detached(factory, owner="old", now=now)
    )
    try:
        await asyncio.wait_for(entered.wait(), 4)
        new_stats = await rr.consume_readonly_reviews_detached(
            factory, owner="new", now=now + timedelta(seconds=rr.CLAIM_SECONDS + 1)
        )
        assert new_stats["completed"] == 1
    finally:
        release.set()
        old_stats = await old_task

    assert old_stats["completed"] == 0
    async with factory() as db:
        row = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "fence-1"
            )
        )
        assert row.status == "adopted"
        assert row.assessment["engine"] == "new_worker"
        assert row.attempt_count == 1


@pytest.mark.asyncio
async def test_stale_failure_does_not_clear_new_owner_lease(incident_db, monkeypatch):
    monkeypatch.setattr(
        rr,
        "get_settings",
        lambda: SimpleNamespace(llm_mode="mock", readonly_review_enabled=True),
    )
    factory = _production_factory(incident_db)
    async with factory() as db, db.begin():
        ev = _critical("fence-fail")
        db.add(ev)
        await db.flush()
        await rr.plan_readonly_review(db, ev)

    now = datetime.now(UTC)
    entered, release = asyncio.Event(), asyncio.Event()
    count = 0

    async def stub(_ev, _ready):
        nonlocal count
        count += 1
        if count == 1:
            entered.set()
            await release.wait()
            raise RuntimeError("stale boom")
        return {"valid": True, "conclusion": "insufficient", "engine": "fresh"}

    monkeypatch.setattr(rr, "_model_assessment", stub)
    old_task = asyncio.create_task(
        rr.consume_readonly_reviews_detached(factory, owner="old", now=now)
    )
    try:
        await asyncio.wait_for(entered.wait(), 4)
        # Second worker claims with a fresh fencing token and holds the lease.
        async with factory() as db, db.begin():
            jobs, _stats = await rr._claim_readonly_jobs(
                db,
                current=now + timedelta(seconds=rr.CLAIM_SECONDS + 1),
                owner="new",
                limit=5,
                event_id="fence-fail",
            )
            assert len(jobs) == 1
            new_token = jobs[0][2]
    finally:
        release.set()
        await old_task

    async with factory() as db:
        row = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "fence-fail"
            )
        )
        assert row.status == "in_progress"
        assert row.claim_owner == new_token
        assert row.attempt_count == 0


@pytest.mark.asyncio
async def test_downgrade_during_model_call_and_20_obsolete_rows(incident_db, monkeypatch):
    monkeypatch.setattr(
        rr,
        "get_settings",
        lambda: SimpleNamespace(llm_mode="mock", readonly_review_enabled=True),
    )
    factory = _production_factory(incident_db)
    async with factory() as db, db.begin():
        ev = _critical("down-1")
        db.add(ev)
        await db.flush()
        await rr.plan_readonly_review(db, ev)

    async def downgrade_stub(ev, _ready):
        async with factory() as db, db.begin():
            stored = await db.get(orm.SecurityEvent, ev.event_id)
            stored.severity = "medium"
        return {"valid": True, "conclusion": "suspicious", "engine": "stub"}

    monkeypatch.setattr(rr, "_model_assessment", downgrade_stub)
    stats = await rr.consume_readonly_reviews_detached(factory, event_id="down-1")
    assert stats["completed"] == 0
    async with factory() as db:
        row = await db.scalar(
            select(orm.ProbeReadonlyReview).where(orm.ProbeReadonlyReview.event_id == "down-1")
        )
        assert row.status == "superseded"

    monkeypatch.setattr(rr, "_model_assessment", AsyncMock(return_value=None))
    async with factory() as db, db.begin():
        for i in range(20):
            ev = _critical(f"obs-{i}")
            db.add(ev)
            await db.flush()
            await rr.plan_readonly_review(db, ev)
            ev.severity = "medium"
        ready = _critical("ready-21")
        db.add(ready)
        await db.flush()
        await rr.plan_readonly_review(db, ready)

    round1 = await rr.consume_readonly_reviews_detached(factory)
    assert round1["completed"] == 1
    async with factory() as db:
        done = await db.scalar(
            select(orm.ProbeReadonlyReview).where(orm.ProbeReadonlyReview.event_id == "ready-21")
        )
        assert done.status == "adopted"


@pytest.mark.asyncio
async def test_human_todo_recovers_without_memory_notification(incident_db, monkeypatch):
    monkeypatch.setattr(
        rr,
        "get_settings",
        lambda: SimpleNamespace(llm_mode="mock", readonly_review_enabled=True),
    )
    factory = _production_factory(incident_db)
    event = await _seed_waiting_alert(factory)
    await rr.consume_readonly_reviews_detached(
        factory, now=event.occurred_at + timedelta(seconds=31)
    )
    async with factory() as db:
        first = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == event.event_id
            )
        )
        assert first.status == "human_todo"

    async with factory() as db, db.begin():
        for suf in ("a", "b"):
            db.add(
                _source(
                    f"src-late-{suf}",
                    f"late-{suf}",
                    "board-a",
                    payload={"fileObjectId": f"obj-{suf}"},
                )
            )
    recovered = await rr.consume_readonly_reviews_detached(
        factory, now=event.occurred_at + timedelta(minutes=2)
    )
    assert recovered["completed"] == 1
    async with factory() as db:
        active = list(
            await db.scalars(
                select(orm.ProbeReadonlyReview).where(
                    orm.ProbeReadonlyReview.event_id == event.event_id,
                    orm.ProbeReadonlyReview.status != "superseded",
                )
            )
        )
        assert len(active) == 1
        assert active[0].status == "adopted"


@pytest.mark.asyncio
async def test_split_survives_third_member_and_state_ignores_unrelated_source(incident_db):
    factory = _production_factory(incident_db)
    async with factory() as db, db.begin():
        db.add(_connector("board-a"))
        for eid in ("a", "b"):
            await _seed_stage(
                db,
                event_id=eid,
                device="board-a",
                severity="critical",
                rule="ransomware_combined",
                objects=["2049:1"],
                refs=[f"{eid}-ref"],
                occurred=datetime.now(UTC),
            )
        await db.flush()
        await groups.refresh_groups(db, TENANT, "board-a")
        split = await groups.split_group(db, TENANT, "a")
        assert split and split.split

    # Adding unrelated source must NOT mark probe_investigation_group_state dirty.
    async with factory() as db, db.begin():
        db.add(_source("src-plain", "plain-1", "board-a", payload={"fileObjectId": "2049:999"}))
    async with factory() as db:
        state = await db.get(orm.ProbeInvestigationGroupState, (TENANT, "board-a"))
        assert state.dirty_seq == state.synced_seq

    # Adding third member C must NOT re-merge manually split A and B.
    async with factory() as db, db.begin():
        await _seed_stage(
            db,
            event_id="c",
            device="board-a",
            severity="critical",
            rule="ransomware_combined",
            objects=["2049:1"],
            refs=["c-ref"],
            occurred=datetime.now(UTC),
        )
    await groups.sync_groups_if_needed(factory, TENANT, "board-a")
    async with factory() as db:
        rows = list(await db.scalars(select(orm.ProbeInvestigationGroup)))
        assert not any(not g.split and {"a", "b"} <= set(g.member_event_ids) for g in rows)

    # Revising a watched representative source MUST mark state dirty and trigger recompute.
    async with factory() as db, db.begin():
        ref = await db.get(orm.SourceObject, "src-b-ref")
        ref.current_state_version = 2
    async with factory() as db:
        state = await db.get(orm.ProbeInvestigationGroupState, (TENANT, "board-a"))
        assert state.dirty_seq > state.synced_seq
    await groups.sync_groups_if_needed(factory, TENANT, "board-a")
    async with factory() as db:
        state = await db.get(orm.ProbeInvestigationGroupState, (TENANT, "board-a"))
        assert state.dirty_seq == state.synced_seq


@pytest.mark.asyncio
async def test_group_rejects_mismatched_rep_boot(incident_db):
    factory = _production_factory(incident_db)
    async with factory() as db, db.begin():
        db.add(_connector("board-a"))
        for eid in ("ba", "bb"):
            await _seed_stage(
                db,
                event_id=eid,
                device="board-a",
                severity="critical",
                rule="ransomware_combined",
                objects=["2049:1"],
                refs=[f"{eid}-ref"],
                occurred=datetime.now(UTC),
            )
        ref = await db.get(orm.SourceObject, "src-bb-ref")
        ref.raw_payload = {**ref.raw_payload, "bootId": OTHER_BOOT}
        ref.normalized = {**ref.normalized, "boot_id": OTHER_BOOT}
        await db.flush()
        await groups.refresh_groups(db, TENANT, "board-a")
    async with factory() as db:
        assert await db.scalar(select(func.count()).select_from(orm.ProbeInvestigationGroup)) == 0


def test_file_pairs_and_writer_content_stamp():
    for variant in ("stamp", "reverse_after", "wrong_type", "wrong_path"):
        w = _plain_record(1, FILE_START, fileContentStamp="4096:100:1")
        m = _plain_record(
            2,
            FILE_START + timedelta(milliseconds=2),
            object_id=w["object_id"],
            fileContentStamp="4096:100:2" if variant == "stamp" else "4096:100:1",
            source_event_name="FILE_CLOSE_WRITE" if variant == "wrong_type" else "FILE_MOVED_TO",
            fromPath=w["path"] + (".other" if variant == "wrong_path" else ""),
        )
        m["kind"] = "write" if variant == "wrong_type" else "rename"
        if variant == "reverse_after":
            w["path"] = m["path"]
        signal = {
            "highEntropyIds": [w["source_object_id"]],
            "representativeIds": [w["source_object_id"], m["source_object_id"]],
            "objectPairs": [
                {
                    "writeId": w["source_object_id"],
                    "moveId": m["source_object_id"],
                    "writeAfterMove": variant == "reverse_after",
                }
            ],
        }
        assert fac._verified_objects(signal, [w, m]) == 0, variant

    first = _plain_record(
        1,
        FILE_START,
        pid=42,
        process_start_ticks=101,
        process_exec_generation=1,
        process_observer_id="4-8",
        writer_attribution="kernel_event",
        fileContentStamp="4096:100:1",
    )
    second = _plain_record(
        2,
        FILE_START + timedelta(milliseconds=2),
        object_id=first["object_id"],
        fileContentStamp="4096:100:2",
    )
    assert fac.writer_attribution([first, second])["strength"] != "confirmed"


def test_cumulative_snapshot_ignores_trust_label_change():
    login, read = fact("login", 0), fact("read", 10)
    meta = dict(volume_kind="snapshot", transfer_ref="tr", upload_bytes=MIB)
    for before in ("new", "unknown"):
        old = fact("u0", 9, **meta, destination_trust=before)
        same_bytes = fact("u1", 13, **meta, destination_trust="new")
        assert verdict(login, read, old, same_bytes) is None
        assert verdict(login, read, same_bytes, old) is None


@pytest.mark.asyncio
async def test_scoped_socketio_delivers_only_authorized_device_events(
    incident_db, tmp_path, monkeypatch
):
    event_a = "evt-20261225-0123456789abcdef0123456789abcdef"
    event_b = "evt-20261225-fedcba9876543210fedcba9876543210"
    async with incident_db() as db, db.begin():
        for eid, dev in ((event_a, "board-a"), (event_b, "board-b")):
            db.add(
                orm.SecurityEvent(
                    event_id=eid,
                    event_type="A1_PROCESS",
                    status="new",
                    severity="high",
                    title=dev,
                    creation_source_ref={
                        "source_product": "ohos_edr_probe",
                        "source_tenant_id": TENANT,
                        "connector_id": dev,
                        "source_kind": "alert",
                        "source_object_id": eid,
                    },
                )
            )
    path = tmp_path / "policy.json"
    path.write_text(
        json.dumps(
            {
                "tenant_id": TENANT,
                "devices": ["board-a", "board-b"],
                "subjects": {
                    "alice": {"read": ["board-a"]},
                    "bob": {"read": ["board-b"]},
                },
            }
        )
    )
    monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(path))
    monkeypatch.setattr(probe_access, "get_session_factory", lambda: incident_db)
    monkeypatch.setattr(socketio_manager, "_active_manager", None)

    alice = Principal(subject="alice", roles=["analyst"], tenant_id=TENANT)
    bob = Principal(subject="bob", roles=["analyst"], tenant_id=TENANT)
    assert not can_join_global_broadcast(alice)

    manager = SocketIOManager(AsyncMock())
    sio = manager.sio
    sent = AsyncMock()
    monkeypatch.setattr(manager, "_increment_sequence", AsyncMock(return_value=1))
    monkeypatch.setattr(sio, "_send_eio_packet", sent)

    sids = {}
    for name, principal in (("alice", alice), ("bob", bob)):
        sid = await sio.manager.connect(name, SOCKETIO_NAMESPACE)
        sids[name] = sid
        manager._sessions.register(sid, principal, None)
        await sio.handlers[SOCKETIO_NAMESPACE]["join_global"](sid, {})
        rooms = sio.rooms(sid, namespace=SOCKETIO_NAMESPACE)
        assert SCOPED_ROOM in rooms and GLOBAL_ROOM not in rooms

    def _envelope(eid: str) -> bytes:
        return json.dumps(
            {
                "message_type": "event_created",
                "timestamp": datetime.now(UTC).isoformat(),
                "payload": {
                    "event_id": eid,
                    "severity": "high",
                    "event_type": "A1_PROCESS",
                    "source_product": "ohos_edr_probe",
                    "created_at": datetime.now(UTC).isoformat(),
                },
            }
        ).encode()

    sent.reset_mock()
    await manager._dispatch(f"shadowtrace:events:{event_a}".encode(), _envelope(event_a))
    received_a = [c.args[0] for c in sent.await_args_list if event_a in str(c.args[1].data)]
    assert received_a == ["alice"]

    sent.reset_mock()
    await manager._dispatch(f"shadowtrace:events:{event_b}".encode(), _envelope(event_b))
    received_b = [c.args[0] for c in sent.await_args_list if event_b in str(c.args[1].data)]
    assert received_b == ["bob"]

    # Policy corruption fails closed.
    path.write_text("{")
    sent.reset_mock()
    await manager._dispatch(f"shadowtrace:events:{event_a}".encode(), _envelope(event_a))
    assert sent.await_args_list == []


@pytest.mark.asyncio
async def test_dirty_bucket_paged_and_raw_cursor_range_bound(incident_db):
    base = datetime(2026, 12, 25, 10, 0, 0, tzinfo=UTC)
    scope = (TENANT, frozenset({"board-a"}))
    filters = board.GroupFilters(category="telemetry", page=1, page_size=5, include_total=True)
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        for i in range(10):
            ts = base + timedelta(minutes=10 * i)
            db.add(_src(f"dp-{i}", f"dp-{i}", at=ts, event_name="PROC_EXEC", weight=i + 1))
        await db.flush()
        dirty = set(
            (
                await db.execute(
                    select(
                        orm.ProbeTelemetryDirty.tenant_id,
                        orm.ProbeTelemetryDirty.device_id,
                        orm.ProbeTelemetryDirty.bucket,
                    )
                )
            ).all()
        )
        dirty_set = {(str(t), str(d), int(b)) for t, d, b in dirty}
        paged = await board._telemetry_live_buckets_paged(
            db, scope, filters, dirty_set, clean_items=[], fetch_limit=6, cursor=None
        )
        live = await board.list_telemetry_groups_live(db, scope, filters)
        assert [x.group_id for x in paged[:5]] == [x.group_id for x in live.items]
        total_sql = await board._count_live_telemetry_buckets(db, scope, filters, sorted(dirty_set))
        assert total_sql == live.total == 10

    raw_pred = board._raw_cursor_predicate((base, "o1", "r1", None))
    sql = str(raw_pred.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))
    assert "board_last_at <=" in sql
