"""长会话积压下检查短会话、其他租户、故障恢复和完整重算的一致性。"""

import asyncio
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import event, func, select

from app.db import models as m
from app.ingestion.audit_sources import audit_entity_refs, process_key
from app.services import correlation_worker as worker
from app.services import cross_domain_case as cross
from app.services.behavior_observation_resolver import build_behavior_observation
from app.services.behavior_observation_service import BehaviorObservationService
from tests.unit.test_correlation_capacity import _enqueue, _observation, _verify
from tests.unit.test_p1_3_sequence_shadow import START
from tests.unit.test_p2_cross_domain import audit_db as audit_db

Entry = m.CorrelationEntry
Case = m.CrossDomainIncident

IDENTITY = {
    "boot_id": "11111111-1111-1111-1111-111111111111",
    "process_observer_id": "1-100",
    "ohos_user_id": 100,
    "uid": 20000100,
    "pid": 4242,
    "process_start_ticks": 9900,
    "process_exec_generation": 2,
}

def test_oldest_reservation_and_idle_sessions_share_one_batch():
    ready = {str(i): "first" if i < 100 else "second" for i in range(200)}
    lanes = {oid: ("account", "long") for oid in ready}
    lanes.update({"99": ("account", "first-short"), "199": ("account", "second-short")})
    chosen = worker._fair_ids(ready, lanes)
    assert len(set(chosen)) == len(chosen) == worker.BATCH
    assert chosen[:32] == list(ready)[:32]
    assert {"99", "199"} <= set(chosen)
    assert Counter(ready[oid] for oid in chosen[32:]) == {"first": 16, "second": 16}


async def _snapshot(factory):
    async with factory() as db:
        assert not await db.scalar(select(m.IncidentRevision))
        return {
            row.incident_id: (
                row.identity_scope,
                row.publication_version,
                row.observation_ids,
                row.timeline,
                row.candidate_ids,
                row.risk_score,
                row.risk_reasons,
                row.baseline_state,
            )
            for row in await db.scalars(select(Case))
        }


@pytest.mark.asyncio
async def test_tail_short_publishes_while_hot_backlog_drains_and_matches_rebuild(
    audit_db, monkeypatch
):
    # 让首尾窗口之间确实存在积压。中间插入的小租户同样必须完成。
    monkeypatch.setattr(worker, "LOOKAHEAD", 72)
    expected = defaultdict(list)
    total = await _enqueue(audit_db, 0, 40, 0, ["hot"], expected)
    total += await _enqueue(audit_db, 1, 0, 1, ["middle"], expected)
    total += await _enqueue(audit_db, 2, 40, 0, ["hot"], expected)
    total += await _enqueue(audit_db, 3, 0, 1, ["hot", "cold"], expected)
    assert await worker.drain_once(audit_db) == worker.BATCH
    async with audit_db() as db:
        published = set(await db.execute(select(Case.source_tenant_id, Case.session_id)))
        assert {("hot", "long"), ("hot", "short-3-0"), ("cold", "short-3-0")} <= published
        pending = set(await db.scalars(select(Entry.observation_id)))
        assert len(pending) == total - worker.BATCH
        assert not pending.intersection(expected["hot", "long"][: worker.BATCH // 2])
    await audit_db.kw["bind"].dispose()
    remain = total - worker.BATCH
    while remain:
        count = await worker.drain_once(audit_db)
        assert 0 < count <= min(worker.BATCH, remain)
        remain -= count
    assert not await worker.drain_once(audit_db)
    assert await _verify(audit_db, expected) == total // 2
    incremental = await _snapshot(audit_db)
    result = await cross.assemble_cross_domain(audit_db)
    assert result == {"created": 0, "updated": 4, "candidates": total // 2}
    assert incremental == await _snapshot(audit_db)
    assert await _verify(audit_db, expected) == total // 2


@pytest.mark.asyncio
async def test_multi_page_clock_and_cancelled_transaction_survive_restart(audit_db, monkeypatch):
    monkeypatch.setattr(worker, "SESSION_PAGE_ROWS", 2)
    monkeypatch.setattr(worker, "BATCH", 4)
    expected = defaultdict(list)
    assert await _enqueue(audit_db, 0, 3, 1, ["one"], expected) == 8
    original = worker._apply

    async def interrupted(db, ids):
        await original(db, ids)
        raise asyncio.CancelledError()

    with monkeypatch.context() as patch:
        patch.setattr(worker, "_apply", interrupted)
        with pytest.raises(asyncio.CancelledError):
            await worker.drain_once(audit_db)
    await audit_db.kw["bind"].dispose()
    async with audit_db() as db:
        assert await db.scalar(select(func.count()).select_from(Entry)) == 8
        assert not await db.scalar(select(Entry.covered_revision).where(Entry.covered_revision > 0))
        assert not await db.scalar(select(Case))
        assert not await db.scalar(select(m.IncidentPublication))
        assert not await db.scalar(select(m.CandidateDetection))
    assert await worker.drain_once(audit_db) == 4
    await audit_db.kw["bind"].dispose()
    async with audit_db() as db:
        assert list(await db.scalars(select(Entry.covered_revision))) == [2] * 4
    assert await worker.drain_once(audit_db) == 4
    async with audit_db() as db:
        stats = (await db.get(m.CorrelationProgress, "one")).stats["session_load"]
        assert stats["session_rows"] == 0 and stats["coalesced_rows"] == 4
    assert await _verify(audit_db, expected) == 4


@pytest.mark.asyncio
async def test_locked_head_and_backoff_do_not_block_claim(audit_db, monkeypatch):
    monkeypatch.setattr(worker, "BATCH", 4)
    expected = defaultdict(list)
    await _enqueue(audit_db, 0, 4, 1, ["lab"], expected)
    late, busy = expected["lab", "long"][:2]
    async with audit_db() as db, db.begin():
        retry = await db.get(Entry, late)
        retry.ready_at = datetime.now(UTC) + timedelta(minutes=10)
        retry.attempts = 1
    async with audit_db() as other, other.begin():
        assert await other.get(Entry, busy, with_for_update=True)
        async with asyncio.timeout(10):
            assert await worker.drain_once(audit_db) == 4
        async with audit_db() as db:
            assert await db.scalar(select(func.count()).select_from(Entry)) == 6
            for key in (late, busy):
                queued = await db.get(Entry, key)
                assert queued and queued.covered_revision is None
            assert (await db.get(Entry, late)).attempts == 1
    assert await worker.drain_once(audit_db) == 4
    assert await worker.drain_once(audit_db) == 1
    assert not await worker.drain_once(audit_db)
    async with audit_db() as db, db.begin():
        retry = await db.get(Entry, late)
        retry.ready_at = func.now()
    assert await worker.drain_once(audit_db) == 1
    assert await _verify(audit_db, expected) == 5


@pytest.mark.asyncio
async def test_candidate_pages_roll_back_together_and_retire_only_owned_ids(audit_db, monkeypatch):
    monkeypatch.setattr(cross, "_CANDIDATE_PAGE", 2)
    expected = defaultdict(list)
    await _enqueue(audit_db, 0, 5, 0, ["one"], expected)
    engine = audit_db.kw["bind"].sync_engine
    inserts = 0

    def interrupt(connection, cursor, statement, *args):
        nonlocal inserts
        if statement.startswith("INSERT INTO candidate_detection "):
            inserts += 1
            if inserts == 2:
                raise RuntimeError("候选页写入中断")

    event.listen(engine, "before_cursor_execute", interrupt)
    try:
        with pytest.raises(RuntimeError, match="候选页写入中断"):
            await cross.assemble_cross_domain(audit_db)
    finally:
        event.remove(engine, "before_cursor_execute", interrupt)
    candidate = m.CandidateDetection
    async with audit_db() as db:
        assert not await db.scalar(select(candidate))
        assert not await db.scalar(select(Case))
    assert await worker.drain_once(audit_db) == 10
    assert await _verify(audit_db, expected) == 5
    async with audit_db() as db, db.begin():
        source = await db.scalar(select(candidate))
        values = {column.key: getattr(source, column.key) for column in candidate.__table__.columns}
        for i in range(6):
            key = f"unused-{i}"
            values.update(candidate_detection_id=key, idempotency_key=key)
            if i == 5:
                values["source_tenant_id"] = "other"
            db.add(candidate(**values))
    await cross.assemble_cross_domain(audit_db)
    async with audit_db() as db:
        row = await db.scalar(select(Case))
        assert set(await db.scalars(select(candidate.candidate_detection_id))) == {
            *row.candidate_ids,
            "unused-5",
        }
        assert not await db.scalar(select(m.IncidentRevision))


@pytest.mark.asyncio
async def test_independent_coverage_cannot_hide_later_owner_conflict(audit_db, monkeypatch):
    at = START + timedelta(seconds=3)
    probe_attrs = {
        "device_id": "A",
        "source_event_name": "NET_CONNECT",
        "action": "connect",
        "category": "network",
        "observed_at": at.isoformat(),
        "subject_observation": "kernel_event",
        "process_identity_timing": "at_event",
        "user_id": 100,
        **IDENTITY,
    }
    raw = m.SourceObject(
        source_record_id="network",
        source_product="ohos_edr_probe",
        source_tenant_id="lab",
        connector_id="A",
        source_kind="alert",
        source_object_id="network",
        source_object_type="probe-security-event",
        source_updated_at=at,
        ingested_at=at,
        current_state_version=1,
        normalized={**probe_attrs, "attributes": dict(probe_attrs)},
    )
    endpoint = build_behavior_observation(
        row=raw, detection_scope_id="test-scope", scope_binding_unverified=False
    )
    async with audit_db() as db, db.begin():
        await BehaviorObservationService(audit_db).persist_in_session(db, endpoint)
    assert await worker.drain_once(audit_db) == 1

    async def enqueue_pair(account, steps):
        async with audit_db() as db, db.begin():
            for index, step in enumerate(steps):
                key = f"audit-{account}-{index}"
                row = _observation(key, "lab", "shared", 5 if step else 0, step)
                attrs = row.normalized_attributes
                attrs.update(account_id=account, session_instance="shared-instance")
                if not step and account == "alice":
                    grant = IDENTITY | {"expires_at": (START + timedelta(minutes=1)).isoformat()}
                    attrs.update(
                        ohos_user_id=100,
                        binding=grant,
                        binding_key=process_key("A", grant),
                        binding_start=START.isoformat(),
                    )
                row.entity_refs = [ref.model_dump(mode="json") for ref in audit_entity_refs(attrs)]
                db.add(row)
                await db.flush()
                db.add(Entry(observation_id=key, source_tenant_id="lab", ready_at=func.now()))

    # 第一批仅确认 alice 登录，先发布带端侧证据的案件。锁住剩余上传，
    # 让第二批先确认 bob 上传并单独覆盖 bob 的迟到登录。
    with monkeypatch.context() as patch:
        patch.setattr(worker, "BATCH", 1)
        await enqueue_pair("alice", (0, 1))
        assert await worker.drain_once(audit_db) == 1
        async with audit_db() as other, other.begin():
            initial = (await other.scalars(select(Case))).one()
            assert endpoint.observation_id in initial.observation_ids
            assert "bound_endpoint" in initial.risk_reasons
            assert await other.get(Entry, "audit-alice-1", with_for_update=True)
            await enqueue_pair("bob", (1, 0))
            assert await worker.drain_once(audit_db) == 1
    await audit_db.kw["bind"].dispose()
    async with audit_db() as db:
        # 已完成的端侧观察仍保留设备索引，不属于待消费队列。
        assert (await db.get(Entry, endpoint.observation_id)).ready_at is None
        pending = await db.execute(
            select(Entry.observation_id, Entry.covered_revision).where(Entry.ready_at.is_not(None))
        )
        assert dict(pending.all()) == {"audit-alice-1": 1, "audit-bob-1": 1}
    assert await worker.drain_once(audit_db) == 2
    assert not await worker.drain_once(audit_db)
    async with audit_db() as db:
        cases = {row.account_id: row for row in await db.scalars(select(Case))}
        assert cases.keys() == {"alice", "bob"}
        for row in cases.values():
            assert endpoint.observation_id not in row.observation_ids
            assert "bound_endpoint" not in row.risk_reasons
        assert cases["alice"].risk_score == initial.risk_score - 4
        assert cases["alice"].publication_version == initial.publication_version + 1
        archived = (await db.scalars(select(m.IncidentRevision))).one()
        assert archived.snapshot["observation_ids"] == initial.observation_ids
    await cross.assemble_cross_domain(audit_db)
    async with audit_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.IncidentRevision)) == 1
