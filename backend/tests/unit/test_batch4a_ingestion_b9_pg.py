"""Batch 4A regression tests: B9 bounded incremental source scans, cursor
recovery, Brent loop detection, fairness/timeouts, and paged supplemental
telemetry on isolated PostgreSQL.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from sqlalchemy import func, select, text, update
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.adapters.source.base import (
    BaseSourceAdapter,
    CursorExpiredError,
    SourceEvidencePage,
    SourcePage,
)
from app.core.config import Settings
from app.db import models as m
from app.ingestion.ingestion_scheduler import IngestionScheduler
from app.ingestion.source_ingester import SourceIngester
from app.ingestion.telemetry_page import TELEMETRY_TYPE
from app.models.enums import CapabilityState, ConnectorCapability, ConnectorStatus, SourceObjectKind
from app.models.source import SourceConnector, SourceIncident, SourceLog, SourceReference
from app.services.behavior_observation_projection import BehaviorObservationProjection
from app.services.event_service import EventService
from app.services.evidence_projection import EvidenceProjection, EvidenceQueryScope

pytestmark = pytest.mark.asyncio
INC = SourceObjectKind.INCIDENT
LOG = SourceObjectKind.LOG
START = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
SITE = dict(source_product="portlab", source_tenant_id="lab", connector_id="lab-main")
LOGGED = START - timedelta(days=30)
PROC = dict(
    record_id="proc-1",
    hostname="desk-1",
    process="viewer",
    logged_at=LOGGED.isoformat(),
    source_updated_at=START.isoformat(),
)
ASSET = dict(
    record_id="asset-1",
    hostname="desk-1",
    ip="192.0.2.10",
    logged_at=LOGGED.isoformat(),
    source_updated_at=(START - timedelta(seconds=4)).isoformat(),
)


def _ts(sec: int) -> datetime:
    return START + timedelta(seconds=sec)


def _incident(sec: int | None, key: str | None = None) -> SourceIncident:
    ref = SourceReference(
        source_kind=INC,
        source_product="portlab",
        source_tenant_id="lab",
        connector_id="lab-main",
        source_object_type="incident-v1",
        source_object_id=key or f"record-{sec}",
        source_updated_at=_ts(sec) if sec is not None else None,
        source_concurrency_token=f"v-{sec}",
    )
    return SourceIncident(reference=ref, title=f"Incident {key or sec}", normalized={})


def _page(*records, kind=INC, next_cursor=None) -> SourcePage:
    return SourcePage(
        object_kind=kind,
        connector_id="lab-main",
        items=list(records),
        next_cursor=next_cursor,
        has_more=next_cursor is not None,
        server_time=_ts(86400),
    )


def _ev_page(records=None, next_cursor=None, **fields) -> SourceEvidencePage:
    return SourceEvidencePage(
        **(SITE | fields),
        records_by_source=records or {},
        next_cursor=next_cursor,
        has_more=next_cursor is not None,
    )


class _StubAdapter(BaseSourceAdapter):
    name = "portlab"
    checkpoint_scope = "default"
    connector_scope = "lab-main"

    def __init__(self, list_objects_fn=None, object_kinds=(INC,)):
        self._list_objects = list_objects_fn
        self.object_kinds = object_kinds

    def capabilities(self):
        return {ConnectorCapability.PULL_EVENTS: CapabilityState.AVAILABLE}

    async def list_connectors(self):
        return [
            SourceConnector(
                connector_id="lab-main",
                source_product="portlab",
                display_name="lab-main",
                status=ConnectorStatus.ONLINE,
                metadata={"source_tenant_id": "lab"},
            )
        ]

    async def list_objects(self, object_types, *, connector_id=None, cursor=None, updated_after=None, limit=50):
        if self._list_objects is not None:
            return await self._list_objects(object_types, cursor=cursor, updated_after=updated_after, limit=limit)
        return _page(kind=object_types[0])

    async def health_check(self):
        return ConnectorStatus.ONLINE


@pytest_asyncio.fixture
async def b9_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("DATABASE_URL")
    if not url:
        pytest.skip("set DATABASE_URL for Batch 4A PG tests")
    admin = create_async_engine(url)
    schema = f"b9_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(
        url, connect_args={"server_settings": {"search_path": f"{schema},public"}}
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(m.Base.metadata.create_all)
        yield factory
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


def _ingester(db, *, projection=None, **options) -> SourceIngester:
    settings = Settings(APP_ENV="test", SOURCE_MODE="mock", **options)
    events = EventService(db, AsyncMock(), degraded_flags=AsyncMock())
    return SourceIngester(
        events, db, settings=settings, behavior_observation_projection=projection
    )


async def _checkpoint(db, kind: str = "telemetry"):
    async with db() as s:
        return await s.get(m.SourceCheckpoint, ("lab-main", kind, "default"))


async def _ev_query(db, *, asset: bool = False):
    return await EvidenceProjection(db).query(
        "asset_info" if asset else "edr_process",
        {"hostname" if asset else "host_id": "desk-1"},
        (LOGGED - timedelta(seconds=1), LOGGED + timedelta(seconds=1)),
        None,
        10,
        scope=EvidenceQueryScope(source_tenant_id="lab", connector_ids=frozenset({"lab-main"})),
    )


@pytest.mark.parametrize("times", [[1, 2, 3, 4, 5], [5, 4, 3, 2, 1], [1, 2, 3, 4, 5, None]])
async def test_whole_scan_survives_restart_after_each_page(b9_db, times):
    calls = []

    async def pages(_, *, cursor, updated_after, **kw):
        calls.append((cursor, updated_after))
        pos = int(cursor or 0)
        t = times[pos]
        return _page(
            *([_incident(t)] if t else []),
            next_cursor=str(pos + 1) if pos + 1 < len(times) else None,
        )

    adapter = _StubAdapter(pages)
    total = 0
    for i in range(len(times)):
        result = await _ingester(b9_db, ingestion_max_pages=1).poll(adapter, [INC], 50)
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
            assert wm["scan_max"] == _ts(max(times[: i + 1])).isoformat()
    assert total == 5
    assert result.watermark_after == {"cursor": None, "updated_after": _ts(5).isoformat()}


async def test_same_timestamp_late_correction_and_snapshot_updates(b9_db):
    records = [_incident(1, "corrected"), _incident(5, "other")]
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
        return _page(
            *snapshot[pos : pos + 1], next_cursor=str(pos + 1) if pos + 1 < len(snapshot) else None
        )

    adapter = _StubAdapter(pages)
    assert (await _ingester(b9_db).poll(adapter, [INC], 50)).accepted == 2
    corrected = _incident(4, "corrected")
    corrected.title = "Revised access"
    records[:] = [corrected, _incident(5, "same-time")]
    first = await _ingester(b9_db, ingestion_overlap_s=1, ingestion_max_pages=1).poll(
        adapter, [INC], 50
    )
    assert first.pending and first.accepted == 1
    records.append(_incident(6, "arrived-during-scan"))
    second = await _ingester(b9_db).poll(adapter, [INC], 50)
    assert second.accepted == 1 and not second.pending
    assert bounds[-2:] == [_ts(4) - timedelta(microseconds=1)] * 2
    third = await _ingester(b9_db).poll(adapter, [INC], 50)
    assert third.accepted == third.duplicate == 1
    assert bounds[-1] == _ts(5) - timedelta(microseconds=1)
    assert third.watermark_after["updated_after"] == _ts(6).isoformat()
    async with b9_db() as db:
        row = await db.scalar(select(m.SourceObject).filter_by(source_object_id="corrected"))
        assert row.current_source_updated_at == _ts(4) and row.current_state_version == 2
        assert await db.scalar(select(func.count()).select_from(m.SourceObject)) == 4


async def test_crash_before_checkpoint_and_parallel_cas(b9_db, monkeypatch):
    adapter = _StubAdapter(lambda _k, **kw: _async(_page(_incident(1))))
    ing = _ingester(b9_db)

    async def boom(**_):
        raise RuntimeError("lost process after persistence")

    monkeypatch.setattr(ing, "_commit_checkpoint", boom)
    with pytest.raises(RuntimeError, match="lost process"):
        await ing.poll(adapter, [INC], 50)
    result = await _ingester(b9_db).poll(adapter, [INC], 50)
    assert result.duplicate == 1 and result.accepted == 0

    entered, release = asyncio.Event(), asyncio.Event()

    async def slow_pages(*args, **kw):
        if not entered.is_set():
            entered.set()
            await release.wait()
            return _page(_incident(8))
        return _page(_incident(9))

    adapter2 = _StubAdapter(slow_pages)
    stale = asyncio.create_task(_ingester(b9_db).poll(adapter2, [INC], 50))
    await asyncio.wait_for(entered.wait(), 5)
    try:
        current = await _ingester(b9_db).poll(adapter2, [INC], 50)
        assert not current.errors
    finally:
        release.set()
    losing = await stale
    assert losing.degraded and losing.errors[-1]["error_category"] == "checkpoint_conflict"


async def test_legacy_rewind_untimed_cursor_expired_and_loop(b9_db):
    calls = []

    async def pages(_k, *, cursor, updated_after, **kw):
        calls.append((cursor, updated_after))
        if len(calls) == 1:
            return _page(_incident(1))
        return _page(_incident(None), next_cursor="end") if not cursor else _page(_incident(9))

    adapter = _StubAdapter(pages)
    completed = (await _ingester(b9_db).poll(adapter, [INC], 50)).watermark_after
    async with b9_db() as db, db.begin():
        await db.execute(
            update(m.SourceCheckpoint).values(cursor="old", watermark=completed | {"cursor": "old"})
        )
    res = await _ingester(b9_db).poll(adapter, [INC], 50)
    assert calls[1] == (None, _ts(1) - timedelta(microseconds=1))
    assert res.watermark_after == completed and res.accepted == 2

    # CursorExpiredError discards scan_max and keeps completed bound.
    calls2 = []

    async def expiring(_k, *, cursor, updated_after, **kw):
        calls2.append((cursor, updated_after))
        if cursor:
            raise CursorExpiredError()
        return _page(_incident(7), next_cursor="expiring" if len(calls2) == 1 else None)

    adapter2 = _StubAdapter(expiring)
    async with b9_db() as db, db.begin():
        await db.execute(update(m.SourceCheckpoint).values(cursor=None, watermark={"cursor": None, "updated_after": None}))
    expired = await _ingester(b9_db).poll(adapter2, [INC], 50)
    assert expired.degraded and expired.errors[-1]["error_category"] == "cursor_expired"
    recovered = await _ingester(b9_db).poll(adapter2, [INC], 50)
    assert recovered.watermark_before == {"cursor": None, "updated_after": None}
    assert recovered.watermark_after["updated_after"] == _ts(7).isoformat()

    # Cross-poll Brent loop detection.
    async def cycle(_k, *, cursor, **kw):
        return _page(next_cursor="A" if cursor != "A" else "B")

    adapter3 = _StubAdapter(cycle)
    async with b9_db() as db, db.begin():
        await db.execute(update(m.SourceCheckpoint).values(cursor=None, watermark={"cursor": None, "updated_after": None}))
    for _ in range(5):
        out = await _ingester(b9_db, ingestion_max_pages=1).poll(adapter3, [INC], 50)
        if out.degraded:
            break
    assert out.degraded and out.errors[-1]["error_category"] == "cursor_loop"


@pytest.mark.parametrize("slow", [False, True])
async def test_scheduler_fairness_and_network_timeout(b9_db, monkeypatch, slow):
    calls = []

    async def pages(kinds, *, cursor, **kw):
        calls.append((kinds[0], cursor))
        if kinds[0] == LOG:
            return _page(kind=LOG)
        if slow:
            await asyncio.sleep(60)
        return _page(next_cursor=str(int(cursor or "0") + 1))

    async def run(max_pages: int):
        settings = Settings(
            APP_ENV="test",
            SOURCE_MODE="mock",
            INGESTION_SCHEDULER_ENABLED=True,
            INGESTION_MAX_PAGES=max_pages,
            INGESTION_POLL_BUDGET_S=1 if slow else 30,
        )
        events = EventService(b9_db, AsyncMock(), degraded_flags=AsyncMock())
        scheduler = IngestionScheduler(
            session_factory=b9_db, event_service=events, settings=settings
        )
        monkeypatch.setattr(
            scheduler, "_build_source_adapter", lambda _: _StubAdapter(pages, (INC, LOG))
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


async def test_paged_telemetry_resume_correction_retry_and_type_guard(b9_db, monkeypatch):
    state = {"resp": None, "calls": []}

    class _PagedAdapter(_StubAdapter):
        async def list_evidence_page(self, *, connector_id, cursor, updated_after, limit):
            state["calls"].append((connector_id, cursor, updated_after, limit))
            if isinstance(state["resp"], Exception):
                raise state["resp"]
            return state["resp"]

    adapter = _PagedAdapter(object_kinds=(INC,))
    assert adapter.evidence_mode == "paged"

    async def step(resp, *, projection=None):
        state["resp"] = resp
        before = len(state["calls"])
        for _ in range(2):
            res = await _ingester(b9_db, ingestion_max_pages=1, projection=projection).poll(
                adapter, [INC], 2
            )
            assert res.pages == 1 and res.telemetry is not None
            if res.telemetry.pages:
                assert len(state["calls"]) == before + 1
                return res.telemetry
        pytest.fail("telemetry stream did not get a poll slot")

    # Mixed page + empty tail commit + no cursor leak.
    first = await step(_ev_page({"endpoint": [PROC], "asset": [ASSET]}, "opaque-tail"))
    assert first.accepted == 2 and first.pending and not first.errors
    progress = await _checkpoint(b9_db)
    assert progress.cursor == "opaque-tail" and progress.watermark["updated_after"] is None
    for asset in (False, True):
        q = await _ev_query(b9_db, asset=asset)
        assert q.coverage.state == "partial" and "scan_in_progress" in q.coverage.reasons
        assert "opaque-tail" not in q.model_dump_json()
    last = await step(_ev_page())
    assert not last.pending and not last.errors
    assert (await _checkpoint(b9_db)).watermark == {"cursor": None, "updated_after": START.isoformat()}
    q_proc = await _ev_query(b9_db, asset=False)
    assert q_proc.coverage.state == "complete" and [r["record_id"] for r in q_proc.records] == ["proc-1"]
    assert q_proc.source_references[0].source_object_type == TELEMETRY_TYPE

    # Correction and withdrawal.
    corrected = dict(PROC, source_updated_at=(START + timedelta(seconds=1)).isoformat(), process="reader")
    assert (await step(_ev_page({"endpoint": [corrected]}))).accepted == 1
    assert [r["process"] for r in (await _ev_query(b9_db)).records] == ["reader"]
    withdrawn = dict(corrected, source_updated_at=(START + timedelta(seconds=2)).isoformat(), withdrawn=True)
    assert (await step(_ev_page({"endpoint": [withdrawn]}))).accepted == 1
    assert not (await _ev_query(b9_db)).records

    # Projection failure replays persisted telemetry before advancing.
    projector = BehaviorObservationProjection(b9_db)
    actual = projector.project_source_record

    async def fail_tel(record_id):
        async with b9_db() as db:
            row = await db.get(m.SourceObject, record_id)
            if row.source_object_type == TELEMETRY_TYPE:
                raise RuntimeError("fixture projection unavailable")
        return await actual(record_id)

    monkeypatch.setattr(projector, "project_source_record", fail_tel)
    p3 = _ev_page({"endpoint": [dict(PROC, source_updated_at=(START + timedelta(seconds=3)).isoformat())]})
    failed = await step(p3, projection=projector)
    assert failed.degraded and failed.errors[0]["error_category"] == "projection_failed"
    assert (await _checkpoint(b9_db)).watermark["updated_after"] == (START + timedelta(seconds=2)).isoformat()
    repaired = await step(p3)
    assert not repaired.errors and repaired.duplicate == 1
    assert (await _checkpoint(b9_db)).watermark["updated_after"] == (START + timedelta(seconds=3)).isoformat()

    # Must not retype an existing regular log.
    reg_ref = SourceReference(
        **SITE,
        source_kind=LOG,
        source_object_type="vendor-log",
        source_object_id="reg-1",
        source_updated_at=LOGGED,
    )
    reg_log = SourceLog(reference=reg_ref, logged_at=LOGGED, normalized={"channel": "endpoint", "hostname": "desk-1"})
    rep, _ = await _ingester(b9_db).ingest_items([reg_log], source_type="portlab")
    assert rep.accepted == 1
    conflict = await step(_ev_page({"endpoint": [dict(PROC, record_id="reg-1", source_updated_at=(START + timedelta(seconds=4)).isoformat())]}))
    assert conflict.rejected == 1 and conflict.errors[0]["error_category"] == "object_rejected"


async def _async(val):
    return val
