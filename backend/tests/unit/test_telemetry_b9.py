"""独立 SDK 包、逐页重建轮询器、真实断点和证据查询。仅在隔离测试库执行。"""

from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import select

from app.adapters import factory, sdk
from app.db import models as m
from app.ingestion.source_ingester import SourceIngester
from app.ingestion.telemetry_page import TELEMETRY_TYPE
from app.services.behavior_observation_projection import BehaviorObservationProjection
from app.services.evidence_projection import EvidenceProjection, EvidenceQueryScope
from tests.unit.test_auto_admission import desk as desk
from tests.unit.test_auto_admission import sdk_package as sdk_package

pytestmark = pytest.mark.asyncio
SITE = dict(source_product="portlab", source_tenant_id="lab", connector_id="lab-main")
STAMP = datetime(2024, 12, 1, 10, 0, 5, tzinfo=UTC)
LOGGED = STAMP - timedelta(days=30)
PROC = dict(
    record_id="proc-1",
    hostname="desk-1",
    process="viewer",
    logged_at=LOGGED.isoformat(),
    source_updated_at=STAMP.isoformat(),
)
ASSET = dict(
    record_id="asset-1",
    hostname="desk-1",
    ip="192.0.2.10",
    logged_at=LOGGED.isoformat(),
    source_updated_at=(STAMP - timedelta(seconds=4)).isoformat(),
)


def page(records=None, next_cursor=None, **fields):
    return sdk.SourceEvidencePage(
        **(SITE | fields),
        records_by_source=records or {},
        next_cursor=next_cursor,
        has_more=next_cursor is not None,
    )


@pytest_asyncio.fixture
async def stream(desk, monkeypatch):
    ctx = desk
    ctx.settings.ingestion_max_pages = 1
    ctx.settings.ingestion_overlap_s = 0
    source = ctx.plugin.source
    assert factory.build_source_adapter(ctx.settings).evidence_mode == "none"
    ctx.calls = []

    async def read(*, connector_id, cursor, updated_after, limit):
        ctx.calls.append((connector_id, cursor, updated_after, limit))
        if isinstance(ctx.response, Exception):
            raise ctx.response
        return ctx.response

    monkeypatch.setattr(source, "list_evidence_page", read)
    assert factory.build_source_adapter(ctx.settings).evidence_mode == "paged"

    async def step(response, *, projection=None):
        ctx.response = response
        before = len(ctx.calls)
        # 唯一普通流和唯一补充流各有机会。每次均使用新的适配包装器及轮询器。
        for _ in range(2):
            adapter = factory.build_source_adapter(ctx.settings)
            ingester = SourceIngester(
                ctx.events,
                ctx.db,
                settings=ctx.settings,
                behavior_observation_projection=projection,
            )
            result = await ingester.poll(adapter, ctx.plugin.object_kinds, batch_size=2)
            assert result.pages == 1 and result.telemetry is not None, result
            if result.telemetry.pages:
                assert result.telemetry.pages == 1 and len(ctx.calls) == before + 1
                assert ctx.calls[-1][0] == "lab-main" and ctx.calls[-1][3] == 2
                return result.telemetry
            assert not result.errors and len(ctx.calls) == before, result
        pytest.fail("遥测没有获得轮询机会")

    ctx.step = step
    return ctx


async def checkpoint(ctx, kind="telemetry"):
    async with ctx.db() as db:
        return await db.get(
            m.SourceCheckpoint, ("lab-main", kind, ctx.plugin.source.checkpoint_scope)
        )


async def query(ctx, *, asset=False):
    return await EvidenceProjection(ctx.db).query(
        "asset_info" if asset else "edr_process",
        {"hostname" if asset else "host_id": "desk-1"},
        (LOGGED - timedelta(seconds=1), LOGGED + timedelta(seconds=1)),
        None,
        10,
        scope=EvidenceQueryScope(source_tenant_id="lab", connector_ids=frozenset({"lab-main"})),
    )


async def test_telemetry_resumes_mixed_page_and_commits_only_after_empty_tail(stream):
    ctx = stream
    first = await ctx.step(page({"endpoint": [PROC], "asset": [ASSET]}, "opaque-tail"))
    assert first.accepted == 2 and first.pending and not first.errors, first
    assert ctx.calls[-1][1:3] == (None, None)
    progress = await checkpoint(ctx)
    assert progress.cursor == "opaque-tail" and progress.watermark["updated_after"] is None
    assert progress.watermark["scan_max"] == STAMP.isoformat()
    assert (await checkpoint(ctx, "incident")).watermark["updated_after"] != STAMP.isoformat()
    for asset in (False, True):
        result = await query(ctx, asset=asset)
        assert result.coverage.state == "partial" and "scan_in_progress" in result.coverage.reasons
        assert result.watermark["connectors"]["lab-main"] == {"updated_after": None}
        assert "opaque-tail" not in result.model_dump_json()
    last = await ctx.step(page())
    assert ctx.calls[-1][1:3] == ("opaque-tail", None)
    assert not last.pending and not last.errors
    assert (await checkpoint(ctx)).watermark == {"cursor": None, "updated_after": STAMP.isoformat()}
    for asset, item in ((False, PROC), (True, ASSET)):
        result = await query(ctx, asset=asset)
        assert result.coverage.state == "complete", result
        assert result.watermark["connectors"]["lab-main"]["updated_after"] == STAMP.isoformat()
        assert [r["record_id"] for r in result.records] == [item["record_id"]]
        (ref,) = result.source_references
        assert ref.source_kind.value == ("asset" if asset else "log")
        assert ref.source_object_type == TELEMETRY_TYPE and ref.parent_source_object_id is None
        assert ref.source_updated_at == datetime.fromisoformat(item["source_updated_at"])
        assert result.data_freshness.latest_record_at == LOGGED


async def test_replay_and_correction_use_one_identity_and_supersede_behavior(stream):
    ctx = stream
    first = page({"endpoint": [PROC]})
    assert (await ctx.step(first)).accepted == 1
    assert (await ctx.step(first)).duplicate == 1
    assert ctx.calls[-1][1:3] == (None, STAMP - timedelta(microseconds=1))
    new = dict(PROC, source_updated_at=STAMP + timedelta(seconds=1), process="reader")
    assert (await ctx.step(page({"endpoint": [new]}))).accepted == 1
    assert (await ctx.step(first)).duplicate == 1
    result = await query(ctx)
    assert [r["process"] for r in result.records] == ["reader"]
    assert result.source_references[0].source_updated_at == new["source_updated_at"]
    assert result.data_freshness.latest_record_at == LOGGED
    async with ctx.db() as db:
        row = (
            await db.scalars(
                select(m.SourceObject).where(m.SourceObject.source_object_id == "proc-1")
            )
        ).one()
        assert row.current_state_version == 2 and row.raw_payload["process"] == "viewer"
        assert row.normalized["process"] == "reader" and not row.parent_source_object_id
        obs = m.BehaviorObservation
        prior, current = (
            await db.scalars(
                select(obs).where(obs.source_object_id == "proc-1").order_by(obs.source_revision)
            )
        ).all()
        assert (
            current.source_revision == 2
            and current.supersedes_observation_id == prior.observation_id
        )
    withdrawal = dict(new, source_updated_at=STAMP + timedelta(seconds=2), withdrawn=True)
    assert (await ctx.step(page({"endpoint": [withdrawal]}))).accepted == 1
    assert not (await query(ctx)).records


async def test_bad_pages_do_not_write_a_valid_prefix_or_move_the_cursor(stream):
    ctx = stream
    assert (await ctx.step(page({"asset": [ASSET]}, "retry"))).accepted == 1
    before = (await checkpoint(ctx)).watermark
    for bad in (
        page({"endpoint": [PROC]}, source_tenant_id="outside"),
        page({"endpoint": [PROC]}, source_product="outside"),
        page({"endpoint": [PROC]}, connector_id="outside"),
        page({"endpoint": [PROC]}, schema_version="99"),
        page({"endpoint": [PROC]}, "retry"),
        page({"endpoint": [PROC]}, "a" * 4097),
        page({"endpoint": [PROC], "asset": [ASSET, ASSET]}),
        *(
            page({"endpoint": [PROC, dict(PROC, **changes)]})
            for changes in (
                {"record_id": ""},
                {"source_updated_at": None},
                {"logged_at": "2024-01-01T10:00:00"},
                {"source_tenant_id": "outside"},
                {"parent_source_object_id": "case-1"},
                {"source_object_type": "trusted-audit-v1"},
                {"platform_identity": {}},
                {"channel": "history_cases"},
            )
        ),
    ):
        failure = await ctx.step(bad)
        assert failure.degraded and failure.errors and not failure.accepted, bad
        assert ctx.calls[-1][1:3] == ("retry", None)
        assert (await checkpoint(ctx)).watermark == before
    async with ctx.db() as db:
        assert not await db.scalar(
            select(m.SourceObject).where(m.SourceObject.source_kind == "log")
        )
    assert (await ctx.step(page({"endpoint": [PROC]}))).accepted == 1
    assert (await checkpoint(ctx)).watermark["updated_after"] == STAMP.isoformat()


async def test_projection_failure_replays_persisted_telemetry_before_advancing(stream, monkeypatch):
    ctx = stream
    assert (await ctx.step(page({"asset": [ASSET]}, "repair"))).accepted == 1
    projector = BehaviorObservationProjection(ctx.db)
    actual = projector.project_source_record

    async def fail_telemetry(record_id):
        async with ctx.db() as db:
            row = await db.get(m.SourceObject, record_id)
            if row.source_object_type == TELEMETRY_TYPE:
                raise RuntimeError("fixture projection unavailable")
        return await actual(record_id)

    monkeypatch.setattr(projector, "project_source_record", fail_telemetry)
    last = page({"endpoint": [PROC]})
    failed = await ctx.step(last, projection=projector)
    assert (
        failed.degraded
        and failed.accepted == 1
        and failed.errors[0]["error_category"] == "projection_failed"
    )
    assert (await checkpoint(ctx)).cursor == "repair"
    async with ctx.db() as db:
        failure = (await db.scalars(select(m.BehaviorObservationProjectionFailure))).one()
        assert failure.status == "pending_retry"
    repaired = await ctx.step(last)
    assert not repaired.errors and repaired.duplicate == 1
    assert ctx.calls[-1][1:3] == ctx.calls[-2][1:3] == ("repair", None)
    assert (await checkpoint(ctx)).watermark["updated_after"] == STAMP.isoformat()
    async with ctx.db() as db:
        failure = (await db.scalars(select(m.BehaviorObservationProjectionFailure))).one()
        assert failure.status == "resolved" and failure.resolved_at
    assert len((await query(ctx)).records) == 1


async def test_expired_snapshot_discards_partial_maximum_and_keeps_completed_lower_bound(stream):
    ctx = stream
    assert (await ctx.step(page({"asset": [ASSET]}))).accepted == 1
    committed = (await checkpoint(ctx)).watermark
    partial = page({"endpoint": [PROC]}, "old-snapshot")
    assert (await ctx.step(partial)).pending
    failure = await ctx.step(sdk.CursorExpiredError())
    assert failure.degraded and failure.errors[0]["error_category"] == "cursor_expired"
    row = await checkpoint(ctx)
    assert row.watermark == committed and row.cursor is None
    retried = await ctx.step(page({"endpoint": [PROC]}))
    assert retried.duplicate == 1 and not retried.errors
    lower = datetime.fromisoformat(ASSET["source_updated_at"]) - timedelta(microseconds=1)
    assert [call[1:3] for call in ctx.calls[1:]] == [
        (None, lower),
        ("old-snapshot", lower),
        (None, lower),
    ]
    assert (await checkpoint(ctx)).watermark["updated_after"] == STAMP.isoformat()


async def test_legacy_snapshot_does_not_advertise_or_commit_pagination(desk, monkeypatch):
    ctx = desk
    rows = dict(PROC)
    del rows["source_updated_at"]
    response = page({"endpoint": [rows]})
    seen = []

    async def snapshot(*, updated_after=None):
        seen.append(updated_after)
        return response

    monkeypatch.setattr(ctx.plugin.source, "list_evidence_records", snapshot)
    adapter = factory.build_source_adapter(ctx.settings)
    assert adapter.evidence_mode == "snapshot"
    await ctx.poll()
    await ctx.poll()
    assert seen == [None, None] and len((await query(ctx)).records) == 1
    assert await checkpoint(ctx) is None
    assert (await checkpoint(ctx, "evidence_snapshot")).watermark == {
        "cursor": None,
        "updated_after": None,
    }
    response = page({"endpoint": [rows]}, "not-allowed")
    report = await SourceIngester(ctx.events, ctx.db, settings=ctx.settings).poll(
        adapter, ctx.plugin.object_kinds, batch_size=2
    )
    assert report.telemetry.degraded and report.telemetry.errors
    assert await checkpoint(ctx) is None


async def test_telemetry_must_not_retype_an_existing_regular_log(stream):
    ctx = stream
    assert not (await ctx.step(page())).errors
    before = (await checkpoint(ctx)).watermark
    ref = sdk.SourceReference(
        **SITE,
        source_kind=sdk.SourceObjectKind.LOG,
        source_object_type="vendor-log",
        source_object_id=PROC["record_id"],
        source_updated_at=LOGGED,
    )
    regular = sdk.SourceLog(
        reference=ref,
        logged_at=LOGGED,
        normalized={"channel": "endpoint", "hostname": "desk-1", "process": "original"},
    )
    report, _ = await SourceIngester(ctx.events, ctx.db, settings=ctx.settings).ingest_items(
        [regular], source_type=ctx.plugin.source.name
    )
    assert report.accepted == 1 and not report.errors
    result = await ctx.step(page({"endpoint": [PROC]}))
    assert result.rejected == 1 and result.errors[0]["error_category"] == "object_rejected"
    assert (await checkpoint(ctx)).watermark == before
    projected = await query(ctx)
    assert [r["process"] for r in projected.records] == ["original"]
    assert projected.source_references[0].source_object_type == "vendor-log"
