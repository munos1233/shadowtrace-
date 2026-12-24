"""第四批全量验证：原始来源游标/精确总数分离、遥测分时段增量聚合与调查队列优化。"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import httpx
import pytest
from fastapi import Depends, FastAPI
from sqlalchemy import event, func, select, text

from app.api.v1 import events as events_api
from app.api.v1 import incidents as incidents_api
from app.api.v1 import probe_scope
from app.core import auth, probe_access
from app.db import models as orm
from app.models.enums import Severity
from app.services import event_alert_groups as board
from app.services import pending_activity, telemetry_board
from app.services.investigation_group import refresh_groups
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db

TENANT = "ohos"
BOOT_A = "11111111-2222-3333-4444-555555555555"
BOOT_B = "22222222-3333-4444-5555-666666666666"
START = datetime(2026, 12, 24, 6, 0, 0, tzinfo=UTC)


def _src(
    rec_id: str,
    obj_id: str,
    *,
    device: str = "board-a",
    at: datetime = START,
    event_name: str = "PROC_FORK",
    event_type: str = "A1_PROCESS",
    severity: str = "low",
    weight: int = 1,
    boot: str = BOOT_A,
    clock_segment: int | None = 1,
    rule_revision: str | None = None,
    exec_revision: int | None = None,
    gap_layer: str | None = None,
    gap_reason: str | None = None,
    agg_key: str = "",
    windows: list[list[int]] | None = None,
    last_ms: int | None = None,
    state_version: int = 1,
    created_at: datetime | None = None,
) -> orm.SourceObject:
    attrs: dict = {
        "source_event_name": event_name,
        "boot_id": boot,
    }
    if clock_segment is not None:
        attrs["clock_segment"] = clock_segment
    if rule_revision is not None:
        attrs["rule_revision"] = rule_revision
    if gap_layer is not None:
        attrs["source_layer"] = gap_layer
    if gap_reason is not None:
        attrs["reason"] = gap_reason
    normalized: dict = {
        "source_event_name": event_name,
        "event_type": event_type,
        "probe_severity": severity,
        "severity": severity,
        "window_agg_count": weight,
        "process_name": "demo_proc",
        "agg_key": agg_key,
        "attributes": attrs,
    }
    if exec_revision is not None:
        normalized["exec_revision"] = exec_revision
    if windows is not None:
        normalized["telemetry_windows"] = windows
        normalized["telemetry_last_ms"] = str(last_ms if last_ms is not None else windows[-1][0])
    raw_payload: dict = {
        "bootId": boot,
        "deviceId": device,
        "eventId": obj_id,
        "source": {"eventName": event_name, **({"layer": gap_layer} if gap_layer else {})},
        "payload": {**({"reason": gap_reason} if gap_reason else {})},
    }
    if clock_segment is not None:
        raw_payload["eventClock"] = {
            "wallMs": int(at.timestamp() * 1000),
            "monoMs": 1000,
            "segment": clock_segment,
        }
    return orm.SourceObject(
        source_record_id=rec_id,
        source_product="ohos_edr_probe",
        source_tenant_id=TENANT,
        connector_id=device,
        source_kind="alert",
        source_object_id=obj_id,
        current_state_version=state_version,
        normalized=normalized,
        raw_payload=raw_payload,
        source_updated_at=at,
        ingested_at=at,
        created_at=created_at or at,
    )


def _make_board_app(session_factory, policy_ref, principal_ref, monkeypatch):
    monkeypatch.setattr(probe_access, "probe_access_policy", lambda: policy_ref["value"])
    monkeypatch.setattr(probe_scope, "probe_access_policy", lambda: policy_ref["value"])

    async def get_principal_fn(_request=None):
        return principal_ref["value"]

    monkeypatch.setattr(probe_scope, "get_principal", get_principal_fn)
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    app.include_router(events_api.router, prefix="/api/v1")
    app.dependency_overrides[auth.get_principal] = get_principal_fn
    app.dependency_overrides[events_api.get_event_service] = lambda: SimpleNamespace(
        session_factory=session_factory
    )
    return app


@pytest.mark.asyncio
async def test_raw_sources_cursor_snapshot_split_total_and_revocation_parity(
    incident_db, monkeypatch
):
    async with incident_db() as db, db.begin():
        db.add_all(
            [
                orm.SourceConnector(
                    connector_id=d, source_product="ohos_edr_probe", display_name=d
                )
                for d in ("board-a", "board-b", "board-c")
            ]
        )
        rows = []
        # 同毫秒并发记录 + 跨设备交错时间 + 不同严重度与类型 + 关联事件。
        for i in range(18):
            dev = ("board-a", "board-b", "board-c")[i % 3]
            at = START + timedelta(seconds=(i // 3) * 5)
            sev = ("low", "medium", "high")[i % 3]
            etype = "A1_PROCESS" if i % 2 == 0 else "A2_FILE"
            rows.append(
                _src(
                    f"rec-{i:02d}",
                    f"obj-{i % 4:02d}-{i:02d}",
                    device=dev,
                    at=at,
                    severity=sev,
                    event_type=etype,
                    weight=(i % 3) + 1,
                )
            )
        # 跨边界滚动窗口记录。
        win_start = START + timedelta(seconds=60)
        win_mid = START + timedelta(seconds=80)
        win_end = START + timedelta(seconds=100)
        rows.append(
            _src(
                "rec-win",
                "obj-win",
                device="board-a",
                at=win_start,
                event_name="COLLECTOR_GAP",
                event_type="A9_SYS_LOG",
                severity="medium",
                weight=7,
                windows=[
                    [int(win_start.timestamp() * 1000), 2],
                    [int(win_mid.timestamp() * 1000), 5],
                ],
                last_ms=int(win_end.timestamp() * 1000),
            )
        )
        db.add_all(rows)
        db.add(
            orm.SecurityEvent(
                event_id="evt-linked-1",
                event_type="A1_PROCESS",
                title="linked",
                status="new",
                severity="high",
                creation_source_ref={
                    "source_tenant_id": TENANT,
                    "source_product": "ohos_edr_probe",
                    "connector_id": "board-a",
                    "source_kind": "alert",
                    "source_object_id": "obj-00-00",
                },
            )
        )
        await db.flush()
        db.add(
            orm.SourceEventLink(
                source_record_id="rec-00", event_id="evt-linked-1", role="primary"
            )
        )

    policy_ref = {
        "value": probe_access.ProbeAccessPolicy(
            tenant_id=TENANT,
            devices=["board-a", "board-b", "board-c"],
            subjects={"analyst": {"read": ["board-a", "board-b"]}},
        )
    }
    principal_ref = {
        "value": auth.Principal(subject="analyst", tenant_id=TENANT, roles=[auth.ROLE_ANALYST])
    }
    app = _make_board_app(incident_db, policy_ref, principal_ref, monkeypatch)

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        # 1. 非法游标返回 422。
        assert (await client.get("events/raw-sources", params={"cursor": "bad!!!"})).status_code == 422

        # 2. 首页默认 include_total=false，分离总数接口在同一 snapshot_at 返回精确总数。
        first = (await client.get("events/raw-sources", params={"page_size": 5})).json()
        assert first["total"] is None
        assert first["has_more"] is True
        assert first["next_cursor"]
        assert first["snapshot_at"]
        snap = first["snapshot_at"]

        # 3. 首页取数后并发新写入一条记录，但同一 snapshot_at 的后续游标页与总数必须保持冻结一致。
        async with incident_db() as db, db.begin():
            db.add(
                _src(
                    "rec-after-snap",
                    "obj-after-snap",
                    device="board-a",
                    at=START + timedelta(seconds=200),
                    created_at=datetime.now(UTC) + timedelta(seconds=5),
                )
            )

        total_resp = (
            await client.get("events/raw-sources/total", params={"snapshot_at": snap})
        ).json()
        assert total_resp["total"] == 13  # 12 (board-a/b) + 1 (rec-win), 不含 board-c 和 after-snap

        seen_records = list(first["items"])
        cursor = first["next_cursor"]
        while cursor:
            nxt = (
                await client.get(
                    "events/raw-sources",
                    params={"page_size": 5, "cursor": cursor, "snapshot_at": snap},
                )
            ).json()
            seen_records.extend(nxt["items"])
            cursor = nxt["next_cursor"]
        assert len(seen_records) == total_resp["total"] == 13
        assert len({r["source_record_id"] for r in seen_records}) == 13
        assert {r["device_id"] for r in seen_records} == {"board-a", "board-b"}
        assert next(r for r in seen_records if r["source_record_id"] == "rec-00")[
            "security_event_id"
        ] == "evt-linked-1"

        # 4. 与慢速基准逐条顺序、字段完全相等。
        async with incident_db() as db:
            baseline = await board.list_raw_sources_live(
                db,
                (TENANT, frozenset({"board-a", "board-b"})),
                board.BoardFilters(page=1, page_size=100),
                snapshot_at=datetime.fromisoformat(snap),
                include_total=True,
            )
        assert [r["source_record_id"] for r in seen_records] == [
            r.source_record_id for r in baseline.items
        ]
        assert [r["occurrence_count"] for r in seen_records] == [
            r.occurrence_count for r in baseline.items
        ]

        # 5. 时间切片截断跨窗记录，与慢速基准完全相等。
        slice_params = {
            "start_time": (START + timedelta(seconds=70)).isoformat(),
            "end_time": (START + timedelta(seconds=90)).isoformat(),
            "include_total": True,
        }
        sliced = (await client.get("events/raw-sources", params=slice_params)).json()
        assert sliced["total"] == 1
        assert sliced["items"][0]["source_record_id"] == "rec-win"
        assert sliced["items"][0]["occurrence_count"] == 5

        # 6. 翻页途中撤销 board-b 权限：下一页与总数接口立即生效，零泄露。
        policy_ref["value"] = probe_access.ProbeAccessPolicy(
            tenant_id=TENANT,
            devices=["board-a", "board-b", "board-c"],
            subjects={"analyst": {"read": ["board-a"]}},
        )
        revoked_total = (
            await client.get("events/raw-sources/total", params={"snapshot_at": snap})
        ).json()
        assert revoked_total["total"] == 7  # 6 board-a + 1 rec-win
        revoked_page = (
            await client.get(
                "events/raw-sources",
                params={"page_size": 20, "cursor": first["next_cursor"], "snapshot_at": snap},
            )
        ).json()
        assert all(r["device_id"] == "board-a" for r in revoked_page["items"])


@pytest.mark.asyncio
async def test_telemetry_incremental_anti_conflation_boundary_revisions_and_backfill(incident_db):
    async with incident_db() as db, db.begin():
        db.add_all(
            [
                orm.SourceConnector(
                    connector_id=d, source_product="ohos_edr_probe", display_name=d
                )
                for d in ("board-a", "board-b")
            ]
        )
        # 同一 10 分钟桶内测试四个抗吞并维度 + 混合严重度切片 + 跨边界窗口。
        rows = [
            # 同设备、同桶、不同时钟段 (segment 1 vs 2 vs 另一 boot)
            _src("clk-1", "clk-1", device="board-a", at=START + timedelta(minutes=1), boot=BOOT_A, clock_segment=1, weight=2),
            _src("clk-2", "clk-2", device="board-a", at=START + timedelta(minutes=2), boot=BOOT_A, clock_segment=2, weight=3),
            _src("clk-3", "clk-3", device="board-a", at=START + timedelta(minutes=3), boot=BOOT_B, clock_segment=1, weight=4),
            # 同设备、同桶、不同规则修订
            _src("rev-1", "rev-1", device="board-a", at=START + timedelta(minutes=4), rule_revision="v1", weight=1),
            _src("rev-2", "rev-2", device="board-a", at=START + timedelta(minutes=4, seconds=10), rule_revision="v2", weight=5),
            # 同设备、同桶、不同缺口原因
            _src("gap-1", "gap-1", device="board-a", at=START + timedelta(minutes=5), event_name="COLLECTOR_GAP", event_type="A9_SYS_LOG", gap_layer="KERNEL_INOTIFY", gap_reason="watch_limit", weight=2),
            _src("gap-2", "gap-2", device="board-a", at=START + timedelta(minutes=5, seconds=5), event_name="COLLECTOR_GAP", event_type="A9_SYS_LOG", gap_layer="KERNEL_INOTIFY", gap_reason="watch_unavailable", weight=6),
            # 同组键内混合严重度 (low + medium)
            _src("mix-low", "mix-low", device="board-a", at=START + timedelta(minutes=12), severity="low", weight=2, agg_key="mixed-grp"),
            _src("mix-med", "mix-med", device="board-a", at=START + timedelta(minutes=13), severity="medium", weight=5, agg_key="mixed-grp"),
            # 另一设备完全隔离
            _src("dev-b", "dev-b", device="board-b", at=START + timedelta(minutes=12), severity="low", weight=9, agg_key="mixed-grp"),
            # 跨边界滚动窗口 (起点在 bucket 0，终点在 bucket 3)
            _src(
                "straddle",
                "straddle",
                device="board-a",
                at=START + timedelta(minutes=8),
                event_name="COLLECTOR_GAP",
                event_type="A9_SYS_LOG",
                severity="medium",
                gap_layer="KERNEL_INOTIFY",
                gap_reason="watch_scan_queue",
                weight=8,
                windows=[
                    [int((START + timedelta(minutes=8)).timestamp() * 1000), 3],
                    [int((START + timedelta(minutes=25)).timestamp() * 1000), 5],
                ],
                last_ms=int((START + timedelta(minutes=25)).timestamp() * 1000),
            ),
        ]
        db.add_all(rows)

    scope_a = (TENANT, frozenset({"board-a"}))
    scope_ab = (TENANT, frozenset({"board-a", "board-b"}))

    # 1. 触发器已自动标记脏桶；刷新前走脏桶实时回退，结果与慢速基准 100% 一致。
    async with incident_db() as db:
        dirty_count = await db.scalar(select(func.count()).select_from(orm.ProbeTelemetryDirty))
        assert dirty_count >= 2
        pre_fast = await board.list_groups(db, scope_a, board.GroupFilters(category="telemetry", page_size=50))
        pre_live = await board.list_telemetry_groups_live(db, scope_a, board.GroupFilters(category="telemetry", page_size=50))
        assert pre_fast.total == pre_live.total
        assert [g.model_dump() for g in pre_fast.items] == [g.model_dump() for g in pre_live.items]

    # 2. 后台刷新脏桶写入 probe_telemetry_bucket。
    async with incident_db() as db, db.begin():
        refreshed = await telemetry_board.refresh_dirty_buckets_batch(db, limit=64)
        assert refreshed >= 2
    async with incident_db() as db:
        assert await db.scalar(select(func.count()).select_from(orm.ProbeTelemetryDirty)) == 0
        bucket_rows = await db.scalar(select(func.count()).select_from(orm.ProbeTelemetryBucket))
        assert bucket_rows > 0

    # 3. 刷新后检查抗吞并维度、混合严重度筛选、边界时间切片、多页/游标分页、成员钻取全部与慢速基准一致。
    async with incident_db() as db:
        all_a = await board.list_groups(db, scope_a, board.GroupFilters(category="telemetry", page_size=50))
        live_a = await board.list_telemetry_groups_live(db, scope_a, board.GroupFilters(category="telemetry", page_size=50))
        assert all_a.total == live_a.total
        assert [g.model_dump() for g in all_a.items] == [g.model_dump() for g in live_a.items]
        # 验证四个抗吞并维度均未合并
        assert {g.clock_segment for g in all_a.items if g.clock_segment} >= {
            f"{BOOT_A}:1",
            f"{BOOT_A}:2",
            f"{BOOT_B}:1",
        }
        assert {g.rule_revision for g in all_a.items if g.rule_revision} >= {
            "r=v1|s=1",
            "r=v2|s=1",
        }
        assert {g.gap_reason for g in all_a.items if g.gap_reason} >= {
            "KERNEL_INOTIFY:watch_limit",
            "KERNEL_INOTIFY:watch_unavailable",
            "KERNEL_INOTIFY:watch_scan_queue",
        }

        # 混合严重度切片精确校验
        for sev in (Severity.LOW, Severity.MEDIUM):
            flt = board.GroupFilters(category="telemetry", severity=sev, page_size=50)
            fast_s = await board.list_groups(db, scope_ab, flt)
            live_s = await board.list_telemetry_groups_live(db, scope_ab, flt)
            assert fast_s.total == live_s.total
            assert [g.model_dump() for g in fast_s.items] == [g.model_dump() for g in live_s.items]

        # 边界时间切片（落在桶中间并切开 straddle 窗口）
        boundary_flt = board.GroupFilters(
            category="telemetry",
            start_time=START + timedelta(minutes=12, seconds=30),
            end_time=START + timedelta(minutes=26),
            page_size=50,
        )
        fast_b = await board.list_groups(db, scope_a, boundary_flt)
        live_b = await board.list_telemetry_groups_live(db, scope_a, boundary_flt)
        assert fast_b.total == live_b.total
        assert [g.model_dump() for g in fast_b.items] == [g.model_dump() for g in live_b.items]
        straddle_group = next(g for g in fast_b.items if g.gap_reason == "KERNEL_INOTIFY:watch_scan_queue")
        assert straddle_group.occurrence_count == 5

        # 所有分组的原始成员钻取都可完整查回
        member_ids = set()
        for grp in all_a.items:
            members = await board.list_members(db, scope_a, board.BoardFilters(page_size=50), grp.group_id)
            assert members.total == grp.event_count
            member_ids.update(m.event_id for m in members.items)
        assert member_ids == {
            "clk-1", "clk-2", "clk-3", "rev-1", "rev-2",
            "gap-1", "gap-2", "mix-low", "mix-med", "straddle",
        }

    # 4. 来源修订（UPDATE）与安全事件提升（SourceEventLink INSERT）均触发精确重算。
    async with incident_db() as db, db.begin():
        row = await db.get(orm.SourceObject, "clk-1")
        assert row is not None
        row.current_state_version = 2
        row.normalized = {**row.normalized, "window_agg_count": 11}
        db.add(
            orm.SecurityEvent(
                event_id="evt-promote-1",
                event_type="A1_PROCESS",
                title="promoted",
                status="new",
                severity="high",
                creation_source_ref={
                    "source_tenant_id": TENANT,
                    "source_product": "ohos_edr_probe",
                    "connector_id": "board-a",
                    "source_kind": "alert",
                    "source_object_id": "clk-2",
                },
            )
        )
        await db.flush()
        db.add(orm.SourceEventLink(source_record_id="clk-2", event_id="evt-promote-1", role="primary"))

    async with incident_db() as db:
        # 未跑后台刷新也必须立刻看到更正和提升结果（零陈旧）
        imm_fast = await board.list_groups(db, scope_a, board.GroupFilters(category="telemetry", page_size=50))
        imm_live = await board.list_telemetry_groups_live(db, scope_a, board.GroupFilters(category="telemetry", page_size=50))
        assert [g.model_dump() for g in imm_fast.items] == [g.model_dump() for g in imm_live.items]
        assert any(g.rule_revision == "s=2" and g.occurrence_count == 11 for g in imm_fast.items)
        assert not any(g.clock_segment == f"{BOOT_A}:2" for g in imm_fast.items)

    # 5. 读路径绝不写库 + 历史补列由可恢复后台任务分批完成。
    async with incident_db() as db, db.begin():
        await db.execute(
            text("UPDATE source_object SET board_seen_at = NULL, board_clock_segment = NULL WHERE source_record_id IN ('rev-1', 'rev-2', 'gap-1')")
        )
    writes: list[str] = []

    def track_writes(_conn, _cursor, statement, _params, _ctx, _many):
        upper = statement.lstrip().upper()
        if upper.startswith(("INSERT", "UPDATE", "DELETE")):
            writes.append(upper.split()[0])

    async with incident_db() as db:
        event.listen(db.bind.sync_engine, "before_cursor_execute", track_writes)
        try:
            fallback_page = await board.list_groups(db, scope_a, board.GroupFilters(category="telemetry", page_size=50))
            fallback_raw = await board.list_raw_sources(db, scope_a, board.RawSourceFilters(page_size=50, include_total=True))
        finally:
            event.remove(db.bind.sync_engine, "before_cursor_execute", track_writes)
    assert writes == []  # 读路径零写入！
    assert fallback_page.total > 0 and fallback_raw.total == 10

    # 分批后台补列（每批 2 条，可断点续跑）
    steps = []
    while True:
        async with incident_db() as db, db.begin():
            step = await telemetry_board.backfill_board_stamps_batch(db, limit=2)
            steps.append(step)
            if step["done"]:
                break
    assert len(steps) >= 2 and sum(s["processed"] for s in steps) == 3
    async with incident_db() as db, db.begin():
        await telemetry_board.refresh_dirty_buckets_batch(db, limit=64)
    async with incident_db() as db:
        progress = await db.get(orm.ProbeTelemetryBackfill, telemetry_board.BACKFILL_TASK_KEY)
        assert progress is not None and progress.state == "done" and progress.processed_count == 3


@pytest.mark.asyncio
async def test_investigation_queue_no_write_on_read_bulk_hydration_and_decoupled_pending(
    incident_db, monkeypatch
):
    from tests.unit.test_investigation_closure_batch3 import _connector, _seed_stage

    async with incident_db() as db, db.begin():
        db.add_all([_connector("board-a"), _connector("board-b")])
        for idx in range(6):
            dev = "board-a" if idx < 4 else "board-b"
            batch = f"173500000{idx}000:" + (f"{idx:02x}" * 32)
            await _seed_stage(
                db,
                event_id=f"high-{idx}",
                device=dev,
                severity="high",
                rule="ransomware_bulk_rename",
                objects=[f"obj-{idx}-1", f"obj-{idx}-2"],
                refs=[f"ref-{idx}-1", f"ref-{idx}-2"],
                batch=batch,
                occurred=START + timedelta(seconds=idx * 20),
            )
            await _seed_stage(
                db,
                event_id=f"crit-{idx}",
                device=dev,
                severity="critical",
                rule="ransomware_combined",
                objects=[f"obj-{idx}-2", f"obj-{idx}-3"],
                refs=[f"ref-{idx}-2b", f"ref-{idx}-3"],
                batch=batch,
                occurred=START + timedelta(seconds=idx * 20 + 2),
            )
        # 添加已成立的低风险端侧案件，验证优化不隐藏低等级案件
        obs = orm.BehaviorObservation(
            observation_id="obs-low-1",
            source_tenant_id=TENANT,
            detection_scope_id="ohos",
            source_product="ohos_edr_probe",
            connector_id="board-a",
            source_kind="alert",
            source_object_id="obs-low-1",
            source_revision=1,
            source_ref={"source_product": "ohos_edr_probe", "connector_id": "board-a"},
            observed_at=START,
            ingested_at=START,
            entity_refs=[],
            action="execute",
            category="process",
            normalized_attributes={"source_event_name": "PROC_EXEC"},
            schema_version="1.0",
            projection_schema_version="1.0",
            content_hash="a" * 64,
            observation_hash="b" * 64,
            idempotency_key="obs-low-1",
            provenance={"source_record_id": "obs-low-1"},
        )
        db.add(obs)
        db.add(
            orm.ProbeIncident(
                incident_id="pinc-low-1",
                source_tenant_id=TENANT,
                device_id="board-a",
                boot_id=BOOT_A,
                file_path="/data/local/tmp/low",
                pid=101,
                start_ticks=50,
                exec_gen=1,
                identity_key="low-key",
                title="低等级端侧案件",
                evidence_strength="exec_only",
                first_seen=START,
                last_seen=START,
                timeline=[{"relation_code": "execution", "execution_status": "observed"}],
                observation_ids=["obs-low-1"],
                source_object_ids=["obs-low-1"],
                security_event_ids=[],
                candidate_ids=[],
                missing_steps=["connect"],
                publication_version=1,
            )
        )
        # 添加待核关联批次（board-a 3 批 + board-b 2 批）
        pending_notes = []
        for idx in range(5):
            dev = "board-a" if idx < 3 else "board-b"
            oid = f"pend-obs-{idx}"
            db.add(
                orm.BehaviorObservation(
                    observation_id=oid,
                    source_tenant_id=TENANT,
                    detection_scope_id="ohos",
                    source_product="ohos_edr_probe",
                    connector_id=dev,
                    source_kind="alert",
                    source_object_id=oid,
                    source_revision=1,
                    source_ref={"source_product": "ohos_edr_probe", "connector_id": dev},
                    observed_at=START + timedelta(seconds=idx * 30),
                    ingested_at=START + timedelta(seconds=idx * 30),
                    entity_refs=[],
                    action="close_write",
                    category="file",
                    normalized_attributes={"boot_id": BOOT_A, "file_path": f"/data/p/{idx}.txt"},
                    schema_version="1.0",
                    projection_schema_version="1.0",
                    content_hash=f"{idx:064x}",
                    observation_hash=f"{idx + 100:064x}",
                    idempotency_key=oid,
                    provenance={"source_record_id": oid},
                )
            )
            pending_notes.append(
                {
                    "note_id": f"note-{idx}",
                    "batch_id": f"batch-{idx}",
                    "tenant": TENANT,
                    "device": dev,
                    "path": f"/data/p/{idx}.txt",
                    "reason": "object_only",
                    "observation_ids": [oid],
                    "idempotency_key": f"pend-key-{idx}",
                }
            )
        await db.flush()
        await pending_activity.append(db, pending_notes)
        await refresh_groups(db, TENANT)

    policy_ref = {
        "value": probe_access.ProbeAccessPolicy(
            tenant_id=TENANT,
            devices=["board-a", "board-b"],
            subjects={"analyst": {"read": ["board-a", "board-b"], "investigate": ["board-a", "board-b"]}},
        )
    }
    analyst = auth.Principal(subject="analyst", tenant_id=TENANT, roles=[auth.ROLE_ANALYST])
    monkeypatch.setattr(probe_access, "probe_access_policy", lambda: policy_ref["value"])
    monkeypatch.setattr(probe_scope, "probe_access_policy", lambda: policy_ref["value"])
    monkeypatch.setattr(incidents_api, "probe_access_policy", lambda: policy_ref["value"])

    async def get_analyst(_request=None):
        return analyst

    monkeypatch.setattr(probe_scope, "get_principal", get_analyst)
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    app.include_router(incidents_api.router, prefix="/api/v1")
    app.dependency_overrides[auth.get_principal] = get_analyst
    app.dependency_overrides[incidents_api._get_session_factory] = lambda: incident_db

    sql_statements: list[str] = []

    def track_sql(_conn, _cursor, statement, _params, _ctx, _many):
        sql_statements.append(statement.strip())

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        # 1. 稳态主队列查询（include_pending=false）不执行任何写事务且低等级案件与阶段完整保留。
        async with incident_db() as probe_conn:
            sync_engine = probe_conn.bind.sync_engine
        event.listen(sync_engine, "before_cursor_execute", track_sql)
        try:
            res = await client.get(
                "incidents", params={"priority": True, "page_size": 20, "include_pending": False}
            )
        finally:
            event.remove(sync_engine, "before_cursor_execute", track_sql)
        assert res.status_code == 200, res.text
        data = res.json()
        # 稳态读请求不应写入 probe_investigation_group（允许 queue_snapshot 仅在超一页时写入）
        assert not any(
            s.upper().startswith(("INSERT INTO PROBE_INVESTIGATION_GROUP", "UPDATE PROBE_INVESTIGATION_GROUP", "DELETE FROM PROBE_INVESTIGATION_GROUP"))
            for s in sql_statements
        )
        # 6 条告警批量加载（绝无 3*N 逐条 N+1 爆炸）
        assert len(sql_statements) < 25
        assert data["alert_total"] == 6
        assert data["incident_total"] == 1  # 低等级端侧案件未被隐藏
        assert data["incidents"][0]["incident_id"] == "pinc-low-1"
        assert all(a["stage_count"] == 2 for a in data["alerts"])
        assert data["pending"] == [] and data["pending_total"] == 0

        # 2. 独立待核分页接口与独立计数接口返回精确结果。
        pend_p1 = (await client.get("incidents/pending", params={"page": 1, "page_size": 2})).json()
        pend_p2 = (await client.get("incidents/pending", params={"page": 2, "page_size": 2})).json()
        pend_p3 = (await client.get("incidents/pending", params={"page": 3, "page_size": 2})).json()
        assert pend_p1["total"] == pend_p2["total"] == pend_p3["total"] == 5
        all_pend_ids = [
            item["note_id"]
            for page in (pend_p1, pend_p2, pend_p3)
            for item in page["items"]
        ]
        assert len(all_pend_ids) == len(set(all_pend_ids)) == 5

        counts = (await client.get("incidents/counts", params={"priority": True})).json()
        assert counts == {
            "incident_total": 1,
            "cross_domain_total": 0,
            "alert_total": 6,
            "pending_total": 5,
            "total": 7,
        }

        # 3. 撤权后主队列、待核与计数接口全部即时生效。
        policy_ref["value"] = probe_access.ProbeAccessPolicy(
            tenant_id=TENANT,
            devices=["board-a", "board-b"],
            subjects={"analyst": {"read": ["board-a"], "investigate": ["board-a"]}},
        )
        revoked_counts = (await client.get("incidents/counts", params={"priority": True})).json()
        assert revoked_counts == {
            "incident_total": 1,
            "cross_domain_total": 0,
            "alert_total": 4,
            "pending_total": 3,
            "total": 5,
        }
        revoked_pend = (await client.get("incidents/pending", params={"page": 1, "page_size": 20})).json()
        assert revoked_pend["total"] == 3
        assert {item["device_id"] for item in revoked_pend["items"]} == {"board-a"}
        revoked_main = (
            await client.get("incidents", params={"priority": True, "include_pending": False})
        ).json()
        assert revoked_main["alert_total"] == 4
        assert {a["device_id"] for a in revoked_main["alerts"]} == {"board-a"}


@pytest.mark.asyncio
async def test_explain_plans_use_indexes_without_temp_spills(incident_db):
    async with incident_db() as db, db.begin():
        db.add_all(
            [
                orm.SourceConnector(
                    connector_id=d, source_product="ohos_edr_probe", display_name=d
                )
                for d in ("board-a", "board-b")
            ]
        )
        # 注入足够行数让 PG 优化器走真实成本模型并验证零临时文件。
        rows = [
            _src(
                f"plan-{i:04d}",
                f"plan-obj-{i:04d}",
                device="board-a" if i % 2 == 0 else "board-b",
                at=START + timedelta(seconds=i * 3),
                event_name="COLLECTOR_GAP" if i % 3 == 0 else "PROC_FORK",
                event_type="A9_SYS_LOG" if i % 3 == 0 else "A1_PROCESS",
                severity="low",
                gap_layer="KERNEL_INOTIFY" if i % 3 == 0 else None,
                gap_reason="watch_limit" if i % 3 == 0 else None,
                agg_key=f"grp-{i % 150}",
            )
            for i in range(600)
        ]
        db.add_all(rows)
    async with incident_db() as db, db.begin():
        await telemetry_board.refresh_dirty_buckets_batch(db, limit=256)
    async with incident_db() as db:
        await db.execute(text("ANALYZE source_object"))
        await db.execute(text("ANALYZE probe_telemetry_bucket"))
        raw_plan = "\n".join(
            (
                await db.execute(
                    text("""
                        EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)
                        SELECT per_dev_raw.*
                        FROM unnest(ARRAY['board-a','board-b']::varchar[]) AS d(device_id)
                        JOIN LATERAL (
                            SELECT source_record_id, source_object_id, connector_id, board_last_at
                            FROM source_object
                            WHERE source_tenant_id = 'ohos'
                              AND connector_id = d.device_id
                              AND source_product IN ('ohos_edr_probe', 'ohos_probe')
                              AND board_seen_at IS NOT NULL
                            ORDER BY board_last_at DESC, source_object_id ASC, source_record_id ASC
                            LIMIT 21
                        ) AS per_dev_raw ON true
                        ORDER BY per_dev_raw.board_last_at DESC, per_dev_raw.source_object_id ASC, per_dev_raw.source_record_id ASC
                        LIMIT 21
                    """)
                )
            ).scalars()
        )
        assert "ix_source_object_probe_raw_device_order" in raw_plan
        assert "temp written" not in raw_plan

        tele_plan = "\n".join(
            (
                await db.execute(
                    text("""
                        EXPLAIN (ANALYZE, BUFFERS, TIMING OFF)
                        SELECT per_dev_b.*
                        FROM unnest(ARRAY['board-a','board-b']::varchar[]) AS d(device_id)
                        JOIN LATERAL (
                            SELECT tenant_id, device_id, bucket, group_digest, last_seen
                            FROM probe_telemetry_bucket
                            WHERE tenant_id = 'ohos'
                              AND device_id = d.device_id
                              AND severity_slice = '*'
                            ORDER BY last_seen DESC, group_digest ASC
                            LIMIT 21
                        ) AS per_dev_b ON true
                        ORDER BY per_dev_b.last_seen DESC, per_dev_b.group_digest ASC
                        LIMIT 21
                    """)
                )
            ).scalars()
        )
        assert "ix_probe_telemetry_bucket_device_order" in tele_plan
        assert "temp written" not in tele_plan


@pytest.mark.asyncio
async def test_concurrent_readers_on_raw_telemetry_and_incidents(incident_db, monkeypatch):
    async with incident_db() as db, db.begin():
        db.add(orm.SourceConnector(connector_id="board-a", source_product="ohos_edr_probe", display_name="a"))
        db.add_all(
            [
                _src(f"conc-{i:03d}", f"conc-obj-{i:03d}", at=START + timedelta(seconds=i * 10))
                for i in range(60)
            ]
        )
    async with incident_db() as db, db.begin():
        await telemetry_board.refresh_dirty_buckets_batch(db, limit=64)

    scope = (TENANT, frozenset({"board-a"}))

    async def worker():
        async with incident_db() as db:
            raw = await board.list_raw_sources(db, scope, board.RawSourceFilters(page_size=20))
            tot, _ = await board.count_raw_sources(db, scope, board.RawSourceFilters(), snapshot_at=raw.snapshot_at)
            grp = await board.list_groups(db, scope, board.GroupFilters(category="telemetry", page_size=20))
            assert len(raw.items) == 20 and tot == 60 and grp.total > 0

    await asyncio.gather(*(worker() for _ in range(10)))
