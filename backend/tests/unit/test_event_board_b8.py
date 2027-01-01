"""B8。真实接入、授权范围和分页快照，使用 B5 的独立 PostgreSQL 测试环境。"""

import re
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import SecurityEvent, SourceEventLink, SourceObject
from tests.unit import test_stats_scope_b5 as b5

pytestmark = pytest.mark.asyncio
desk = b5.desk
sdk_package = b5.sdk_package
panel = b5.panel


async def _page(ctx, endpoint="events", **params):
    response = await ctx.client.get(endpoint, params=params)
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "private, no-store"
    scope = response.headers["x-soc-scope"]
    assert re.fullmatch(r"v1\.[0-9a-f]{64}", scope)
    return scope, response.json()


async def test_server_orders_before_paging_with_stable_ties_and_real_zero(panel):
    rows = [panel.a] + [await b5._ingest(panel, "lab", f"lab-{i}") for i in range(4)]
    ids = sorted(row.event_id for row in rows)
    now = datetime.now(UTC)
    async with panel.db.begin() as db:
        for i, event_id in enumerate(ids):
            row = await db.get(SecurityEvent, event_id)
            row.created_at = now - timedelta(minutes=[4, 0, 2, 2, 1][i])
            row.severity = ["high", "critical", "medium", "high", "low"][i]
            row.risk_score = [0, 71, 71, 43, 0][i]
            # 同为数据库 0，只有第一条有明确零分依据。布尔值不是分数。
            row.event_context_snapshot = {"risk_assessment": {"risk_score": 0 if i == 0 else False}}

    for field, direction, order in (
        (None, None, [1, 4, 2, 3, 0]),
        ("created_at", "asc", [0, 2, 3, 4, 1]),
        ("severity", "asc", [4, 2, 0, 3, 1]),
        ("severity", "desc", [1, 0, 3, 2, 4]),
        ("risk_score", "asc", [4, 0, 3, 1, 2]),
        ("risk_score", "desc", [1, 2, 3, 0, 4]),
    ):
        sort = {"sort_by": field, "sort_order": direction} if field else {}
        combined = []
        for number in (1, 2, 3):
            _, result = await _page(panel, page=number, page_size=2, **sort)
            assert (result["total"], result["page"], result["page_size"]) == (5, number, 2)
            combined.extend(result["items"])
        assert [item["event_id"] for item in combined] == [ids[i] for i in order]
        scores = {item["event_id"]: item["assessment_score"] for item in combined}
        assert scores[ids[0]] == 0 and scores[ids[4]] is None


async def test_group_members_and_sources_reauthorize_in_the_same_scope_as_the_board(panel):
    await b5._ingest(panel, "lab", "lab-second")
    full, all_events = await _page(panel)
    assert all_events["total"] == 2

    panel.actor.device_ids = frozenset({"lab-main"})
    limited, board = await _page(panel)
    assert full != limited and board["total"] == 1
    stamp, groups = await _page(panel, "events/alert-groups", category="alerts")
    assert stamp == limited and groups["total"] == 1
    (group,) = groups["items"]
    assert (group["tenant_id"], group["device_id"]) == ("lab", "lab-main")
    path = f"events/alert-groups/{group['group_id']}/members"
    stamp, members = await _page(panel, path)
    assert stamp == limited and members["total"] == 1
    assert members["items"][0]["event_id"] == panel.a.event_id
    stamp, sources = await _page(panel, "events/raw-sources")
    assert stamp == limited and sources["total"] == 1
    assert sources["items"][0]["device_id"] == "lab-main"

    panel.actor.tenant_id, panel.actor.device_ids = "org2", None
    other, other_events = await _page(panel)
    assert other not in {full, limited} and other_events["total"] == 1
    stamp, old_group = await _page(panel, path)
    assert stamp == other and old_group["items"] == [] and old_group["total"] == 0
    panel.actor.tenant_id = None
    for endpoint in ("events", "events/alert-groups", path, "events/raw-sources"):
        assert (await panel.client.get(endpoint)).status_code == 403


async def test_raw_sources_never_reveal_hidden_link_ids_status_or_group_membership(panel):
    second = await b5._ingest(panel, "lab", "lab-second")
    async with panel.db.begin() as db:
        for event, status in ((panel.a, "new"), (second, "triaging"), (panel.b, "closed")):
            row = await db.get(SecurityEvent, event.event_id)
            row.status = status
        # 同一可见设备上有两条来源。第一条仅关联不可见事件，第二条也有本机事件。
        for key, targets in (
            ("only-hidden", [panel.b, second]),
            ("mixed", [panel.b, panel.a, second]),
        ):
            db.add(
                SourceObject(
                    source_record_id=key,
                    source_product="portlab",
                    source_tenant_id="lab",
                    connector_id="lab-main",
                    source_kind="alert",
                    source_object_id=key,
                )
            )
            await db.flush()
            for target in targets:
                db.add(
                    SourceEventLink(source_record_id=key, event_id=target.event_id, role="related")
                )

    path = "events/raw-sources"
    panel.actor.device_ids = frozenset({"lab-main"})
    _, sources = await _page(panel, path)
    assert sources["total"] == 3
    refs = {item["source_record_id"]: item["security_event_id"] for item in sources["items"]}
    assert refs["mixed"] == panel.a.event_id and refs["only-hidden"] is None
    for status in ("closed", "triaging"):
        _, filtered = await _page(panel, path, status=status)
        assert filtered["total"] == 0 and not filtered["items"]
    _, visible = await _page(panel, path, status="new")
    assert visible["total"] == 2
    assert all(row["security_event_id"] == panel.a.event_id for row in visible["items"])
    _, groups = await _page(panel, "events/alert-groups", category="telemetry")
    (group,) = groups["items"]
    _, members = await _page(panel, f"events/alert-groups/{group['group_id']}/members")
    assert [item["event_id"] for item in members["items"]] == ["only-hidden"]
    assert members["items"][0]["status"] is None

    # 组织全量可见时应保留跨设备关联，状态筛选同时限定实际返回的事件。
    panel.actor.device_ids = None
    _, filtered = await _page(panel, path, status="triaging")
    assert filtered["total"] == 3
    assert all(row["security_event_id"] == second.event_id for row in filtered["items"])
    _, hidden_tenant = await _page(panel, path, status="closed")
    assert hidden_tenant["total"] == 0
    panel.actor.device_ids = frozenset()
    for endpoint in (path, "events/alert-groups?category=telemetry"):
        _, denied = await _page(panel, endpoint)
        assert denied["total"] == 0


async def test_count_rows_and_writeback_share_one_snapshot_across_a_committed_change(
    panel, monkeypatch
):
    async with panel.db.begin() as db:
        row = await db.get(SecurityEvent, panel.a.event_id)
        row.status = "new"
        row.disposition_policy = "required"

    original = AsyncSession.scalar
    committed = False

    async def change_after_count(reader, statement, *args, **kwargs):
        nonlocal committed
        total = await original(reader, statement, *args, **kwargs)
        if (
            not committed
            and getattr(statement, "is_select", False)
            and any(
                getattr(table, "name", None) == SecurityEvent.__tablename__
                for table in statement.get_final_froms()
            )
        ):
            # 只控制两个事务的先后次序，计数、取行和投影均查真实表。
            committed = True
            async with panel.db.begin() as writer:
                row = await writer.get(SecurityEvent, panel.a.event_id)
                row.status = "triaging"
                writer.add(b5._action(panel.a, "b8-snapshot", "success", "pending"))
        return total

    monkeypatch.setattr(AsyncSession, "scalar", change_after_count)
    _, before = await _page(panel, status="new")
    assert committed and before["total"] == 1
    (item,) = before["items"]
    assert (item["status"], item["writeback_readiness"]) == ("new", "capability_unknown")
    _, empty = await _page(panel, status="new")
    assert empty["total"] == 0 and not empty["items"]
    _, after = await _page(panel, status="triaging")
    (item,) = after["items"]
    assert (item["status"], item["writeback_readiness"]) == ("triaging", "ready")
