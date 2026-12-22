"""双板压缩重放经 TLS、重建网关、PG 去重和设备详情查询。"""

import json
import os
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest
import test_ohos_probe_spool as transport
import test_ohos_probe_tls as tls
from sqlalchemy import select
from test_ohos_probe_business_rework3 import harness as harness
from test_ohos_probe_timeline import timeline_db as timeline_db

from app.adapters.ohos_probe.gap_accounting import _present, recent_collector_gaps
from app.adapters.ohos_probe.runtime import ingest_probe_event
from app.adapters.ohos_probe.server import OhosProbeSessionManager
from app.adapters.ohos_probe.telemetry_rollup import expand_telemetry
from app.adapters.ohos_probe.translator import translate_security_event
from app.db.models import SourceObject
from app.services.event_alert_groups import (
    BoardFilters,
    GroupFilters,
    list_groups,
    list_members,
    list_raw_sources,
)

certificates = tls.certificates
tls_client_binary = tls.tls_client_binary


@pytest.fixture
def groups():
    if not (folder := os.environ.get("EDR_TELEMETRY_FRAMES")):
        pytest.skip("使用 bash tools/test_telemetry_rollup.sh --soc 生成 C++ 帧")
    result = {}
    for stream in ("Bavc", "Agap", "Bgap"):
        for line in (Path(folder) / f"{stream}-default.ndjson").read_text().splitlines():
            frame = json.loads(line)
            payload = frame["payload"]
            if payload.get("telemetryClass"):
                key = payload.get("reason", "selinux")
                if key == "watch_unavailable" and payload.get("root") != "/data/app/el2":
                    continue
                if (
                    key not in result
                    or payload["telemetryRecords"] > result[key]["payload"]["telemetryRecords"]
                ):
                    result[key] = frame
    assert set(result) == {
        "selinux",
        "watch_limit",
        "watch_unavailable",
        "watch_scan_queue",
        "writer_truncated",
        "signature_budget",
    }
    return result


def test_untrusted_parts(groups):
    for frame in groups.values():
        assert expand_telemetry(frame)
        for key, value in (
            ("telemetryLastMs", 0),
            ("telemetryFirstMs", True),
            ("telemetryRecords", 1),
            ("telemetryParts", frame["payload"]["telemetryParts"] * 8),
        ):
            changed = deepcopy(frame)
            changed["payload"][key] = value
            assert not expand_telemetry(changed)
        for key in (
            "deviceId",
            "reason",
            "scopeEntry",
            "userId",
            "countUnit",
            "errorCode",
            "source",
        ):
            changed = deepcopy(frame)
            changed["payload"]["telemetryParts"][0]["values"][key] = "spoof"
            assert not expand_telemetry(changed)
        changed = deepcopy(frame)
        changed["payload"]["telemetryParts"][1]["eventId"] = frame["eventId"]
        assert not expand_telemetry(changed)
        assert translate_security_event(changed).normalized_attributes["telemetry_invalid"]
    changed = deepcopy(groups["watch_limit"])
    changed["payload"]["count"] += 1
    assert not expand_telemetry(changed)


async def _replay_tls(groups, certificates, tls_client_binary, tmp_path, monkeypatch):
    directory = tls.provision(tmp_path / "probe", certificates)
    with monkeypatch.context() as scoped:
        scoped.setenv("OHOS_PROBE_TOKEN", tls.TOKEN)
        scoped.setenv("OHOS_PROBE_DEVICES", json.dumps({"board": tls.SECRET}))
        scoped.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)
        manager = OhosProbeSessionManager(state_path=str(tmp_path / "restarted.json"))
        manager.set_event_ingest_callback(ingest_probe_event)
        async with transport.replay_listener(tls.config(certificates, "tls"), manager) as server:
            async with tls.client(
                tls_client_binary, server.bound_port, "127.0.0.1", directory, "tls"
            ) as process:
                assert await tls.line(process) == b"TLS_READY resumed=0"
                for sample in reversed(list(groups.values())):
                    wire = transport.replay_envelope(tls.signed(dict(sample)))
                    await tls.instruct(process, b"WRITE " + wire)
                    await tls.instruct(process, b"READ")
                    ack = json.loads((await tls.line(process)).removeprefix(b"DOWNLINK "))
                    assert ack == {
                        "msgType": "UPLINK_ACK",
                        "status": "committed",
                        "deliveryId": sample["deliveryId"],
                    }
                await tls.instruct(process, b"CLOSE")
                assert await tls.line(process) == b"TLS_CLOSED"
                assert await process.wait() == 0


@pytest.mark.asyncio
async def test_replay(
    timeline_db, harness, groups, certificates, tls_client_binary, tmp_path, monkeypatch
):
    send, api, _ = harness
    expected = {}
    for frame in groups.values():
        await send(frame)
        if frame["source"]["layer"] == "KERNEL_INOTIFY":
            for part in expand_telemetry(frame):
                row = SimpleNamespace(source_record_id="", raw_payload=part, ingested_at=None)
                expected[part["eventId"]] = _present(row, "KERNEL_INOTIFY", "board")
    await timeline_db.kw["bind"].dispose()
    await _replay_tls(groups, certificates, tls_client_binary, tmp_path, monkeypatch)
    async with timeline_db() as db:
        records = list((await db.scalars(select(SourceObject.raw_payload))).all())
        assert len(records) == len(groups)
        for record in records:
            original = groups[record["payload"].get("reason", "selinux")]
            assert record["payload"] == original["payload"]
            assert record["windowAggCount"] == original["windowAggCount"]
        assert not (await recent_collector_gaps(db, "another", "board"))["items"]
        assert not (await recent_collector_gaps(db, "ohos", "other"))["items"]

    client, grant = api()
    async with client:
        url = "connectors/board/collector-gaps"
        response = await client.get(url)
        assert response.status_code == 200, response.text
        rows = response.json()["items"]
        assert len(rows) == len(expected) == len({r["id"] for r in rows})
        assert any(r.get("permission_denied") and r.get("user_id") for r in rows)
        for item in rows:
            detail = expected.pop(item.pop("source_event_id"))
            assert dict(item, id="", recorded_ms=None) == detail
        assert not expected
        grant(["other"])
        assert (await client.get(url)).status_code == 404
    print(f"TELEMETRY_PG_PASS raw={len(records)} ack={len(groups)} details={len(rows)}")


@pytest.mark.asyncio
async def test_journal_overflow_replay(
    timeline_db, harness, groups, certificates, tls_client_binary, tmp_path, monkeypatch
):
    path = Path(os.environ["EDR_TELEMETRY_FRAMES"]) / "patrol.ndjson"
    samples = {}
    for line in path.read_bytes().splitlines():
        f = json.loads(line)
        payload = f["payload"]
        state = payload.get("watchState")
        if state in ("opened", "changed", "recovered") or (state == "ongoing" and "telemetryParts" in payload):
            samples.setdefault(state, f)
        if len(samples) == 4:
            break
    assert len(samples) == 4
    send, _, _ = harness
    expected = set()
    for f in samples.values():
        await send(f)
        parts = expand_telemetry(f) if "telemetryParts" in f["payload"] else [f]
        expected.update(part["eventId"] for part in parts)
    await timeline_db.kw["bind"].dispose()
    await _replay_tls(samples, certificates, tls_client_binary, tmp_path, monkeypatch)
    async with timeline_db() as db:
        records = (await db.execute(select(SourceObject.source_record_id, SourceObject.raw_payload))).all()
        originals = {key: body["eventId"] for key, body in records}
        assert len(records) == len(samples)
        items = (await recent_collector_gaps(db, "ohos", "board"))["items"]
        assert len(items) == len(expected) > len(records)
        # 展开帧带原始事件 ID，单条状态记录使用归档主键。
        assert {
            item["source_event_id"] if "source_event_id" in item else originals[item["id"]]
            for item in items
        } == expected
        print(f"GAP_JOURNAL_TLS_PASS ack={len(records)} evidence={len(items)}")


@pytest.mark.asyncio
async def test_logical_limit(groups):
    frame = groups["watch_limit"]
    assert len(expand_telemetry(frame)) == 12

    class Store:
        calls = 0

        async def execute(self, query):
            self.calls += 1
            records = (
                [
                    SimpleNamespace(raw_payload=frame, source_record_id=str(i), ingested_at=None)
                    for i in range(6)
                ]
                if self.calls == 2
                else []
            )
            return SimpleNamespace(all=lambda: records)

    page = await recent_collector_gaps(Store(), "ohos", "board")
    assert len(page["items"]) == 64
    assert page["truncated_sources"] == ["KERNEL_INOTIFY"]


@pytest.mark.asyncio
async def test_rollup_board_filters(timeline_db, harness, groups):
    send, _, _ = harness
    frame = groups["selinux"]
    await send(frame)
    parts = expand_telemetry(frame)
    assert len(parts) >= 3
    scope = ("ohos", frozenset({"board"}))

    def stamp(index):
        return datetime.fromtimestamp(parts[index]["timestampMs"] / 1000, UTC)

    async with timeline_db() as db:
        page = await list_groups(db, scope, GroupFilters(category="telemetry"))
        assert len(page.items) == 1
        row = page.items[0]
        assert row.first_seen == stamp(0) and row.last_seen == stamp(-1)
        assert row.occurrence_count == frame["windowAggCount"] and row.event_count == 1
        target = stamp(1)
        filters = GroupFilters(category="telemetry", start_time=target, end_time=target)
        page = await list_groups(db, scope, filters)
        assert len(page.items) == 1
        row = page.items[0]
        assert row.first_seen == row.last_seen == target
        assert row.occurrence_count == parts[1]["windowAggCount"]
        members = await list_members(db, scope, filters, row.group_id)
        assert members.total == 1 and members.items[0].occurrence_count == row.occurrence_count
        raw = await list_raw_sources(db, scope, filters)
        assert raw.total == 1 and raw.items[0].occurrence_count == row.occurrence_count
        assert not (await list_raw_sources(db, ("other", scope[1]), filters)).items
        between = datetime.fromtimestamp((parts[1]["timestampMs"] - 1) / 1000, UTC)
        empty = BoardFilters(start_time=between, end_time=between)
        assert not (await list_raw_sources(db, scope, empty)).items
        print("TELEMETRY_BOARD_PASS partial=1 between=0 scoped=1")
