"""同库回归发行基线。纯 SOC 合成帧与端侧实帧测试独立，保留原测试的外部夹具要求。"""

import asyncio
import base64
import json
import ssl
import zlib

import pytest
import test_cross_session_regression as sessions
import test_ohos_probe_spool as spool
import test_ohos_probe_telemetry_rollup as rollup
import test_ohos_probe_tls as tls
from sqlalchemy import func, select
from test_ohos_probe_business_rework3 import harness as harness
from test_ohos_probe_dual_calibration import registration
from test_ohos_probe_timeline import TIME, frame
from test_ohos_probe_timeline import timeline_db as timeline_db

from app.adapters.ohos_probe.runtime import ingest_probe_event
from app.adapters.ohos_probe.server import OhosProbeSessionManager
from app.adapters.ohos_probe.timeline import read_source_timeline
from app.db import models as m

certificates = tls.certificates


def aggregate(reason):
    first = TIME - TIME % 600_000
    avc = reason == "selinux"
    watch = reason.startswith("watch_")
    payload = {}
    if avc:
        kind, layer = "selinux_repeat", "HILOG"
    elif watch:
        kind, layer = "watch_delta", "KERNEL_INOTIFY"
        denied = reason == "watch_unavailable"
        payload.update(
            countUnit="failed_attempt" if denied else "limit_hit",
            countMode="delta",
            lostCountKnown=False,
            dropped=0,
            root="/data/app/el2",
            scopeEntry="100",
            rootGeneration=1,
            operation="add_watch",
            errorCode=13 if denied else 28,
        )
        if reason != "watch_scan_queue":
            payload["watchState"] = "ongoing"
    else:
        kind = "budget_delta"
        layer = "SIGNATURE" if reason == "signature_budget" else "KERNEL_PROCFS"
    if not avc:
        payload["reason"] = reason
    parts = []
    for i in range(12 if reason == "watch_limit" else 3):
        stamp = first + 20 * i
        if avc:
            values = dict(loggedAtMs=stamp, windowFirstMs=stamp, windowLastMs=stamp)
        elif watch:
            values = dict(
                count=i + 1,
                gapFromMs=stamp,
                gapToMs=stamp,
                directory=f"/data/app/el2/100/{i}",
                locationCount=1,
                locationKnown=True,
                locationTruncated=False,
                firstFailureMs=stamp,
                lastFailureMs=stamp,
                attemptsSinceFailure=i + 1,
            )
        else:
            values = dict(dropped=i + 1)
        parts.append(
            dict(
                eventId=f"{reason}-{i}",
                timestampMs=stamp,
                values=values,
                windowAggCount=i + 1 if avc else 1,
                clockDeltaMs=[20 * i, 20 * i],
            )
        )
    last = parts[-1]["timestampMs"]
    payload.update(
        telemetryClass=kind,
        telemetryRecords=len(parts),
        telemetryParts=parts,
        telemetryFirstMs=first,
        telemetryLastMs=last,
    )
    if avc:
        payload.update(loggedAtMs=first, windowFirstMs=first, windowLastMs=last)
    else:
        key = "count" if watch else "dropped"
        payload[key] = sum(p["values"][key] for p in parts)
        if watch:
            payload.update(gapFromMs=first, gapToMs=last)
    return frame(parts[0]["eventId"], ms=first) | dict(
        schemaVersion="1.1",
        category="A9_SYS_LOG",
        payload=payload,
        eventClock=dict(wallMs=first, monoMs=12345, segment=1),
        source=dict(
            layer=layer,
            domain="SELINUX" if avc else "COLLECTOR",
            eventName="HILOG_SELINUX_DENIED" if avc else "COLLECTOR_GAP",
        ),
        windowAggCount=sum(p["windowAggCount"] for p in parts),
        subject=dict(pid=-1, uid=-1, execGen=0, startTicks=0),
        detection=dict(severity="MEDIUM", iocMatched=False),
    )


@pytest.fixture
def synthetic():
    return {
        reason: aggregate(reason)
        for reason in (
            "selinux",
            "watch_limit",
            "watch_unavailable",
            "watch_scan_queue",
            "writer_truncated",
            "signature_budget",
        )
    }


def test_rollup_integrity(synthetic):
    rollup.test_untrusted_parts(synthetic)


async def test_rollup_limit(synthetic):
    await rollup.test_logical_limit(synthetic)


async def test_rollup_time_filters(timeline_db, harness, synthetic):
    await rollup.test_rollup_board_filters(timeline_db, harness, synthetic)


async def test_softbus_context_after_redelivery(timeline_db, harness):
    # 固定同一被调包和 PID，A 板一条，B 板三条重复注册加一次真正的名称冲突。
    send = harness[0]
    for i in range(5):
        row = registration()
        row.update(
            deviceId="other" if i == 0 else "board",
            eventId=f"sample-{i}",
            timestampMs=TIME + 100 * i,
        )
        row["payload"].update(TO_CALL_PKG="com.receiver", CHAN_ID=80, FIRST_TOKEN_ID=87)
        row["subject"]["tokenId"] = 87
        if i in (1, 3, 4):
            row["eventClock"] = dict(wallMs=row["timestampMs"], monoMs=1000 + i, segment=1)
        if i == 4:
            row["payload"]["ERROR_CODE"] = 426442715
        elif i in (1, 3):
            row["payload"]["stageReason"] = "same_process_registration"
            row["detection"].update(severity="LOW", ruleMatched=False, priorityDelivery=False)
        await send(row)
        await send(dict(row, deliveryClock={"replay": True}))
    async with timeline_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.SourceObject)) == 5
        assert await db.scalar(select(func.count()).select_from(m.SecurityEvent)) == 1
        target = await db.scalar(
            select(m.SourceObject.source_record_id).where(
                m.SourceObject.source_object_id == "sample-4"
            )
        )
    timeline = await read_source_timeline(target, session_factory=timeline_db)
    anchor, *related = [item for item, _ in timeline.entries]
    assert anchor.stage_outcome == "failed" and not anchor.stage_reason
    assert anchor.capture_mono_ms == 1004 and anchor.clock_reason == "missing_anchor"
    assert {entry.source_event_id for entry in related} == {"sample-1", "sample-2", "sample-3"}
    assert all(
        item.stage_reason == "same_process_registration"
        and item.relationship == "shared_context"
        and not item.process_identity_trusted
        for item in related
    )


async def replay(samples, certificates, path):
    manager = OhosProbeSessionManager(state_path=str(path))
    manager.set_event_ingest_callback(ingest_probe_event, durable=True)
    ctx = ssl.create_default_context(cafile=str(certificates / "root.pem"))
    async with spool.replay_listener(tls.config(certificates, "tls"), manager) as server:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.bound_port, ssl=ctx)
        try:
            ready = json.loads(await asyncio.wait_for(reader.readline(), 5))
            assert ready == {"msgType": "TLS_READY", "mutual": 0}
            for sample in samples:
                data = zlib.compress(tls.signed(dict(sample)) + b"\n")
                wire = dict(
                    msgType="SPOOL_REPLAY", codec="zlib", data=base64.b64encode(data).decode()
                )
                writer.write(json.dumps(wire).encode() + b"\n")
                await writer.drain()
                ack = json.loads(await asyncio.wait_for(reader.readline(), 5))
                assert ack == dict(
                    msgType="UPLINK_ACK", status="committed", deliveryId=sample["deliveryId"]
                )
        finally:
            writer.close()
            await writer.wait_closed()


async def test_same_database_replay_and_scope(
    timeline_db, harness, synthetic, certificates, monkeypatch, tmp_path
):
    # 同一库中穿插两台设备的业务链和第三台设备的遥测，重启网关后逆序重放。
    async with timeline_db() as db, db.begin():
        db.add(
            m.SourceConnector(
                connector_id="audit", source_product="account_audit", display_name="audit"
            )
        )
    for device in ("A", "B"):
        await sessions.send(timeline_db, device + "1", "anomalous_login", device=device)
    monkeypatch.setenv("OHOS_PROBE_TOKEN", tls.TOKEN)
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({"board": tls.SECRET}))
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)
    await replay(synthetic.values(), certificates, tmp_path / "first.json")
    for device in ("B", "A"):
        await sessions.send(timeline_db, device + "2", "egress", device=device, ts=1)
    await sessions.drain(timeline_db)
    async with timeline_db() as db:
        before = await sessions.visible(db, "A", "B")
        assert len(before) == 2
    await timeline_db.kw["bind"].dispose()
    await replay(reversed(synthetic.values()), certificates, tmp_path / "second.json")
    await sessions.drain(timeline_db)
    async with timeline_db() as db:
        a, b = await sessions.visible(db, "A"), await sessions.visible(db, "B")
        assert len(a) == len(b) == 1 and a | b == before
        count = (
            select(func.count())
            .select_from(m.SourceObject)
            .where(m.SourceObject.connector_id == "board")
        )
        assert await db.scalar(count) == len(synthetic)
        assert not await db.scalar(select(m.Action))
    client, grant = harness[1]()
    async with client:
        url = "connectors/board/collector-gaps"
        response = await client.get(url)
        assert response.status_code == 200
        items = response.json()["items"]
        assert len(items) == len({r["source_event_id"] for r in items}) == 18
        assert sum(r.get("permission_denied") is True for r in items) == 3
        grant(["other"])
        assert (await client.get(url)).status_code == 404
