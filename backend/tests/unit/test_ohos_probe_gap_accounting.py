"""C++ 实帧经接收器和入库回调，重建网关后验证重复补传及设备授权。"""

import importlib
import json
import os
from pathlib import Path

import pytest
import test_ohos_probe_spool as transport
import test_ohos_probe_tls as tls
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import func, select, text
from test_ohos_probe_business_rework3 import harness as harness
from test_ohos_probe_timeline import frame
from test_ohos_probe_timeline import timeline_db as timeline_db

from app.adapters.ohos_probe.gap_accounting import gap_query, recent_collector_gaps
from app.adapters.ohos_probe.runtime import ingest_probe_event
from app.adapters.ohos_probe.server import OhosProbeSessionManager
from app.db import models as m

certificates = tls.certificates
tls_client_binary = tls.tls_client_binary

pytestmark = pytest.mark.asyncio


def read_frames(key):
    if not (path := os.getenv(key)):
        pytest.skip("使用 tools/test_gap_accounting.sh 生成隔离夹具")
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


async def test_collector_gap_replay(
    timeline_db,
    harness,
    certificates,
    tls_client_binary,
    tmp_path,
    monkeypatch,
):
    send, api, _ = harness
    audit = read_frames("EDR_AUDIT_GAP_FRAMES")
    watch = read_frames("EDR_WATCH_GAP_FRAMES")
    assert (len(audit), len(watch)) == (13, 6)
    series = read_frames("EDR_HAP_SERIES")
    assert len(series) == 6
    samples = [frame(row["eventId"]) | row for row in audit + watch + series]
    assert len({sample["eventId"] for sample in samples}) == 25
    origins = read_frames("EDR_SPOOL_ORIGIN_FRAMES")
    assert len(origins) == 4
    for row in origins:
        row["deviceId"] = "board"
    for sample in samples + origins:
        await send(sample)
    await timeline_db.kw["bind"].dispose()
    # 新管理器不共享原连接状态。用真实 C++ 压缩补传封装与 TLS 客户端逐帧核验入库 ACK。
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
                for sample in reversed(samples + origins):
                    compressed = transport.replay_envelope(tls.signed(dict(sample)))
                    await tls.instruct(process, b"WRITE " + compressed)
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
    async with timeline_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.SourceObject)) == 29
        rows = (await db.scalars(select(m.SourceObject.raw_payload))).all()
        losses = [row for row in rows if row["source"]["layer"] == "SOC_SPOOL"]
        assert sorted(
            (r["payload"]["counts"]["ingress"], r["bootId"], r["processObserverId"]) for r in losses
        ) == [
            (3, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "42-1"),
            (5, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "42-1"),
            (7, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "42-2"),
            (11, "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee", "42-1"),
        ]
        print("GAP_ORIGIN_TLS_PASS frames=4 retransmitted=4 stored=4")
        assert not await db.scalar(select(m.SecurityEvent))
        assert (await recent_collector_gaps(db, "another", "board"))["items"] == []
        assert (await recent_collector_gaps(db, "ohos", "other"))["items"] == []

    client, grant = api()
    async with client:
        url = "connectors/board/collector-gaps"
        response = await client.get(url)
        assert response.status_code == 200, response.text
        data = response.json()
        rows = data["items"]
        assert len(rows) == 25 and not data["truncated_sources"]
        groups = [row for row in rows if row.get("root") == "/data/app/el2"]
        assert len(groups) == 6
        assert {row["state"] for row in groups} == {"opened", "changed", "ongoing", "recovered"}
        assert all(
            row["locations"] == 6 and row["user_id"] == "100" and len(row["samples"]) == 4
            for row in groups
        )
        assert all(row["first_failure_ms"] <= row["last_failure_ms"] for row in groups)
        assert sum(row["count"] for row in groups if row["permission_denied"]) == 42
        (restored,) = [row for row in groups if row["state"] == "recovered"]
        assert restored["unit"] == "recovered_watch" and restored["count"] == 6
        assert restored["previous_error"] == 1 and not restored["permission_denied"]
        assert not any(row["lost_count_known"] or row.get("directory") for row in groups)
        rows = [row for row in rows if row.get("root") != "/data/app/el2"]
        assert sorted(x["count"] for x in rows if x["reason"] == "audit_lost") == [1, 24]
        assert {
            x["reason"]: x["count"]
            for x in rows
            if x["source"] == "KERNEL_AUDIT" and x["reason"] != "audit_lost"
        } == {
            "audit_group_full": 1,
            "audit_group_evict": 2,
            "audit_read_capped": 1,
            "audit_socket_overrun": 1,
            "audit_activity_userspace_budget": 1,
            "audit_datagram_invalid": 9,
            "audit_datagram_truncated": 1,
            "audit_sender_rejected": 3,
            "audit_receive_error": 1,
            "audit_record_invalid": 3,
            "audit_group_timeout": 1,
        }
        wire = {
            "audit_datagram_invalid": ("invalid_datagram", True),
            "audit_datagram_truncated": ("truncated_datagram", True),
            "audit_sender_rejected": ("rejected_sender", False),
            "audit_receive_error": ("receive_failure", False),
            "audit_record_invalid": ("invalid_record", True),
            "audit_group_timeout": ("timed_out_group", False),
        }
        assert {
            x["reason"]: (x["unit"], x["lost_count_known"]) for x in rows if x["reason"] in wire
        } == wire
        assert all(
            not x["lost_count_known"] for x in rows if x["unit"] in ("read_round", "overrun_notice")
        )
        assert all(x["from_ms"] <= x["to_ms"] for x in rows)
        assert [(x["error"], x["directory"]) for x in rows if x.get("permission_denied")] == [
            (13, "/tmp/accounting/denied/content")
        ]
        located = {x["root"]: (x["count"], x["error"]) for x in rows if x.get("root")}
        assert located["/tmp/accounting/file"] == (2, 20)
        assert located["/tmp/accounting/missing"] == (2, 2)
        assert located["/tmp/accounting/missing-after"] == (1, 2)
        assert located["/tmp/accounting"] == (1, 28)
        (overflow,) = (x for x in rows if x["location_truncated"])
        assert overflow["count"] == 13 and "root" not in overflow
        if path := os.getenv("EDR_GAP_VIEW"):
            Path(path).write_text(json.dumps(dict(data, items=rows)))
            Path(path + ".hap").write_text(json.dumps(dict(data, items=groups)))
        grant(["other"])
        assert (await client.get(url)).status_code == 404
    print(
        "GAP_REPLAY_PASS frames=25 retransmitted=25 stored=25 kernel=25 denied=1 "
        "hap_failures=42 recovered=6 revoked=404"
    )


async def test_collector_gap_legacy_and_index(timeline_db, harness):
    send, api, _ = harness
    source = {"layer": "KERNEL_AUDIT", "domain": "COLLECTOR", "eventName": "COLLECTOR_GAP"}
    for i, dropped in enumerate((1, 303, 905, 1119)):
        await send(
            frame(
                f"legacy-{i}",
                source=source,
                payload={
                    "reason": "audit_group_evict" if i == 3 else "audit_group_full",
                    "dropped": dropped,
                },
            )
        )
    payload = {
        "reason": "watch_unavailable",
        "countMode": "delta",
        "count": 1,
        "dropped": 0,
        "countUnit": "failed_attempt",
        "lostCountKnown": False,
        "gapFromMs": 2,
        "gapToMs": 1,
        "root": "/data/u1",
        "directory": "/data/u10/private",
        "errorCode": 2,
        "permissionDenied": True,
    }
    await send(frame("bad", source=source | {"layer": "KERNEL_INOTIFY"}, payload=payload))
    for i, count in enumerate((24, 1)):
        await send(
            frame(
                f"old-kernel-{i}", source=source, payload={"reason": "audit_lost", "dropped": count}
            )
        )
    for i in range(33):
        await send(
            frame(
                f"old-file-{i}",
                source=source | {"layer": "KERNEL_INOTIFY"},
                payload={"reason": "watch_unavailable", "dropped": 2 if i == 0 else 1},
            )
        )
    client, _ = api()
    async with client:
        rows = (await client.get("connectors/board/collector-gaps")).json()["items"]
        assert len(rows) == 40
        assert sorted(x["legacy_reported"] for x in rows if "legacy_reported" in x) == [
            1,
            303,
            905,
            1119,
        ]
        assert sum(x.get("count", 0) for x in rows if x["source"] == "KERNEL_AUDIT") == 25
        assert sum(x.get("count", 0) for x in rows if x["source"] == "KERNEL_INOTIFY") == 34
        assert all("root" not in x and not x.get("permission_denied") for x in rows)

    version = importlib.import_module("migrations.versions.0061_probe_collector_gaps")

    def migrate(conn):
        with Operations.context(MigrationContext.configure(conn)):
            version.downgrade()
            version.upgrade()

    async with timeline_db() as db, db.begin():
        conn = await db.connection()
        await conn.run_sync(migrate)
        # 强制规划器检验索引可用性，避免小型夹具默认改用顺序扫描。
        await db.execute(text("SET LOCAL enable_seqscan=off"))
        query = gap_query("ohos", "board", "KERNEL_AUDIT").compile(
            dialect=conn.dialect, compile_kwargs={"literal_binds": True}
        )
        plan = "\n".join(await db.scalars(text("EXPLAIN " + str(query))))
        assert "ix_probe_collector_gaps" in plan and "Sort " not in plan, plan
        await db.execute(
            text("""
            INSERT INTO source_object
              (source_record_id, source_tenant_id, source_product, connector_id, source_kind,
               source_object_id, source_disposition, schema_version, ingested_at,
               normalized, raw_payload,
               current_source_disposition, current_state_version, next_outbox_sequence)
            SELECT 'duplicate-'||i, source_tenant_id, source_product, connector_id, source_kind,
               'duplicate-'||i, source_disposition, schema_version, ingested_at,
               normalized, raw_payload,
               current_source_disposition, current_state_version, next_outbox_sequence
            FROM source_object CROSS JOIN generate_series(1,70) i WHERE source_object_id='legacy-0'
        """)
        )
        result = await recent_collector_gaps(db, "ohos", "board")
        assert len(result["items"]) == 98 and result["truncated_sources"] == ["KERNEL_AUDIT"]


async def test_hap_scope_integrity():
    from app.adapters.ohos_probe.gap_accounting import _location

    item = read_frames("EDR_HAP_SERIES")[0]
    payload = item["payload"]
    assert _location(item, payload)["locations"] == 6
    for override in (
        {"scopeEntry": "0"}, {"sampleDirectories": ["/data/app/el2/0/file"] * 4},
        {"sampleDirectories": ["/data/app/el2/100/../0"] * 4}, {"locationCount": 1},
        {"watchState": "recovered"}, {"lastFailureMs": 1}, {"attemptsSinceFailure": True},
    ):
        assert not _location(item, payload | override)
    for key in ("sanitizedFields", "lossyFields"):
        assert not _location(item | {"detection": {key: ["payload.sampleDirectories[1]"]}}, payload)


async def test_file_gap_rejections_restart_and_repeat(
    timeline_db, harness, certificates, tls_client_binary, tmp_path, monkeypatch,
):
    """15 类缺口原件与曾满额的冻结报告，重建 SOC 后逐条校验 ACK 及原始证据。"""
    send, _, _ = harness
    samples = read_frames("EDR_GAP_DELIVERIES")
    assert len(samples) == 16 and len({row["deliveryId"] for row in samples}) == 16
    assert {row["deviceId"] for row in samples} == {"device-test"}
    for row in samples:
        await send(row)
    await timeline_db.kw["bind"].dispose()
    monkeypatch.setenv("OHOS_PROBE_TOKEN", tls.TOKEN)
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({"device-test": tls.SECRET}))
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)
    manager = OhosProbeSessionManager(state_path=str(tmp_path / "restarted.json"))
    manager.set_event_ingest_callback(ingest_probe_event)
    directory = tls.provision(tmp_path / "probe", certificates)
    async with transport.replay_listener(tls.config(certificates, "tls"), manager) as server:
        async with tls.client(
            tls_client_binary, server.bound_port, "127.0.0.1", directory, "tls"
        ) as process:
            assert await tls.line(process) == b"TLS_READY resumed=0"
            for row in reversed(samples):
                await tls.instruct(process, b"WRITE " + transport.replay_envelope(tls.signed(row)))
                await tls.instruct(process, b"READ")
                ack = json.loads((await tls.line(process)).removeprefix(b"DOWNLINK "))
                assert ack == {
                    "msgType": "UPLINK_ACK",
                    "status": "committed",
                    "deliveryId": row["deliveryId"],
                }
            await tls.instruct(process, b"CLOSE")
            assert await tls.line(process) == b"TLS_CLOSED"
            assert await process.wait() == 0
    async with timeline_db() as db:
        rows = (await db.scalars(select(m.SourceObject.raw_payload))).all()
        assert len(rows) == 16
        saved = {row["eventId"]: row for row in rows}
        for row in samples:
            actual = saved[row["eventId"]]
            for key in ("bootId", "processObserverId", "payload", "source", "timestampMs"):
                assert actual[key] == row[key], (row["eventId"], key)
        loss = saved[samples[-1]["eventId"]]
        assert loss["processObserverId"] == "55-100"
        assert sum(loss["payload"]["gapRejections"].values()) == 4
        print("FILE_GAP_TLS_PASS unique=16 retransmitted=16 ack=16 frozenReasons=4")
