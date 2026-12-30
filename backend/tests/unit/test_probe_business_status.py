"""实板业务第五批。使用实际网关、投影、调度器与隔离 PostgreSQL。"""

import importlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import func, select
from test_ohos_probe_dispatch import DEVICE, _approved, _service, _snapshot
from test_ohos_probe_dispatch import dispatch_db as _dispatch_db
from test_ohos_probe_operation_catalog import _device
from test_ohos_probe_tls import SECRET, TOKEN, signed
from test_p1_4_incidents import incident_db as _incident_db
from test_probe_telemetry_semantics import _frame, _send

from app.adapters.ohos_probe import server
from app.adapters.ohos_probe.dispatch import ProbeCommandDispatcher
from app.adapters.ohos_probe.operation_catalog import operation_catalog
from app.adapters.ohos_probe.receipt_validation import assess_receipt
from app.adapters.ohos_probe.watch_readback import target
from app.api.v1 import connectors, deps, incidents
from app.core.auth import Principal
from app.core.config import TaskMode, get_settings
from app.core.probe_access import probe_access_policy
from app.db import models as m
from app.services import probe_delivery_health as delivery
from app.services import probe_incident_assembler as assembler
from app.services import probe_mapping_context as context
from app.tasks import outbox_tasks

dispatch_db = _dispatch_db
incident_db = _incident_db
pytestmark = pytest.mark.asyncio
BOARD = (
    Path(os.environ.get("EDR_PROBE_REPO", Path(__file__).resolve().parents[4]))
    / "docs/release/RK3568_BUSINESS_LIVE_EVIDENCE_2026-12-17.json"
)


async def test_heartbeat_and_release(tmp_path, caplog):
    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "session"))
    msg = {
        "msgType": "HEARTBEAT",
        "deviceId": DEVICE,
        "disposition": {"lastCommandId": "", "lastAllSucceeded": False},
    }
    for _ in range(7):
        await manager.handle_message(msg, conn_token="one")
    assert (
        manager.get_session(DEVICE).command_status == "none" and not manager.disposition_failures()
    )
    assert "Probe disposition failed" not in caplog.text
    msg["disposition"]["lastCommandId"] = "cmd-fab378b0"
    for _ in range(3):
        await manager.handle_message(msg, conn_token="one")
    assert (
        len(manager.disposition_failures()) == 1
        and caplog.text.count("Probe disposition failed") == 1
    )
    msg["disposition"]["lastAllSucceeded"] = True
    await manager.handle_message(msg, conn_token="one")
    assert (
        manager.get_session(DEVICE).command_status == "succeeded"
        and not manager.disposition_failures()
    )
    device = _device()
    ops = operation_catalog(device)["operations"]
    assert (
        ops["RELEASE_HOST_ISOLATION"] == "probe_already_released"
        and ops["GET_HOST_ISOLATION"] is None
    )
    device.disposition_json["operationCapabilities"]["network"]["state"] = "isolated"
    assert operation_catalog(device)["operations"]["RELEASE_HOST_ISOLATION"] is None
    print("HEALTH_PASS empty_failures=0 repeated_failure=1")


async def test_watch_proof(dispatch_db, tmp_path, monkeypatch):
    path = os.environ.get("EDR_WATCH_FRAMES")
    if not path:
        pytest.skip("use tools/test_business_rework5.sh for C++ frames")
    frames = [json.loads(x) for x in Path(path).read_text().splitlines()]
    assert len(frames) == 4
    monkeypatch.setenv("OHOS_PROBE_TOKEN", TOKEN)
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({DEVICE: SECRET}))
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)
    factory = dispatch_db
    monkeypatch.setattr(connectors, "get_session_factory", lambda: factory)
    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "watch"))
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    monkeypatch.setattr(manager, "writable_connection", lambda _: True)
    sync = _service(factory, manager)
    sync._maybe_resume = AsyncMock()
    now = int(datetime.now(UTC).timestamp() * 1000)
    for i, f in enumerate(frames):
        key, result = f"watch-{i}", f["result"]
        # 以本次临时库时钟为基准，保留 C++ 样本顺序和根版本。
        when = now - 10000 + i * 100
        f["coverage"]["sampledAtMs"] = when + 1
        op = {"op": "UPDATE_WATCH_DIRS", "params": f["params"]}
        result["targetDigest"] = target(op)[0]
        if result["success"]:
            result["evidence"]["checkedAtMs"] = when
        body = {"operations": [op]}
        msg = {"commandId": key, "allSucceeded": result["success"], "results": [result]}
        status, reason, steps = assess_receipt(msg, body, key)
        assert status.value == ("confirmed" if result["success"] else "failed")
        if result["success"]:
            wrong = result | {
                "evidence": result["evidence"]
                | {"actualPresent": not result["evidence"]["actualPresent"]}
            }
            assert (
                assess_receipt(msg | {"results": [wrong]}, body, key)[1]
                == "watch_readback_mismatch"
            )
        await _approved(factory, key, "UPDATE_WATCH_DIRS")
        async with factory() as db, db.begin():
            row = await db.get(m.DispositionOutbox, key)
            row.probe_device_id, row.probe_command_id, row.probe_command_body = DEVICE, key, body
            row.probe_dispatch_state = "in_flight"
            row.probe_claimed_at = datetime.now(UTC) - timedelta(seconds=12)
            row.delivery_status = "delivered"
        msg.update(deviceId=DEVICE, timestampMs=when, msgType="COMMAND_RECEIPT")
        for n in range(2):
            msg["deliveryId"] = f"{i * 2 + n:064x}"
            dispatcher = ProbeCommandDispatcher(sync)
            response = await dispatcher.receive(msg)
            assert response["verified"] == result["success"], response
            assert (await ProbeCommandDispatcher(sync).receive(msg))["status"] == "duplicate"
    sync._maybe_resume.assert_not_awaited()

    async def review(snapshot, desired=None):
        msg = {
            "msgType": "HEARTBEAT",
            "deviceId": DEVICE,
            "timestampMs": now,
            "collectionCoverage": {"fileWatch": snapshot},
            "disposition": {
                "desired": [
                    {
                        "key": "watch:roots",
                        "op": "UPDATE_WATCH_DIRS",
                        "params": {
                            "mode": "REPLACE",
                            "dirs": [x["root"] for x in (desired or snapshot)["roots"]],
                        },
                    }
                ]
            },
        }
        assert (await manager.handle_message(json.loads(signed(msg)), conn_token="board"))[
            "status"
        ] == "ok"
        rows = await connectors._probe_receipt_views(DEVICE)
        assert len(rows) == 4
        return {item["command_id"]: item for item in rows}

    def sample(views, index):
        return views[f"watch-{index}"]["results"][0]["latest_readback"]

    added, removed = frames[0]["coverage"], frames[-1]["coverage"]
    a = await review(added)
    assert sample(a, 0)["status"] == "effective" and sample(a, 3)["status"] == "unknown"
    assert sample(await review(removed, added), 0)["status"] == "unverified"
    b = await review(removed)
    assert sample(b, 0)["status"] == "superseded" and sample(b, 0)["actual_present"] is False
    assert b["watch-0"]["verified"] and not b["watch-0"]["current_effect_verified"]
    assert sample(b, 3)["status"] == "effective" and b["watch-3"]["current_effect_verified"]
    assert b["watch-3"]["results"][0]["evidence"]["expectedPresent"] is False
    assert not b["watch-1"]["verified"] and not b["watch-2"]["current_effect_verified"]
    assert sample(await review(added), 0)["status"] == "superseded"
    for change in (
        {"rootsComplete": False},
        {"available": False},
        {"rootCount": 0},
        {"rootVersion": "0"},
        {"roots": []},
    ):
        assert sample(await review(removed | change), 3)["status"] == "unknown"
    monkeypatch.setattr(manager, "writable_connection", lambda _: None)
    assert sample(await review(removed), 3)["status"] == "stale"
    print("WATCH_PASS ADD=effective->superseded REMOVE=effective duplicate=4/8")


async def test_delivery_migration(incident_db):
    db = incident_db
    version = importlib.import_module("migrations.versions.0060_probe_delivery_health")

    def upgrade(connection):
        with Operations.context(MigrationContext.configure(connection)):
            version.downgrade()
            version.upgrade()

    async with db() as session, session.begin():
        await (await session.connection()).run_sync(upgrade)
    await delivery.completed(incident_db, 0)
    async with db() as session:
        assert await session.get(m.ProbeDeliveryHealth, delivery.CONSUMER)


async def test_delivery_clock(dispatch_db):
    settings = get_settings().model_copy(update={"task_mode": TaskMode.CELERY})
    async with dispatch_db() as db:
        before = await db.scalar(select(func.clock_timestamp()))
        missing, observed = await delivery._pulse_and_time(db)
        assert missing is None and before <= observed
        await delivery.completed(dispatch_db, 1)
        pulse, now = await delivery._pulse_and_time(db)
        after = await db.scalar(select(func.clock_timestamp()))
        assert observed <= pulse.completed_at <= now <= after
        assert delivery._reason(pulse, None, settings, now) is None
        pulse.completed_at = now + timedelta(seconds=1)
        assert delivery._reason(pulse, None, settings, now) == "consumer_stale"


async def test_consumer(dispatch_db, monkeypatch):
    db = dispatch_db
    settings = get_settings().model_copy(update={"task_mode": TaskMode.CELERY})
    policy = probe_access_policy()
    await _approved(db, "delay")
    async with db() as session, session.begin():
        item = await session.get(m.DispositionOutbox, "delay")
        item.created_at = datetime.now(UTC) - timedelta(seconds=42)
    async with db() as session:
        stats = await delivery.health(session, settings, policy)
        assert stats["oldest_ready_age_s"] >= 42 and stats["reason"] == "consumer_missing", stats
        waiting = await delivery.waiting(session, settings, "event-delay", DEVICE, "ohos")
        assert len(waiting) == 1 and waiting[0]["status"] == "awaiting_schedule"
        assert not await delivery.waiting(session, settings, "event-delay", DEVICE, "other")
    monkeypatch.setattr(deps, "_get_session_factory", lambda: db)
    monkeypatch.setattr(deps, "_get_redis", lambda: AsyncMock())
    monkeypatch.setattr(deps, "reset_loop_bound_redis_resources", lambda: None)
    monkeypatch.setattr(deps, "get_rollback_service", AsyncMock(return_value=AsyncMock()))
    svc = _service(db, server.OhosProbeSessionManager(state_path=""))
    monkeypatch.setattr(deps, "get_disposition_sync", AsyncMock(return_value=svc))
    assert (await outbox_tasks._process_once_async())["delivered"] == 1
    row, _, _ = await _snapshot(db, "delay")
    assert row.probe_command_id and row.probe_dispatch_state == "queued"
    assert (await outbox_tasks._process_once_async())["delivered"] == 0
    async with db() as session, session.begin():
        stats = await delivery.health(session, settings, policy)
        assert (
            stats["status"] == "ok" and stats["last_claim_at"] and stats["last_round_claimed"] == 0
        )
        assert stats["oldest_ready_age_s"] is None
        assert not await delivery.waiting(session, settings, "event-delay", DEVICE, "ohos")
        pulse = await session.get(m.ProbeDeliveryHealth, delivery.CONSUMER)
        pulse.completed_at -= timedelta(minutes=10)
    async with db() as session:
        assert (await delivery.health(session, settings, policy))["reason"] == "consumer_stale"
    print("DISPATCH_PASS ready_age>=42 missing->queued->idle->stale")


async def test_board_context(incident_db, monkeypatch, tmp_path):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    monkeypatch.setattr(assembler, "schedule_probe_incidents", lambda *_: None)
    board = json.loads(BOARD.read_text())
    path = "/data/local/tmp/biz17ubiTrq/normal/sleep"
    write, mapping, execution = board["chain"][:3]
    assert mapping["type"] == context.MAPPING
    for row in [write, execution, mapping]:
        name = row["type"]
        msg = _frame(
            "board-" + name,
            name,
            ms=row["at"],
            subject=dict(pid=row["pid"], startTicks=row["ticks"], execGen=row["generation"]),
        )
        msg["processObserverId"] = "99-101"
        if row != mapping:
            msg["payload"].update(
                fileIdentitySource=row["origin"],
                fileObjectId=row["object"],
                fileChangeStamp=row["changed"],
                fileContentStamp=row["stamp"],
            )
        if row != write:
            msg["subject"]["exePath"] = path
        if row == write:
            msg["source"].update(layer="KERNEL_INOTIFY", domain="FS")
            msg["category"] = "A2_FILE"
            msg["payload"].update(filePath=path, subjectObservation="fd_candidate")
        if row == mapping:
            msg["category"] = "A4_MEM_INJECT"
            msg["source"].update(layer="KERNEL_PROCFS", domain="MEM")
            # 实板对象、代次和时间保持原样，补入生产 maps 解析的常规只读可执行权限。
            msg["payload"].update(filePath=path, perms="r-xp")
            msg["detection"]["severity"] = "CRITICAL"
        assert (await _send(incident_db, msg, monkeypatch, tmp_path))["status"] == "ingested"
        if row == execution:
            await assembler.assemble_probe_incidents(incident_db)
            async with incident_db() as db:
                original = (await db.scalars(select(m.ProbeIncident))).one()
    await assembler.assemble_probe_incidents(incident_db)
    analyst = Principal(subject="a", tenant_id="ohos", roles=["analyst"])
    detail = await incidents.get_incident(original.incident_id, analyst, incident_db)
    assert (
        not detail.security_event_ids and detail.publication_version == original.publication_version
    )
    assert len(detail.context_alerts) == 1 and "写者待核" in detail.missing_steps, detail
    event_id = detail.context_alerts[0]["event_id"]
    await check_detail_api(
        monkeypatch, incident_db, tmp_path, analyst, event_id, original.incident_id
    )
    async with incident_db() as db, db.begin():
        event = await db.get(m.SecurityEvent, event_id)
        ref = SimpleNamespace(**event.creation_source_ref)
        cases, limited = await context.for_alert(db, ref, event_id)
        assert (
            cases == [{"incident_id": original.incident_id, "relation": "same_execution"}]
            and not limited
        )
        source = await db.scalar(
            select(m.SourceObject).where(m.SourceObject.source_object_id == ref.source_object_id)
        )
        raw = source.raw_payload
        obs = await db.scalar(
            select(m.BehaviorObservation).where(
                m.BehaviorObservation.source_object_id == ref.source_object_id
            )
        )
        for change in (
            {"processObserverId": "99-102"},
            {"bootId": "22222222-2222-3333-4444-555555555555"},
            {"subject": raw["subject"] | {"execGen": 2}},
            {"subject": raw["subject"] | {"startTicks": 1}},
            {"payload": {"filePath": path + ".old"}},
            {"payload": raw["payload"] | {"subjectObservation": "fd_candidate"}},
            {"payload": raw["payload"] | {"processIdentityTiming": "live_lookup"}},
        ):
            source.raw_payload = raw | change
            await db.flush()
            assert await context.for_case(db, original) == ([], False)
            assert await context.for_alert(db, ref, event_id) == ([], False)
        source.raw_payload = raw
        obs.observed_at -= timedelta(minutes=2)
        await db.flush()
        assert await context.for_case(db, original) == ([], False)
        obs.observed_at += timedelta(minutes=2)
        source.current_state_version += 1
    assert not (
        await incidents.get_incident(original.incident_id, analyst, incident_db)
    ).context_alerts
    print("MAPPING_CONTEXT_PASS pid=3030 ticks=73969 generation=1 alerts=1 cases=1 version=stable")


async def check_detail_api(monkeypatch, factory, tmp_path, analyst, eid, cid):
    import httpx
    from fastapi import FastAPI

    from app.api.v1 import create_api_router, events, probe_scope
    from app.core.auth import get_principal

    app = FastAPI()
    app.include_router(create_api_router(include_chat=False), prefix="/api/v1")
    service = await deps.get_event_service()
    app.dependency_overrides[get_principal] = lambda: analyst
    app.dependency_overrides[deps._get_session_factory] = lambda: factory
    app.dependency_overrides[events.get_event_service] = lambda: service
    policy = tmp_path / "acl.json"
    with monkeypatch.context() as mp:
        mp.setattr(probe_scope, "get_principal", AsyncMock(return_value=analyst))
        mp.setattr(probe_scope, "get_session_factory", lambda: factory)
        mp.setattr(connectors, "get_session_factory", lambda: factory)
        mp.setattr(events, "_try_get_session_factory", lambda: factory)
        mp.setattr(deps, "_get_session_factory", lambda: factory)
        mp.setenv("OHOS_PROBE_ACCESS_POLICY", str(policy))
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
        ) as client:
            for devices in (["board"], []):
                policy.write_text(
                    json.dumps(
                        dict(tenant_id="ohos", devices=["board"], subjects={"a": {"read": devices}})
                    )
                )
                event = await client.get("events/" + eid)
                case = await client.get("incidents/" + cid)
                if devices:
                    assert event.status_code == case.status_code == 200
                    assert event.json()["context_incidents"] == [
                        {"incident_id": cid, "relation": "same_execution"}
                    ]
                    assert case.json()["context_alerts"][0]["event_id"] == eid
                    grade = event.json()["probe_grade"]
                    assert (
                        grade["current"] == grade["original"] == "high"
                        and grade["reported"] == "critical"
                        and "无法证实注入" in grade["reason"]
                    )
                else:
                    assert event.status_code in (403, 404) and cid not in event.text
                    assert case.status_code in (403, 404) and eid not in case.text
