"""真实数据库和接入链路验证第四批运营反例。"""

import json
import time
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException
from sqlalchemy import select

from app.adapters.ohos_probe import server
from app.adapters.ohos_probe.receipt_view import receipt_view
from app.api.v1 import connectors, incidents
from app.core.auth import Principal
from app.db import models as m
from app.services import (
    correlation_health,
    correlation_worker,
    incident_work,
    sequence_shadow_follow,
)
from tests.unit import test_ohos_probe_dispatch as dispatch
from tests.unit import test_ordered_evidence as signed
from tests.unit import test_p1_3_sequence_shadow as shadow
from tests.unit.test_ohos_probe_timeline import timeline_db as timeline_db

pytestmark = pytest.mark.asyncio
audit_db = signed.audit_db


def policy(tmp_path, monkeypatch, tenant="ohos", device="board", independent=False):
    path = tmp_path / "policy.json"
    actors = {
        name: dict(read=[device, "empty"], investigate=[device])
        for name in ("reader", "next", "third")
    }
    actors["denied"] = dict(read=["hidden"], investigate=["hidden"])
    path.write_text(
        json.dumps(
            dict(
                tenant_id=tenant,
                devices=[device, "hidden", "empty"],
                subjects=actors,
                independent_review=independent,
            )
        )
    )
    monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(path))
    return [Principal(tenant_id=tenant, subject=name, roles=["analyst"]) for name in actors]


def receipt(key, device="board", event=None, stamp=100000):
    return dict(
        command_id=key,
        device_id=device,
        event_id=event or f"evt-{key}",
        orphan=False,
        verified=True,
        all_succeeded=True,
        execution_status="confirmed",
        timestamp_ms=stamp,
        results=[
            dict(
                op="ISOLATE_HOST", success=True, readback_verified=True, execution_status="verified"
            )
        ],
    )


def delivery(serial, body, at):
    return m.ProbeUplinkReceipt(
        device_id=body["device_id"],
        command_id=body["command_id"],
        delivery_id=f"{serial:064x}",
        receipt=body,
        committed_at=at,
    )


async def test_execution_clock():
    body = receipt("cid")
    for delta, expected in ((-15000, False), (0, False), (1000, True), (50000, False)):
        check = dict(commandId="cid", state="isolated", checkedAtMs=100000 + delta)
        view = receipt_view(body, {"network": check}, connected=True, now_ms=102000)
        assert view["current_effect_verified"] is expected and view["execution_verified"]
        assert view["event_status"] == "unknown"
    body["results"][0]["evidence"] = {"checkedAtMs": 101000}
    assert not receipt_view(
        body, {"network": dict(check, checkedAtMs=101000)}, connected=True, now_ms=102000
    )["current_effect_verified"]


async def test_offline_pages_and_scope(timeline_db, tmp_path, monkeypatch):
    reader, _, _, denied = policy(tmp_path, monkeypatch)
    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "empty.json"))
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    monkeypatch.setattr(connectors, "get_session_factory", lambda: timeline_db)
    start = datetime.now(UTC) - timedelta(days=1)
    async with timeline_db() as db, db.begin():
        for device in ("board", "hidden"):
            db.add(
                m.SourceConnector(
                    connector_id=device, source_product="ohos_probe", display_name=device
                )
            )
            await db.flush()
            db.add(
                m.SourceObject(
                    source_record_id=f"gap-{device}",
                    connector_id=device,
                    source_kind="alert",
                    source_product="ohos_probe",
                    source_tenant_id="ohos",
                    source_object_id=f"gap-{device}",
                    ingested_at=start,
                    created_at=start,
                    raw_payload={
                        "deviceId": device,
                        "source": {"eventName": "COLLECTOR_GAP", "layer": "KERNEL_AUDIT"},
                        "payload": {"reason": "audit_lost", "dropped": 7},
                    },
                )
            )
        for i in range(150):
            db.add(delivery(i, receipt(f"offline-{i}"), start + timedelta(seconds=i // 2)))
        db.add(delivery(151, receipt("offline-0"), start))
        db.add(delivery(152, dict(receipt("offline-1"), verified=False), start - timedelta(days=1)))
        for i in range(3000):
            db.add(delivery(i, receipt(f"hidden-{i}", "hidden"), start))
    await timeline_db.kw["bind"].dispose()
    from fastapi import Response

    from app.core.config import get_settings

    roster = (await connectors.list_connectors(reader, Response(), get_settings())).items
    assert {r.connector_id: r.status for r in roster} == {
        "board": "offline",
        "empty": "never_connected",
    }
    assert next(r for r in roster if r.connector_id == "board").last_sync_at == start + timedelta(
        seconds=74
    )
    items = []
    cursor = None
    elapsed = []
    while True:
        then = time.perf_counter()
        page = await connectors.probe_receipts("board", reader, limit=17, cursor=cursor)
        elapsed.append(round((time.perf_counter() - then) * 1000, 2))
        assert page["total"] == 150
        items.extend(page["receipts"])
        cursor = page["next"]
        if not cursor:
            break
    assert [r["command_id"] for r in items] == sorted(
        (f"offline-{i}" for i in range(150)), key=lambda k: (int(k[8:]) // 2, k), reverse=True
    )
    assert not any(r["current_effect_verified"] for r in items)
    assert items[-1]["delivery_count"] == 2 and items[-1]["verified"]
    assert items[-2]["verification_reason"] == "conflicting_receipts" and not items[-2]["verified"]
    assert not (await connectors.probe_verification("board", reader, command_id="offline-1"))[
        "verified"
    ]
    gaps = await connectors.probe_collector_gaps("board", reader)
    assert [g["id"] for g in gaps["items"]] == ["gap-board"]
    assert gaps["items"][0]["count"] == 7
    print(
        "SOC_OPERATIONS",
        dict(
            visible=len(items),
            filtered=3000,
            audit_lost=gaps["items"][0]["count"],
            pages=len(elapsed),
            page_ms=elapsed,
            missing=150 - len(set(r["command_id"] for r in items)),
        ),
    )
    first = await connectors.probe_receipts("board", reader)
    assert len(first["receipts"]) == 128 and first["next"]
    assert await connectors.probe_receipts("board", reader, cursor=first["first"]) == first
    async with timeline_db() as db, db.begin():
        db.add(delivery(153, dict(receipt("offline-0"), verified=False), start))
    for actor, cursor, status in [
        (reader, first["first"], 409),
        (reader, first["next"], 409),
        (denied, first["next"], 403),
        (reader, "bad", 422),
    ]:
        with pytest.raises(HTTPException) as exc:
            await connectors.probe_receipts("board", actor, cursor=cursor)
        assert exc.value.status_code == status


async def test_handoff_scope_and_versioned_logs(audit_db, tmp_path, monkeypatch):
    reader, next_user, other, denied = policy(tmp_path, monkeypatch, "lab", "A")
    for key, second in [("login", 0), ("read", 2), ("upload", 4)]:
        await signed.send(audit_db, key, second, instance=None)
    await signed.sessions.drain(audit_db)
    row = (await incidents.list_incidents(reader, audit_db, priority=True)).cross_domain[0]
    cid, version = row["incident_id"], row["publication_version"]
    revision = 0

    async def work(actor, op, status=200, reason="本地测试复核记录", **kw):
        nonlocal revision
        decision = incident_work.Decision(
            publication_version=version, revision=revision, operation=op, reason=reason, **kw
        )
        try:
            result = await incidents.update_work(cid, decision, actor, audit_db)
        except HTTPException as error:
            assert error.status_code == status, error.detail
        else:
            assert status == 200
            revision = result["revision"]

    await work(reader, "claim")
    await work(reader, "escalate", 422, assignee="denied")
    await work(reader, "escalate", assignee="next")
    assigned = await incidents.list_incidents(
        next_user, audit_db, priority=True, investigator="next"
    )
    assert assigned.cross_domain[0]["work"]["assignee"] == "next"
    await work(reader, "claim", 409)
    await work(other, "claim", 409)
    await work(next_user, "claim")
    await work(next_user, "review", 422, reason=".")
    await work(next_user, "review", 422, outcome="response_required")
    await work(next_user, "review", 409, outcome="response_required", command_id="other")
    await work(next_user, "review", outcome="risk_accepted")
    await work(next_user, "resolve", 422, reason=".")
    await work(next_user, "resolve")
    first = await incidents.get_work_history(cid, version, reader, audit_db, limit=3)
    assert first["history"][0]["details"]["outcome"] == "risk_accepted"
    second = await incidents.get_work_history(
        cid, version, reader, audit_db, before=first["before"]
    )
    assert [x["revision"] for x in second["history"]] == [2, 1]
    assert second["history"][0]["details"]["assignee"] == "next"
    with pytest.raises(HTTPException) as exc:
        await incidents.get_work_history(cid, version, denied, audit_db)
    assert exc.value.status_code == 404


async def test_response_effect_and_independent_resolution(timeline_db, tmp_path, monkeypatch):
    device = dispatch.DEVICE
    reader, reviewer, *_ = policy(tmp_path, monkeypatch, device=device, independent=True)
    await dispatch._approved(timeline_db, "sample", "ISOLATE_HOST")
    now = datetime.now(UTC)
    stamp = int(now.timestamp() * 1000) - 3000
    record = server.DeviceSessionRecord(device_id=device, connected=True, heartbeat_received_at=now)
    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "gateway.json"))
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    monkeypatch.setattr(manager, "get_session", lambda d: record)
    monkeypatch.setattr(manager, "writable_connection", lambda d: object())
    async with timeline_db() as db, db.begin():
        await dispatch._freeze_approval(db, "action-sample")
        event = await db.get(m.SecurityEvent, "event-sample")
        event.severity = "critical"
        box = await db.get(m.DispositionOutbox, "sample")
        box.probe_device_id = device
        box.probe_command_id = "test"
        box.probe_dispatch_state = "in_flight"
        box.probe_command_body = dict(box.probe_command_body, operations=[dict(op="ISOLATE_HOST")])
    row = (await incidents.list_incidents(reader, timeline_db, priority=True)).alerts[0]

    async def work(actor, op, rev, **kw):
        decision = incident_work.Decision(
            publication_version=row["publication_version"],
            revision=rev,
            operation=op,
            reason="人工复核隔离证据",
            **kw,
        )
        return await incidents.update_work(row["incident_id"], decision, actor, timeline_db)

    await work(reader, "claim", 0)
    await work(reader, "review", 1, outcome="response_required", command_id="test")
    with pytest.raises(HTTPException):
        await work(reader, "review", 2, outcome="no_action")
    with pytest.raises(HTTPException):
        await work(reviewer, "resolve", 2)
    async with timeline_db() as db, db.begin():
        box = await db.get(m.DispositionOutbox, "sample")
        box.probe_dispatch_state = "settled"
        box.latest_writeback_status = "confirmed"
        box.probe_claimed_at = now - timedelta(seconds=10)
        db.add(delivery(0, receipt("test", device, "event-sample", stamp), now))
    check = dict(commandId="test", state="isolated", checkedAtMs=stamp)
    record.disposition_json = {
        "latestReadbacks": {"network": check},
        "operationCapabilities": {
            "network": dict(checkedAtMs=stamp + 1500, state="isolated", dualStack=True),
            "socTlsChannel": True, "recoveryPending": False,
        },
    }
    with pytest.raises(HTTPException):
        await work(reviewer, "resolve", 2)
    check["checkedAtMs"] = stamp + 1000
    record.collection_coverage_received_at_ms = stamp
    record.collection_coverage = {"sourceHealth": {"sampledAtMs": stamp - 400000}}
    with pytest.raises(HTTPException):
        await work(reviewer, "resolve", 2)
    record.collection_coverage = {}
    with pytest.raises(HTTPException):
        await work(reader, "resolve", 2)
    assert (await work(reviewer, "resolve", 2))["state"] == "resolved"
    async with timeline_db() as db:
        assert (await db.get(m.SecurityEvent, "event-sample")).status == "executing"
        last = await db.scalar(select(m.IncidentWorkLog).where(m.IncidentWorkLog.revision == 3))
        assert (
            last.details["response"]["effective"]
            and last.details["response"]["approval_cycle"] == 1
        )


async def test_progress_budget_failure_restart(timeline_db, monkeypatch):
    monkeypatch.setattr(sequence_shadow_follow, "SHADOW_PAGE", 1)
    async with timeline_db() as db, db.begin():
        db.add(shadow._package("A", [shadow._rule(shadow.GEO)]))
        login, read = shadow.GEO.sequence_steps
        db.add(shadow._observation("first", 0, login, user="a"))
        db.add(shadow._observation("read", 1, read, user="a"))
        await db.flush()
        db.add(
            m.CorrelationEntry(
                observation_id="read",
                source_tenant_id="lab",
                ready_at=datetime.now(UTC),
                rebuild=True,
            )
        )

    async def report():
        async with timeline_db() as db:
            return await correlation_health.snapshot(db, "lab", connected=0)

    initial = await report()
    assert initial["queue"]["rebuild"] == 1 and initial["queue"]["ready"] == 1

    async def fail(*args, **kwargs):
        raise RuntimeError("一次性故障")

    with monkeypatch.context() as mp:
        mp.setattr(correlation_worker, "advance_shadow", fail)
        mp.setattr(correlation_worker, "_apply", fail)
        await correlation_worker.drain_once(timeline_db)
    failed = await report()
    assert (
        failed["status"] == "failed"
        and failed["shadow_retry"] == 1
        and failed["queue"]["retrying"] == 1
    )
    await timeline_db.kw["bind"].dispose()
    async with timeline_db() as db, db.begin():
        (await db.get(m.CorrelationEntry, "read")).ready_at = datetime.now(UTC)
    await correlation_worker.drain_once(timeline_db)
    part = await report()
    assert part["last_batch"]["shadow"]["limited_rules"] == 1 and part["shadow_retry"] == 0
    await correlation_worker.drain_once(timeline_db, tick=True)
    final = await report()
    assert (
        final["status"] == "caught_up"
        and final["stages"]["completed"]
        and final["queue"]["pending"] == 0
    )
    async with timeline_db() as db:
        assert (await db.scalar(select(m.SequenceShadowCursor))).consumed_observation_id == "read"
        assert await db.scalar(select(m.CandidateDetection))
        assert not (await correlation_health.snapshot(db, "other"))["stages"]["projected"]


async def test_mixed_pages_and_pending_status(timeline_db, tmp_path, monkeypatch):
    device = dispatch.DEVICE
    reader, *_ = policy(tmp_path, monkeypatch, device=device)
    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "offline.json"))
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    monkeypatch.setattr(connectors, "get_session_factory", lambda: timeline_db)
    start = datetime.now(UTC) - timedelta(minutes=10)
    for key in ("waiting", "received"):
        await dispatch._approved(timeline_db, key, "ISOLATE_HOST")
        async with timeline_db() as db, db.begin():
            box = await db.get(m.DispositionOutbox, key)
            box.probe_device_id = device
            box.probe_command_id = key
            box.probe_dispatch_state = "unknown"
            box.created_at = start + timedelta(seconds=2 if key == "waiting" else 8)
    async with timeline_db() as db, db.begin():
        db.add(delivery(0, receipt("received", device, "event-received"), start))
        db.add(delivery(1, receipt("new", device), start + timedelta(seconds=4)))
    from fastapi import Response

    from app.core.config import get_settings

    roster = await connectors.list_connectors(reader, Response(), get_settings())
    assert next(item for item in roster.items if item.connector_id == device).status == "offline"
    cursor = None
    for wanted in ["new", "waiting", "received"]:
        result = await connectors.probe_receipts(device, reader, limit=1, cursor=cursor)
        assert result["total"] == 3 and result["receipts"][0]["command_id"] == wanted
        cursor = result["next"]
    assert not cursor
    async with timeline_db() as db, db.begin():
        db.add(
            delivery(2, receipt("received", device, "event-other"), start - timedelta(minutes=1))
        )
    for args in [{"command_id": "received"}, {"event_id": "event-received"}]:
        exact = await connectors.probe_verification(device, reader, **args)
        assert not exact["verified"] and exact["reason"] == "conflicting_receipts"


async def test_ops_diagnostic_scope_and_deferred_queue(timeline_db, tmp_path, monkeypatch):
    import httpx
    from fastapi import Depends, FastAPI

    from app.api.v1 import health, probe_scope
    from app.core.auth import get_principal
    from app.db import session

    viewer, *_ = policy(tmp_path, monkeypatch)
    viewer.roles = ["admin"]
    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "ops.json"))
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    monkeypatch.setattr(session, "get_session_factory", lambda: timeline_db)

    async def current(request):
        return viewer

    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    app.include_router(health.router, prefix="/api/v1")
    monkeypatch.setattr(probe_scope, "get_principal", current)
    app.dependency_overrides[get_principal] = lambda: viewer
    path = tmp_path / "policy.json"
    rules = json.loads(path.read_text())
    grant = rules["subjects"]["reader"]
    grant["ops"] = True
    path.write_text(json.dumps(rules))
    async with timeline_db() as db, db.begin():
        first = shadow._observation("future", 1, shadow.GEO.sequence_steps[0], user="a")
        first.source_tenant_id = "ohos"
        db.add(first)
        await db.flush()
        db.add(
            m.CorrelationEntry(
                observation_id="future",
                source_tenant_id="ohos",
                ready_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as cli:
        assert (await cli.get("ops/correlation")).status_code == 403
        grant["read"] = rules["devices"]
        path.write_text(json.dumps(rules))
        response = (await cli.get("ops/correlation")).raise_for_status()
        assert "no-store" in response.headers["Cache-Control"]
        data = response.json()
        assert data["status"] == "scheduled" and data["queue"]["oldest_ms"] is None
        assert data["probe_connected"] == 0 and data["queue"]["scheduled"] == 1
        async with timeline_db() as db, db.begin():
            db.add(
                m.BehaviorObservationProjectionFailure(
                    failure_id="one",
                    source_record_id="f",
                    source_tenant_id="ohos",
                    status="dead_letter",
                    error_category="fixture",
                )
            )
        dead = (await cli.get("ops/correlation")).raise_for_status().json()
        assert dead["status"] == "failed" and dead["projection"]["dead"] == 1
        grant["ops"] = False
        path.write_text(json.dumps(rules))
        assert (await cli.get("ops/correlation")).status_code == 403
        assert (await cli.get("live")).json() == {"status": "ok"}


async def test_watch_target_survives_handoff(timeline_db, tmp_path, monkeypatch):
    reader, successor, *_ = policy(tmp_path, monkeypatch, device=dispatch.DEVICE)
    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "gateway.json"))
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    for key, mode, path in [
        ("watch", "ADD", "/data/a"),
        ("remove", "REMOVE", "/data/a"),
        ("different", "ADD", "/data/b"),
        ("retry", "ADD", "/data/a"),
    ]:
        await dispatch._approved(timeline_db, key, "UPDATE_WATCH_DIRS")
        async with timeline_db() as db, db.begin():
            event = await db.get(m.SecurityEvent, "event-watch")
            event.severity = "critical"
            action = await db.get(m.Action, "action-" + key)
            box = await db.get(m.DispositionOutbox, key)
            action.event_id = box.event_id = event.event_id
            action.target_type, action.target = "path", path
            params = dict(mode=mode, dirs=[path])
            action.parameters = dict(parameters=params, human_confirmed_watch_dir=True)
            await db.flush()
            await dispatch._freeze_approval(db, action.action_id)
            box.probe_device_id = dispatch.DEVICE
            box.probe_command_id = "cmd-" + key
            box.probe_dispatch_state = "in_flight"
            box.probe_command_body = dict(
                box.probe_command_body, operations=[dict(op=action.tool_name, params=params)]
            )
    row = (await incidents.list_incidents(reader, timeline_db, priority=True)).alerts[0]

    async def work(actor, op, rev, **kw):
        decision = incident_work.Decision(
            publication_version=row["publication_version"],
            revision=rev,
            operation=op,
            reason="核实新增监听范围",
            **kw,
        )
        return await incidents.update_work(row["incident_id"], decision, actor, timeline_db)

    await work(reader, "claim", 0)
    await work(reader, "review", 1, outcome="response_required", command_id="cmd-watch")
    await work(reader, "escalate", 2, assignee="next")
    await work(successor, "claim", 3)
    for key in ("remove", "different"):
        with pytest.raises(HTTPException) as exc:
            await work(successor, "review", 4, outcome="response_required", command_id="cmd-" + key)
        assert exc.value.status_code == 409
    retry = await work(successor, "review", 4, outcome="response_required", command_id="cmd-retry")
    assert retry["state"] == "reviewed"
