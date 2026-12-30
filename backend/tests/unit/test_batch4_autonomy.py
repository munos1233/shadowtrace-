"""独立 PostgreSQL schema + Redis + 双向认证的回环网关。无真实设备依赖。"""

import asyncio
import hashlib
import json
import os
import ssl
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
import pytest_asyncio
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import create_async_engine
from test_ohos_probe_tls import DEVICE, TOKEN, signed
from test_ohos_probe_tls import authentication as authentication
from test_ohos_probe_tls import certificates as certificates

from app.adapters.ohos_probe.command import canonical_json, command_mac
from app.adapters.ohos_probe.dispatch import ProbeCommandDispatcher
from app.adapters.ohos_probe.server import get_ohos_probe_session_manager
from app.api.v1.deps import get_disposition_sync
from app.core.config import get_settings
from app.core.container import get_runtime_container
from app.db import models as orm
from app.db.models.autonomy import AutonomyWork, FleetState
from app.db.session_provider import (
    SessionProvider,
    reset_session_provider_async,
    set_session_provider,
)
from app.services import autonomy_work as jobs
from app.services.probe_autonomy import APP, policy_gate
from app.services.readonly_review import plan_readonly_review, publish_readonly_result

BOOT = "11111111-2222-3333-4444-555555555555"
EV = {
    "reason": "executable_hash_match",
    "complete": True,
    "attribution": "direct_process",
    "independent_process": True,
    "kernel_saw_exec": True,
    "proc_snapshot_matched": True,
    "exe_identity_matched": True,
    "application": {
        "user_id": 100,
        "boot_id": BOOT,
        "bundle_name": "org.test.autonomy",
        "token_id": 1200,
        "app_id": "org.test.autonomy_abcd",
    },
}


@pytest_asyncio.fixture
async def lab(tmp_path, monkeypatch, authentication, certificates):
    url = os.environ["EDR_PROBE_DISPATCH_PG_URL"]
    tenant = "tenant" + uuid4().hex
    grants = {"read": [DEVICE], "respond": [DEVICE], "evidence": [DEVICE], "ops": True}
    path = tmp_path / "scope.json"
    path.write_text(
        json.dumps(
            {
                "tenant_id": tenant,
                "devices": [DEVICE],
                "subjects": {"probe-autonomy": grants, "admin": grants},
            }
        )
    )
    for key, value in {
        "OHOS_PROBE_ACCESS_POLICY": str(path),
        "PROBE_AUTONOMY_ENABLED": "true",
        "PROBE_AUTONOMY_OPERATIONS": APP
        + ",COLLECT_EVIDENCE,GET_HOST_ISOLATION,KILL_NATIVE_PROCESS",
        "PROBE_AUTONOMY_UTC_HOURS": ",".join(map(str, range(24))),
        "FLEET_FRACTION": "1",
        "ALLOW_XDR_WRITEBACK": "true",
        "BLOCK_LIVE_ACTION_EXECUTION": "false",
        "READONLY_REVIEW_ENABLED": "true",
        "DATABASE_URL": url,
    }.items():
        monkeypatch.setenv(key, value)
    get_settings.cache_clear()
    await get_runtime_container().aclose_all()
    admin = create_async_engine(url)
    async with admin.begin() as conn:
        await conn.execute(text(f'CREATE SCHEMA "{tenant}"'))
    provider = SessionProvider(url)
    provider._engine = create_async_engine(
        url, connect_args={"server_settings": {"search_path": tenant}}
    )
    set_session_provider(provider)
    async with provider.engine().begin() as conn:
        await conn.run_sync(
            orm.Base.metadata.create_all,
            tables=[
                t
                for t in orm.Base.metadata.sorted_tables
                if not any("VECTOR" in str(c.type) for c in t.c)
            ],
        )
    factory = provider.session_factory()
    manager = get_ohos_probe_session_manager()
    manager.reset()
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(certificates / "server.pem", certificates / "server.key")
    tls.load_verify_locations(certificates / "root.pem")
    tls.verify_mode = ssl.CERT_REQUIRED
    connection = asyncio.get_running_loop().create_future()
    server = await asyncio.start_server(
        lambda r, w: connection.set_result((r, w)), "127.0.0.1", 0, ssl=tls
    )
    client = ssl.create_default_context(cafile=str(certificates / "root.pem"))
    client.load_cert_chain(certificates / "client.pem", certificates / "client.key")
    reader, writer = await asyncio.open_connection(
        "127.0.0.1", server.sockets[0].getsockname()[1], ssl=client
    )
    inbound, outbound = await connection
    assert await manager.register_connection(DEVICE, outbound, conn_token=tenant)
    device = manager.get_session(DEVICE)
    now = datetime.now(UTC)
    device.heartbeat_received_at = now
    device.boot_id = BOOT
    device.disposition_json = {
        "operationCapabilities": {
            "socTlsChannel": True,
            "endpointRecoveryPending": False,
            "recoveryPending": False,
            "endpoint": {
                "checkedAtMs": int(now.timestamp() * 1000),
                "evidenceStaging": True,
                "evidenceRead": True,
                "evidenceReclaim": True,
            },
        },
        "live": {"runningControls": [{"userId": 100, "appIds": []}], "appTokenBinding": True},
    }
    try:
        yield factory, tenant, manager, reader, writer, inbound
    finally:
        writer.close()
        outbound.close()
        server.close()
        await server.wait_closed()
        manager.reset()
        await get_runtime_container().aclose_all()
        await reset_session_provider_async()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{tenant}" CASCADE'))
        await admin.dispose()
        get_settings.cache_clear()


async def seed(lab, weak=False):
    factory, tenant, *_ = lab
    ref = dict(
        source_product="ohos_edr_probe",
        source_tenant_id=tenant,
        connector_id=DEVICE,
        source_kind="alert",
        source_object_id="source1",
    )
    norm = {
        "probe_policy_evidence": {"reason": "weak_attribution", "complete": False} if weak else EV,
        "boot_id": BOOT,
        "source_event_name": "ALERT",
        "representative_sources_ready": True,
    }
    async with factory() as db, db.begin():
        db.add(
            orm.SourceConnector(
                connector_id=DEVICE, source_product="ohos_edr_probe", display_name="测试"
            )
        )
        await db.flush()
        db.add(orm.SourceObject(source_record_id="rec", normalized=norm, **ref))
        await db.flush()
        event = orm.SecurityEvent(
            event_id=tenant,
            event_type="A1_PROCESS",
            title="应用异常",
            status="new",
            confidence=0.99,
            severity="high",
            current_primary_source_record_id="rec",
            creation_source_ref=ref,
            raw_alert_snapshot={"normalized": norm},
        )
        db.add(event)
        await db.flush()
        db.add(orm.SourceEventLink(source_record_id="rec", event_id=tenant, role="primary"))
        await db.flush()
        review = await plan_readonly_review(db, event)
        if weak:
            assert review and review.status == "pending_review"
            assert await publish_readonly_result(
                db,
                review.review_id,
                version=review.version,
                assessment={
                    "valid": True,
                    "engine": "model",
                    "request": "COLLECT_EVIDENCE",
                    "gaps": ["writer_unknown"],
                    "conclusion": "insufficient",
                },
            )
    return event


async def exchange(lab, op, *, conflict=False):
    from app.adapters.ohos_probe.command import verify_uplink_mac

    factory, tenant, manager, reader, writer, inbound = lab
    sync = await get_disposition_sync()
    assert await sync.process_ready_outboxes() >= 1
    async with factory() as db:
        box = await db.scalar(
            select(orm.DispositionOutbox).where(
                orm.DispositionOutbox.probe_dispatch_state == "queued"
            )
        )
        assert box
    dispatcher = ProbeCommandDispatcher(sync)
    await dispatcher._send(box.outbox_id, manager)
    frame = json.loads(await asyncio.wait_for(reader.readline(), 2))
    cid = frame["commandId"]
    assert frame["mac"] == command_mac(TOKEN, cid, frame["timestampMs"], frame["operations"], None)
    operation = frame["operations"][0]
    assert operation["op"] == op
    result = {
        "op": op,
        "success": True,
        "readbackVerified": True,
        "targetDigest": hashlib.sha256(canonical_json(operation).encode()).hexdigest(),
    }
    if op == "COLLECT_EVIDENCE":
        result["evidence"] = {
            "kind": "processes",
            "partial": False,
            "bytes": 16,
            "sha256": "a" * 64,
            "artifactId": hashlib.sha256(cid.encode()).hexdigest(),
        }
    msg = {
        "deviceId": DEVICE,
        "msgType": "COMMAND_RECEIPT",
        "commandId": cid,
        "allSucceeded": True,
        "results": [result],
        "deliveryId": uuid4().hex,
    }
    writer.write(signed(msg) + b"\n")
    await writer.drain()
    received = json.loads(await inbound.readline())
    assert verify_uplink_mac(received, TOKEN)
    reply = await dispatcher.receive(received)
    assert reply["verified"], reply
    assert (await dispatcher.receive(received))["status"] == "duplicate"
    if conflict:
        msg.update(deliveryId=uuid4().hex, allSucceeded=False)
        result.update(success=False, readbackVerified=False)
        writer.write(signed(msg) + b"\n")
        await writer.drain()
        second = json.loads(await inbound.readline())
        assert verify_uplink_mac(second, TOKEN)
        conflict_reply = await dispatcher.receive(second)
        assert not conflict_reply["verified"] and conflict_reply["reason"] == "conflicting_receipts"
    return box.action_id


async def test_control_receipt_close_and_late_reversal(lab):
    factory, tenant, manager, *_ = lab
    await seed(lab)
    assert await jobs.drain(factory) == 1
    async with factory() as db:
        job = await db.get(AutonomyWork, "control:" + tenant)
        assert job.state == "submitted", job.data
        assert (await db.scalar(select(orm.ApprovalRecordORM))).decision == "auto_approve"
        assert (await db.scalar(select(orm.DecisionRecord))).selected["tier"] == "auto_rollback"
    aid = await exchange(lab, APP)
    assert await jobs.drain(factory) == 1
    async with factory() as db, db.begin():
        assert (await db.get(orm.Action, aid)).status == "success"
        assert (await db.get(orm.SecurityEvent, tenant)).status == "closed"
        await jobs.reversal(db, tenant, "late_counterevidence")
        await jobs.reversal(db, tenant, "late_counterevidence")
    assert await jobs.drain(factory) == 1
    async with factory() as db:
        assert (await db.get(orm.Action, aid)).rollback_status == "pending"
    await exchange(lab, "DELETE_APP_RUNNING_CONTROL_RULE")
    await jobs.drain(factory)
    async with factory() as db:
        assert (await db.get(orm.Action, aid)).status == "rolled_back"
        assert await db.scalar(select(func.count()).select_from(orm.Action)) == 2


async def test_readonly_receipt_and_reassess(lab):
    factory, tenant, *_ = lab
    await seed(lab, True)
    assert await jobs.drain(factory) == 1
    aid = await exchange(lab, "COLLECT_EVIDENCE")
    async with factory() as db, db.begin():
        fact = await db.scalar(select(orm.BehaviorObservation))
        assert fact.action == "probe_readback" and fact.normalized_attributes["sha256"] == "a" * 64
        source = await db.get(orm.SourceObject, "rec")
        source.normalized = {**source.normalized, "withdrawn": True}
    assert await jobs.drain(factory) >= 1
    async with factory() as db:
        assert (await db.get(AutonomyWork, "reassess:" + aid)).state == "refuted"
        assert (await db.get(orm.SecurityEvent, tenant)).final_verdict == "false_positive"
        assert await db.scalar(select(func.count()).select_from(orm.BehaviorObservation)) == 1


async def test_fleet_concurrency_reset_failure_and_grants(lab, monkeypatch):
    import httpx

    from app.db.models.autonomy import FleetAudit
    from app.main import app
    from app.services.fleet_circuit_breaker import outcome, reserve

    factory, tenant, *_ = lab
    monkeypatch.setenv(
        "DEV_AUTH_TOKENS",
        json.dumps(
            {
                "a": {"subject": "admin", "tenant_id": tenant, "roles": ["admin"]},
                "b": {"subject": "admin", "tenant_id": "other", "roles": ["admin"]},
            }
        ),
    )

    async def claim(n):
        async with factory() as db, db.begin():
            return await reserve(db, tenant, str(n), uuid4().hex, mutating=True, online=100)

    decisions = await asyncio.gather(*(claim(n) for n in range(8)))
    assert sum(not r for r, g in decisions) == 4
    assert (await claim(10))[0] == "fleet_impact"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        client.headers["authorization"] = "Bearer b"
        path = "fleet/circuit-breaker"
        assert (await client.get(path)).status_code == 403
        client.headers["authorization"] = "Bearer a"
        status = await client.get(path)
        assert status.status_code == 200, status.text
        assert status.json()["tripped"]
        reset = await client.post(path + "/reset", json={"reason": "复核授权"})
        assert reset.status_code == 200 and not reset.json()["tripped"]
        assert await claim(11) == ("", 2)
    async with factory() as db, db.begin():
        for n in range(3):
            await outcome(db, tenant, DEVICE, str(n), "failed", 2)
        assert (await db.get(FleetState, tenant)).reason == "consecutive_failures"
        assert (
            await db.scalar(
                select(func.count()).select_from(FleetAudit).where(FleetAudit.kind == "reset")
            )
            == 1
        )


async def test_fail_closed_and_rate(lab):
    from app.services.fleet_circuit_breaker import reserve

    factory, tenant, manager, *_ = lab
    event = await seed(lab)
    for level in ["l1", "l3", "l4", "l5"]:
        row = orm.Action(
            tool_name="KILL_NATIVE_PROCESS",
            action_level=level,
            execution_owner="xdr_managed",
            action_category="response",
            execution_phase="immediate",
        )
        assert (
            policy_gate(event, row, EV, manager.get_session(DEVICE))
            == "operation_requires_operator"
        )
    async with factory() as db, db.begin():
        for i in range(3):
            assert await reserve(db, tenant, DEVICE, str(i), mutating=False, online=1) == ("", 1)
        assert await reserve(db, tenant, DEVICE, "3", mutating=False, online=1) == (
            "device_rate",
            1,
        )
    await jobs.drain(factory)
    async with factory() as db:
        assert (await db.scalar(select(orm.Action))).status == "waiting_approval"
        assert (await db.scalar(select(orm.ApprovalRecordORM))).decision == "require_approval"
        assert not await db.scalar(select(orm.DispositionOutbox))


async def test_redis_lease_fence_and_scheduler():
    from langgraph.checkpoint.base import empty_checkpoint

    from app.orchestration.checkpointer import CheckpointPersistenceError, RedisCheckpointer
    from app.services.cmu_scheduler import dispatch_priority

    container = get_runtime_container()
    lease = container.get_event_lease()
    eid = uuid4().hex
    assert await lease.acquire(eid, "owner")
    assert not await lease.acquire(eid, "intruder")
    assert not await lease.release(eid, "intruder")
    assert await lease.renew(eid, "owner")
    assert await lease.release(eid, "owner")
    config = {"configurable": {"thread_id": eid, "checkpoint_ns": ""}}
    saver = RedisCheckpointer(container.get_redis())
    stale = RedisCheckpointer(container.get_redis())
    await saver.aput(config, empty_checkpoint(), {}, {})
    assert await stale.aget_tuple(config)
    await saver.aput(config, empty_checkpoint(), {}, {})
    with pytest.raises(CheckpointPersistenceError):
        await stale.aput(config, empty_checkpoint(), {}, {})
    await saver.adelete_thread(eid)
    now = datetime.now(UTC)
    assert dispatch_priority("low", now - timedelta(days=5), now) > dispatch_priority(
        "critical", now, now
    )
    await container.aclose_all()


def test_compression_and_protection(monkeypatch):
    from app.core.llm.base import LLMMessage, estimate_tokens
    from app.orchestration.react_engine import ReActEngine

    monkeypatch.setenv("CONTEXT_INPUT_TOKENS", "1200")
    get_settings.cache_clear()
    try:
        compressor = get_runtime_container().get_context_compressor()
        protected = {
            "event": {"event_id": "e"},
            "execution_substate": {"revision": 5},
            "disposition_only_intent": {"target": "x"},
        }
        raw = {
            **protected,
            "evidence_list": [{"evidence_id": str(i), "text": "详情" * 20} for i in range(500)],
            "raw_data": "x" * 30000,
        }
        before = LLMMessage(role="user", content="Context:\n" + json.dumps(raw, ensure_ascii=False))
        result = compressor.prepare([before], "test")[0]
        data = json.loads(result.content.split("\n", 1)[1])
        assert data["compressed"] and data["evidence_summary"]
        assert {k: data[k] for k in protected} == protected
        assert estimate_tokens(result.content) <= 1200 < estimate_tokens(before.content)
        obs = ReActEngine(None)._build_observation("goal", raw, "")
        assert "raw_data" not in obs
        pair = compressor.prepare([before, before], "test")
        assert sum(estimate_tokens(m.content) for m in pair) <= 1200
        for msg in pair:
            obj = json.loads(msg.content.split("\n", 1)[1])
            assert {k: obj[k] for k in protected} == protected
        assert "raw_data" in before.content
        assert (
            json.loads(obs.split("Context:\n")[1])["execution_substate"]
            == protected["execution_substate"]
        )
        with pytest.raises(ValueError, match="protected"):
            compressor.fit_context({"event": "x" * 50000}, 500)
    finally:
        monkeypatch.delenv("CONTEXT_INPUT_TOKENS")
        get_settings.cache_clear()


async def test_readback_with_new_independent_proof_escalates_without_changing_event(lab):
    factory, tenant, *_ = lab
    await seed(lab, True)
    await jobs.drain(factory)
    await exchange(lab, "COLLECT_EVIDENCE")
    async with factory() as db, db.begin():
        src = await db.get(orm.SourceObject, "rec")
        src.normalized = {**src.normalized, "probe_policy_evidence": EV}
    await jobs.drain(factory)
    async with factory() as db:
        projected = await db.get(AutonomyWork, "control:" + tenant)
        assert projected.state == "submitted", projected.data
        event = await db.get(orm.SecurityEvent, tenant)
        assert not event.raw_alert_snapshot["normalized"]["probe_policy_evidence"]["complete"]
    await exchange(lab, APP)
    await jobs.drain(factory)
    async with factory() as db:
        assert (await db.get(orm.SecurityEvent, tenant)).status == "closed"

    async with factory() as db, db.begin():
        src = await db.get(orm.SourceObject, "rec")
        src.normalized = {**src.normalized, "withdrawn": True}
        await jobs.reversal(db, tenant, "late_counterevidence")
    await jobs.drain(factory)
    await exchange(lab, "DELETE_APP_RUNNING_CONTROL_RULE")
    async with factory() as db:
        assert (
            await db.scalar(select(orm.Action).where(orm.Action.tool_name == APP))
        ).status == "rolled_back"


async def test_manual_recovery_http_idempotency(lab, monkeypatch):
    import httpx

    from app.main import app

    factory, tenant, *_ = lab
    await seed(lab)
    await jobs.drain(factory)
    aid = await exchange(lab, APP)
    await jobs.drain(factory)
    monkeypatch.setenv(
        "DEV_AUTH_TOKENS",
        json.dumps(
            {
                "a": {"subject": "admin", "tenant_id": tenant, "roles": ["admin"]},
                "b": {"subject": "admin", "tenant_id": tenant, "roles": ["analyst"]},
            }
        ),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        path = f"events/{tenant}/rollback"
        payload = {"reason": "已复核处置对象"}
        client.headers["authorization"] = "Bearer b"
        assert (await client.post(path, json=payload)).status_code == 403
        client.headers["authorization"] = "Bearer a"
        item = await client.post(f"actions/{aid}/rollback", json=payload)
        assert item.status_code == 200, item.text
        assert item.json()["rollback_action_id"]
        again = await client.post(path, json=payload)
        assert again.json()[0]["rollback_action_id"] == item.json()["rollback_action_id"]
        assert (await client.get(path + "s")).json()["items"][0]["status"] == "executing"
        await exchange(lab, "DELETE_APP_RUNNING_CONTROL_RULE")
        assert (await client.get(path + "s")).json()["items"][0]["readback"] == "readback_verified"


async def test_unverified_actions_and_irreversible_require_human_work(lab):
    from app.api.v1.deps import get_rollback_service

    factory, tenant, *_ = lab
    await seed(lab)
    async with factory() as db, db.begin():
        ref = (await db.get(orm.SecurityEvent, tenant)).creation_source_ref
        for status in ("unknown", "partial_success", "success"):
            db.add(
                orm.Action(
                    action_id=status,
                    action_fingerprint=status,
                    event_id=tenant,
                    tool_name="KILL_NATIVE_PROCESS" if status == "success" else APP,
                    action_name="decision",
                    action_category="response",
                    action_level="l3",
                    execution_phase="immediate",
                    status=status,
                    auto_execute=True,
                    disposition_source_ref=ref,
                )
            )
        await jobs.reversal(db, tenant, "false_positive")
    service = await get_rollback_service()
    results = await service.rollback_event(
        tenant, "probe-autonomy", "false_positive", automated=True
    )
    assert len(results) == 3 and not any(r.rollback_action_id for r in results)
    await jobs.drain(factory)
    async with factory() as db:
        assert not await db.scalar(select(orm.DispositionOutbox))
        tickets = list(await db.scalars(select(AutonomyWork).where(AutonomyWork.kind == "manual")))
        assert len(tickets) == 3 and all(t.data["priority"] == "high" for t in tickets)


def test_production_block_and_advisory_scope(monkeypatch):
    from app.adapters.ohos_probe.agent_review import bounded_request
    from app.core.auth import resolve_principal
    from app.core.errors import ConfigurationError

    assert bounded_request({"request": "KILL_NATIVE_PROCESS"}) is None
    assert bounded_request({"request": "processes"}) == "COLLECT_EVIDENCE"
    assert bounded_request({"request": "isolation"}) == "GET_HOST_ISOLATION"
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("DEV_AUTH_TOKENS", '{"lab":{"subject":"admin","roles":["admin"]}}')
    get_settings.cache_clear()
    with pytest.raises(ConfigurationError, match="DEV_AUTH_TOKENS"):
        resolve_principal(headers={"Authorization": "Bearer lab"}, client_host="untrusted")


async def test_conflicting_receipt_prevents_closure(lab):
    factory, tenant, *_ = lab
    await seed(lab)
    await jobs.drain(factory)
    action = await exchange(lab, APP, conflict=True)
    await jobs.drain(factory)
    async with factory() as db:
        assert not (await db.get(orm.SecurityEvent, tenant)).closed_at
        assert (await db.get(orm.Action, action)).status == "unknown"
        assert (await db.get(AutonomyWork, "manual:" + action)).data["priority"] == "high"


async def test_provisional_link_not_eligible(lab):
    factory, tenant, *_ = lab
    await seed(lab)
    async with factory() as db, db.begin():
        link = await db.scalar(select(orm.SourceEventLink))
        link.role = "provisional"
    await jobs.drain(factory)
    async with factory() as db:
        assert (await db.scalar(select(orm.ApprovalRecordORM))).decision == "require_approval"
        assert not await db.scalar(select(orm.DispositionOutbox))


async def test_pending_counterevidence_after_approval_stops_delivery(lab):
    factory, tenant, manager, reader, *_ = lab
    await seed(lab)
    await jobs.drain(factory)
    sync = await get_disposition_sync()
    await sync.process_ready_outboxes()
    async with factory() as db, db.begin():
        box = await db.scalar(select(orm.DispositionOutbox))
        assert box.probe_dispatch_state == "queued"
        source = await db.get(orm.SourceObject, "rec")
        source.normalized = {**source.normalized, "pending_counterevidence": True}
    await ProbeCommandDispatcher(sync)._send(box.outbox_id, manager)
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(reader.readline(), 0.1)
    async with factory() as db:
        assert (
            await db.get(orm.DispositionOutbox, box.outbox_id)
        ).last_error_code == "probe_approval_revoked"


async def test_raw_frame_scored_once_and_reversed_from_case(lab):
    from test_ohos_probe_policy_admission import _alert, _exec

    from app.api.v1.deps import get_event_service
    from app.ingestion.source_ingester import source_to_ingestable
    from app.models.enums import Severity

    factory, tenant, manager, *_ = lab
    raw = _exec("batch4-frame", user=100)
    raw.update(deviceId=DEVICE, bootId=BOOT)
    source = source_to_ingestable(_alert(raw), source_type="ohos_probe")
    service = await get_event_service()
    ingested = await service.ingest_source_object(source)
    from app.services.events.ingest import drain_late_evidence_rechecks

    await drain_late_evidence_rechecks()
    eid = ingested.event_id
    assert eid
    assert await jobs.drain(factory) == 0
    async with factory() as db, db.begin():
        event = await db.get(orm.SecurityEvent, eid)
        from app.services.probe_autonomy import bound_primary, refuted

        current = await db.get(orm.SourceObject, event.current_primary_source_record_id)
        assert await bound_primary(db, event)
        assert not await refuted(db, event, current)
        assert event.confidence == 0
        assert (await db.scalar(select(orm.SourceEventLink))).role == "provisional"
        assert event.raw_alert_snapshot["normalized"]["probe_policy_evidence"]["complete"]
        for _ in range(2):
            await service._apply_risk_fields_in_session(
                db, eid, risk_score=98, severity=Severity.HIGH, confidence=0.99
            )
    assert await jobs.drain(factory) == 1
    async with factory() as db:
        task = await db.get(AutonomyWork, "control:" + eid)
        assert task.state == "submitted", task.data
        record = await db.scalar(select(orm.ApprovalRecordORM))
        assert record.decision == "auto_approve", record.detail["rule_applied"]
    action = await exchange(lab, APP)
    await jobs.drain(factory)
    async with factory() as db, db.begin():
        assert (await db.get(orm.SecurityEvent, eid)).status == "closed"
        await jobs.withdraw_case(
            db,
            orm.ProbeIncident(device_id="other", source_tenant_id=tenant, security_event_ids=[eid]),
        )
        assert not await db.get(AutonomyWork, "reverse:" + eid)
        await jobs.withdraw_case(
            db,
            orm.ProbeIncident(device_id=DEVICE, source_tenant_id=tenant, security_event_ids=[eid]),
        )
    await jobs.drain(factory)
    await exchange(lab, "DELETE_APP_RUNNING_CONTROL_RULE")
    async with factory() as db:
        assert (await db.get(orm.Action, action)).status == "rolled_back"


async def test_hard_rule_is_explicit_and_exempt_assets_never_auto_isolate(lab, monkeypatch):
    factory, tenant, manager, *_ = lab
    event = await seed(lab)
    norm = event.raw_alert_snapshot["normalized"]
    norm["ioc_rule_id"] = "ransomware_canary"
    evidence = {"attribution": "direct_file", "complete": True, "reason": "canary_observed"}
    device = manager.get_session(DEVICE)
    device.disposition_json["operationCapabilities"]["network"] = {"state": "released"}
    row = orm.Action(
        tool_name="ISOLATE_HOST",
        target=DEVICE,
        target_type="host",
        action_level="l3",
        execution_owner="xdr_managed",
        action_category="response",
        execution_phase="immediate",
    )
    monkeypatch.setenv("PROBE_AUTONOMY_OPERATIONS", "ISOLATE_HOST")
    get_settings.cache_clear()
    assert policy_gate(event, row, evidence, device) == "hard_rule_required"
    monkeypatch.setenv("PROBE_AUTONOMY_HARD_RULES", "canary_observed")
    get_settings.cache_clear()
    assert not policy_gate(event, row, evidence, device)
    monkeypatch.setenv("PROBE_AUTONOMY_EXEMPT_DEVICES", DEVICE)
    get_settings.cache_clear()
    assert policy_gate(event, row, evidence, device) == "exempt_asset"


async def test_readback_before_correction_rechecks_without_repeat_collection(lab):
    from app.services.readonly_review import recheck_late_evidence

    factory, tenant, *_ = lab
    await seed(lab, True)
    await jobs.drain(factory)
    aid = await exchange(lab, "COLLECT_EVIDENCE")
    await jobs.drain(factory)
    async with factory() as db, db.begin():
        assert (await db.get(AutonomyWork, "reassess:" + aid)).state == "manual"
        assert (await db.get(orm.SecurityEvent, tenant)).final_verdict == "none"
        src = await db.get(orm.SourceObject, "rec")
        src.normalized = {**src.normalized, "withdrawn": True}
        await recheck_late_evidence(db, src)
    await jobs.drain(factory)
    async with factory() as db:
        event = await db.get(orm.SecurityEvent, tenant)
        assert event.status == "closed" and event.final_verdict == "false_positive"
        assert await db.scalar(select(func.count()).select_from(orm.DispositionOutbox)) == 1


async def test_rollback_ratio_and_window(lab, monkeypatch):
    from app.services.fleet_circuit_breaker import outcome, reserve

    factory, tenant, manager, *_ = lab
    event = await seed(lab)
    row = orm.Action(
        tool_name=APP,
        action_level="l3",
        execution_owner="xdr_managed",
        execution_phase="immediate",
        action_category="response",
    )
    monkeypatch.setenv("PROBE_AUTONOMY_UTC_HOURS", "")
    get_settings.cache_clear()
    assert policy_gate(event, row, EV, manager.get_session(DEVICE)) == "outside_change_window"
    async with factory() as db, db.begin():
        for kind in ("success", "rollback", "success", "rollback"):
            await outcome(db, tenant, DEVICE, uuid4().hex, kind, 1)
        assert (await reserve(db, tenant, DEVICE, "new", mutating=True, online=100))[
            0
        ] == "failure_or_rollback_ratio"


async def test_redis_eviction_cannot_erase_admissions_or_stale_generations(lab):
    from app.services.fleet_circuit_breaker import reserve, reset

    factory, tenant, *_ = lab
    async with factory() as db, db.begin():
        for i in range(3):
            assert await reserve(db, tenant, DEVICE, "r" + str(i), mutating=False, online=1) == (
                "",
                1,
            )
    client = get_runtime_container().get_redis().get_client()
    key = "fleet:{" + hashlib.sha256(tenant.encode()).hexdigest() + ":1}:d:" + DEVICE
    assert await client.delete(key) == 1
    async with factory() as db, db.begin():
        assert (await reserve(db, tenant, DEVICE, "another", mutating=False, online=1))[
            0
        ] == "device_rate"
        await reset(db, tenant, "admin", "reviewed")
        assert await reserve(db, tenant, DEVICE, "r1", mutating=False, online=1) == (
            "stale_reservation",
            2,
        )


async def test_irreversible_requires_persisted_approval_even_in_allowlist(lab):
    from app.api.v1.deps import get_approval_engine

    factory, tenant, *_ = lab
    event = await seed(lab)
    engine = await get_approval_engine()
    async with factory() as db, db.begin():
        row = orm.Action(
            action_id="native",
            event_id=tenant,
            action_fingerprint="native",
            tool_name="KILL_NATIVE_PROCESS",
            action_name="kill",
            execution_phase="immediate",
            action_category="response",
            action_level="l1",
            status="pending",
            execution_owner="xdr_managed",
            target_type="process",
            target="3000",
            parameters={"pid": 3000},
            disposition_source_ref=event.creation_source_ref,
            writeback_required=True,
            writeback_applicable=True,
            writeback_readiness="ready",
        )
        db.add(row)
        await db.flush()
        decision = await engine.stage_autonomy(db, row, event, {})
        assert decision.decision.value == "require_approval"
    async with factory() as db:
        assert (await db.get(orm.Action, "native")).status == "waiting_approval"
        assert (await db.scalar(select(orm.DecisionRecord))).selected["tier"] == "irreversible"
        assert not await db.scalar(select(orm.DispositionOutbox))


def test_bound_directory_and_staging_projection():
    from test_ohos_probe_policy_admission import _alert, _canary

    frame = _canary()
    frame["payload"].update(stagingId="a" * 64, sha256="b" * 64)
    norm = _alert(frame).normalized
    assert "staged_object" not in norm
    assert norm["watch_directory"] == "/data/local/tmp"
    path = "/data/service/el1/public/edr_probe_response/inbox/verified.log"
    frame["payload"]["filePath"] = path
    assert _alert(frame).normalized["staged_object"] == {
        "path": path,
        "sha256": "b" * 64,
        "stagingId": "a" * 64,
    }
