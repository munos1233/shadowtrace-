"""真 PostgreSQL、两套独立管理器与 TLS 线路验证审批下发。"""

import asyncio
import base64
import hashlib
import importlib
import json
import os
import ssl
import uuid
import zlib
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
import pytest_asyncio
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from test_ohos_probe_tls import DEVICE, config, signed
from test_ohos_probe_tls import authentication as authentication
from test_ohos_probe_tls import certificates as certificates

from app.adapters.ohos_probe.adapter import OhosProbeDispositionAdapter
from app.adapters.ohos_probe.command import canonical_json
from app.adapters.ohos_probe.dispatch import ProbeCommandDispatcher
from app.adapters.ohos_probe.runtime import install_probe_hooks
from app.adapters.ohos_probe.server import OhosProbeSessionManager, OhosProbeTCPServer
from app.adapters.registry import DispositionAdapterRegistry
from app.core.auth import Principal
from app.core.config import get_settings
from app.core.probe_access import probe_action_digest
from app.db import models as orm
from app.models.disposition import DispositionCommand
from app.models.tool_meta import CapabilityManifest
from app.services.action_mapper import action_from_orm
from app.services.approval_engine import ApprovalEngine
from app.services.disposition_sync_service import DispositionSyncService


BOOT = "11111111-2222-3333-4444-555555555555"
OBSERVER = "55-100"
KILL_PARAMS = {
    "pid": 321,
    "startTicks": 987,
    "exePath": "/data/local/tmp/demo",
    "bootId": BOOT,
    "processObserverId": OBSERVER,
    "execGen": 4,
}


@pytest_asyncio.fixture
async def dispatch_db(monkeypatch, tmp_path):
    url = os.environ.get("EDR_PROBE_DISPATCH_PG_URL")
    if not url:
        pytest.skip("set EDR_PROBE_DISPATCH_PG_URL for real dispatch transactions")
    from test_ohos_probe_operation_catalog import _device
    device = _device()
    device.device_id, device.process_observer_id = DEVICE, OBSERVER
    monkeypatch.setattr("app.adapters.ohos_probe.server.get_ohos_probe_session_manager",
                        lambda: SimpleNamespace(get_session=lambda _: device))
    monkeypatch.setenv("OHOS_PROBE_STATE_PATH", str(tmp_path / "sessions.json"))
    grants = tmp_path / "dispatch-scope.json"
    grants.write_text(
        json.dumps(
            {
                "tenant_id": "ohos",
                "devices": [DEVICE],
                "subjects": {
                    "approver": {"read": [DEVICE], "respond": [DEVICE], "evidence": [DEVICE]},
                    "export-reviewer": {
                        "read": [DEVICE],
                        "respond": [DEVICE],
                        "evidence": [DEVICE],
                    },
                },
            }
        )
    )
    monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(grants))
    monkeypatch.setenv("BLOCK_LIVE_ACTION_EXECUTION", "false")
    monkeypatch.setenv("ALLOW_XDR_WRITEBACK", "true")
    get_settings.cache_clear()
    admin = create_async_engine(url)
    schema = f"dispatch_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": schema}})
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                orm.Base.metadata.create_all,
                tables=[
                    model.__table__
                    for model in (
                        orm.SecurityEvent,
                        orm.SourceConnector,
                        orm.SourceObject,
                        orm.Action,
                        orm.ActionExecutionJob,
                        orm.ActionTargetResult,
                        orm.ProbeDeliveryHealth,
                        orm.DispositionOutbox,
                        orm.DispositionReceipt,
                        orm.ProbeUplinkReceipt,
                        orm.IncidentWorkLog,
                        orm.EventContextJournal,
                        orm.EventContextFieldVersion,
                        orm.ApprovalRecordORM,
                        orm.ProbeObservation,
                        orm.ProbeEvidenceDownloadAudit,
                    )
                ],
            )
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        get_settings.cache_clear()
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


def _service(db, manager):
    registry = DispositionAdapterRegistry()
    registry.register("ohos_edr_probe", OhosProbeDispositionAdapter(session_manager=manager))
    # 审批数据、outbox worker、行锁、状态机和业务投影均使用实际实现。
    # 本用例不依赖额外的 Redis 或一条生产调查链。
    context = SimpleNamespace(_merge_writeback_summary=AsyncMock(return_value=None))
    guard = SimpleNamespace(validate=AsyncMock())
    return DispositionSyncService(
        db, context_store=context, adapter_registry=registry, outbound_guard=guard
    )


async def _approved(db, key, op="KILL_NATIVE_PROCESS"):
    action_id, event_id, source_id = f"action-{key}", f"event-{key}", f"source-{key}"
    locator = {
        "source_product": "ohos_edr_probe",
        "source_tenant_id": "ohos",
        "connector_id": DEVICE,
        "source_kind": "alert",
        "source_object_id": event_id,
    }
    command = DispositionCommand.model_validate(
        {
            "disposition_id": f"disposition-{key}",
            "action_id": action_id,
            "closure_cycle": 1,
            "intent_kind": "entity_action_submit",
            "source_locator": locator,
            "operation_code": "submit_entity_action",
            "operator_id": "approver",
            "operation_params": {
                "operation_code": "submit_entity_action",
                "entity_action_code": op,
                "canonical_target": "process:demo",
            },
            "idempotency_key": f"idem-{key}",
            "execution_owner": "xdr_managed",
        }
    )
    async with db() as session, session.begin():
        if await session.get(orm.SourceConnector, DEVICE) is None:
            session.add(
                orm.SourceConnector(
                    connector_id=DEVICE,
                    source_product=locator["source_product"],
                    display_name="探针回归",
                )
            )
        session.add(
            orm.SecurityEvent(
                event_id=event_id,
                event_type="A1_PROCESS",
                raw_alert_snapshot={
                    "normalized": {
                        "probe_policy_evidence": {
                            "independent_process": True,
                            "kernel_saw_exec": True,
                            "proc_snapshot_matched": True,
                            "exe_identity_matched": True,
                            "process": {**KILL_PARAMS, "uid": 2000},
                        }
                    }
                },
                title="test",
                status="executing",
                creation_source_ref=locator,
            )
        )
        await session.flush()
        session.add_all(
            [
                orm.SourceObject(
                    source_record_id=source_id,
                    connector_id=DEVICE,
                    source_kind="alert",
                    source_product="ohos_edr_probe",
                    source_tenant_id="ohos",
                    source_object_id=event_id,
                ),
                orm.Action(
                    action_id=action_id,
                    event_id=event_id,
                    action_category="response",
                    action_fingerprint=f"fingerprint-{key}",
                    action_level="l3",
                    target_type="process",
                    target="demo",
                    action_name=op,
                    tool_name=op,
                    status="executing",
                    writeback_applicable=True,
                    execution_owner="xdr_managed",
                    execution_job_id=f"job-{key}",
                    parameters=KILL_PARAMS,
                ),
            ]
        )
        await session.flush()
        session.add_all(
            [
                orm.ActionExecutionJob(
                    job_id=f"job-{key}",
                    event_id=event_id,
                    action_id=action_id,
                    provider_name="ohos_probe",
                    idempotency_key=f"job-idem-{key}",
                    status="running",
                ),
                orm.DispositionOutbox(
                    outbox_id=key,
                    action_id=action_id,
                    event_id=event_id,
                    closure_cycle=1,
                    source_record_id=source_id,
                    source_locator_hash=f"src-{key}",
                    source_sequence=1,
                    logical_slot="default",
                    intent_kind=command.intent_kind.value,
                    idempotency_key=command.idempotency_key,
                    disposition_id=command.disposition_id,
                    writeback_id=f"wb-{key}",
                    command_payload=command.model_dump(mode="json"),
                    command_payload_sha256="fixture",
                    delivery_status="ready",
                ),
            ]
        )
        if op == "KILL_NATIVE_PROCESS":
            await _freeze_approval(session, action_id)
    return command


async def _pin_fixture(session, action):
    from app.adapters.ohos_probe.approval_scope import latest_approval, pin
    record = await latest_approval(session, action)
    box = await session.scalar(select(orm.DispositionOutbox).where(orm.DispositionOutbox.action_id == action.action_id))
    box.probe_command_body = {"approval": pin(record)}


async def _freeze_approval(session, action_id):
    from app.adapters.ohos_probe.approval_scope import reviewed_scope
    from app.adapters.ohos_probe.dispatch_timing import approval_freeze
    action = await session.get(orm.Action, action_id)
    scope = await reviewed_scope(session, DEVICE, action.tool_name, action.parameters or {})
    freeze = approval_freeze(approved_at_ms=int(datetime.now(UTC).timestamp()*1000), **scope)
    freeze["approval_id"] = f"human-{action_id}"
    session.add(
        orm.ApprovalRecordORM(
            approval_id=f"human-{action_id}",
            action_id=action_id,
            event_id=action.event_id,
            plan_revision=action.plan_revision,
            approval_cycle=1,
            required_level="l3",
            decision="require_approval",
            operator="approver",
            decided_at=datetime.now(UTC),
            detail={
                "idempotency": {"operation": "approve"},
                "approval_freeze": freeze,
                "probe_action_sha256": probe_action_digest(action),
            },
        )
    )
    await session.flush()
    await _pin_fixture(session, action)


class _DropAck(OhosProbeTCPServer):
    async def _send_uplink_ack(self, writer, delivery_id):
        writer.close()
        await writer.wait_closed()


@asynccontextmanager
async def _gateway(db, certificates, cls=OhosProbeTCPServer, *, timeout=30, heartbeat=None, manager=None):
    manager = manager or OhosProbeSessionManager()
    server = cls(port=0, session_manager=manager, tls_config=config(certificates, "tls"))
    install_probe_hooks(server)
    server.command_timeout_s = timeout
    load_service = AsyncMock(return_value=_service(db, manager))
    with patch("app.api.v1.deps.get_disposition_sync", load_service):
        await server.start()
        assert server.is_running, server.bind_error
        try:
            tls = ssl.create_default_context(cafile=str(certificates / "root.pem"))
            reader, writer = await asyncio.open_connection("127.0.0.1", server.bound_port, ssl=tls)
            ready = json.loads(await asyncio.wait_for(reader.readline(), 3))
            assert ready["msgType"] == "TLS_READY"
            try:
                checked = int(datetime.now(UTC).timestamp() * 1000)
                frame = {
                    "msgType": "HEARTBEAT",
                    "deviceId": DEVICE,
                    "bootId": BOOT,
                    "processObserverId": OBSERVER,
                    "disposition": {
                        "operationCapabilities": {
                            "socTlsChannel": True,
                            "recoveryPending": False,
                            "endpointRecoveryPending": False,
                            "network": {
                                "dualStack": True,
                                "checkedAtMs": checked,
                                "state": "released",
                            },
                            "endpoint": {
                                "checkedAtMs": checked,
                                "nativePidfd": True,
                                "inboxQuarantine": True,
                                "stagingProofV1": True,
                                "inboxRestore": True,
                                "evidenceStaging": True,
                                "evidenceInbox": True,
                                "evidenceRead": True,
                                "evidenceReclaim": True,
                            },
                        }
                    },
                }
                writer.write(signed({**frame, **(heartbeat or {})}) + b"\n")
                await writer.drain()
                yield reader, writer
            finally:
                writer.close()
                await writer.wait_closed()
        finally:
            await server.stop()


def _receipt(command_id, *, legacy=False):
    params = (
        {key: KILL_PARAMS[key] for key in ("pid", "startTicks", "exePath")}
        if legacy
        else KILL_PARAMS
    )
    evidence = {key: params[key] for key in ("pid", "startTicks", "execGen") if key in params}
    operation = {
        "op": "KILL_NATIVE_PROCESS",
        "params": params,
    }
    return {
        "msgType": "COMMAND_RECEIPT",
        "deviceId": DEVICE,
        "commandId": command_id,
        "deliveryId": hashlib.sha256(f"receipt-{command_id}".encode()).hexdigest(),
        "timestampMs": 1780000000000,
        "allSucceeded": True,
        "results": [
            {
                "op": "KILL_NATIVE_PROCESS",
                "success": True,
                "readbackVerified": True,
                "killVerified": True,
                "rollbackSupported": False,
                "targetDigest": hashlib.sha256(canonical_json(operation).encode()).hexdigest(),
                "evidence": evidence,
            }
        ],
    }


async def _snapshot(db, key):
    async with db() as session:
        outbox = await session.get(orm.DispositionOutbox, key)
        action = await session.get(orm.Action, outbox.action_id)
        job = await session.get(orm.ActionExecutionJob, action.execution_job_id)
        return outbox, action, job


@pytest.mark.asyncio
async def test_worker_gateway_restart_late_kill_and_replay(dispatch_db, certificates, monkeypatch):
    db = dispatch_db
    unrelated_process = OhosProbeSessionManager()
    worker = _service(db, unrelated_process)
    command = await _approved(db, "restart")
    async with db() as session, session.begin():
        row = await session.get(orm.Action, command.action_id)
        row.status = "pending"
        row.writeback_required = True
        row.writeback_readiness = "ready"
        row.updated_at = datetime.now(UTC)
        row.disposition_source_ref = command.source_locator.model_dump(mode="json")
        await session.delete(await session.get(orm.ApprovalRecordORM, f"human-{row.action_id}"))
        action = action_from_orm(row)
    approval = ApprovalEngine(db, capability_manifest=CapabilityManifest(provider_name="ohos_probe"))
    decision = await approval.evaluate(action, None, 1, advance_plan=False)
    assert decision.rule_applied == "probe_manual_only"
    outcome = await approval.approve(
        action.action_id, Principal(subject="approver", tenant_id="ohos"),
        comment="确认原生进程代次", decision_id="review-native",
    )
    assert outcome.persisted_status.value == "approved"
    async with db() as session, session.begin():
        # 复用该夹具中由动作执行服务产生的 job/outbox。
        row = await session.get(orm.Action, command.action_id)
        row.status = "executing"
        await _pin_fixture(session, row)
    assert await worker.process_ready_outboxes() == 1
    assert unrelated_process.list_sessions() == []
    initial, _, _ = await _snapshot(db, "restart")
    assert initial.probe_dispatch_state == "queued" and initial.probe_command_id
    assert initial.probe_claimed_at is None

    async with _gateway(db, certificates) as (reader, writer):
        sent = json.loads(await asyncio.wait_for(reader.readline(), 4))
        assert sent["commandId"] == initial.probe_command_id and sent["mac"]
        assert sent["operations"][0]["op"] == "KILL_NATIVE_PROCESS"
        claimed, _, _ = await _snapshot(db, "restart")
        assert claimed.probe_dispatch_state == "in_flight" and claimed.probe_claimed_at
        assert "mac" not in claimed.probe_command_body

    # 网关停止并等到该领取超时。新网关既没有会话文件也没有在途命令缓存。
    async with db() as session, session.begin():
        row = await session.get(orm.DispositionOutbox, "restart")
        row.probe_claimed_at = datetime.now(UTC) - timedelta(minutes=1)

    message = _receipt(initial.probe_command_id)
    async with _gateway(db, certificates, _DropAck) as (reader, writer):
        for _ in range(80):
            outbox, action, job = await _snapshot(db, "restart")
            if outbox.probe_dispatch_state == "unknown":
                break
            await asyncio.sleep(0.02)
        assert action.status == job.status == outbox.latest_writeback_status == "unknown"
        assert not action.executed_at
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(reader.readline(), 1.15)
        assert await worker.process_ready_outboxes() == 0
        writer.write(signed(dict(message)) + b"\n")
        await writer.drain()
        assert await asyncio.wait_for(reader.readline(), 3) == b""

    raw = signed(dict(message)) + b"\n"
    spool = (
        json.dumps(
            {
                "msgType": "SPOOL_REPLAY",
                "codec": "zlib",
                "data": base64.b64encode(zlib.compress(raw)).decode(),
            }
        ).encode()
        + b"\n"
    )
    async with _gateway(db, certificates) as (reader, writer):
        for frame in (spool, spool):
            writer.write(frame)
            await writer.drain()
            ack = json.loads(await asyncio.wait_for(reader.readline(), 3))
            assert ack == {
                "msgType": "UPLINK_ACK",
                "deliveryId": message["deliveryId"],
                "status": "committed",
            }
    outbox, action, job = await _snapshot(db, "restart")
    assert outbox.probe_dispatch_state == "settled"
    assert outbox.latest_writeback_status == "confirmed"
    assert action.status == job.status == "success"
    assert outbox.probe_command_id == initial.probe_command_id
    async with db() as session:
        uplink = (await session.scalars(select(orm.ProbeUplinkReceipt))).one()
        assert not uplink.receipt["orphan"] and uplink.receipt["verified"]
        evidence = uplink.receipt["results"][0]
        assert evidence["rollbackSupported"] is False and evidence["evidence"]["pid"] == 321
        rows = (
            await session.scalars(
                select(orm.DispositionReceipt).order_by(orm.DispositionReceipt.sequence)
            )
        ).all()
        assert [row.status for row in rows] == ["accepted", "unknown", "confirmed"]
    assert not OhosProbeDispositionAdapter(session_manager=unrelated_process).allows_safe_retry()
    assert command.action_id == action.action_id
    monkeypatch.setattr("app.adapters.ohos_probe.adapter.get_session_factory", lambda: db)
    lookup = OhosProbeDispositionAdapter(session_manager=unrelated_process)
    found = await lookup.lookup_submission(command.idempotency_key, command.source_locator)
    assert found.status.value == "confirmed" and found.provider_job_id == initial.probe_command_id


@pytest.mark.asyncio
async def test_gateway_refuses_revoked_approval(dispatch_db, certificates):
    db = dispatch_db
    await _approved(db, "revoked")
    worker = _service(db, OhosProbeSessionManager())
    assert await worker.process_ready_outboxes() == 1
    async with db() as session, session.begin():
        row = await session.get(orm.Action, "action-revoked")
        row.superseded_by_revision = 2
        row.status = "superseded"
    async with _gateway(db, certificates) as (reader, _):
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(reader.readline(), 1.45)
    outbox, action, _ = await _snapshot(db, "revoked")
    assert outbox.probe_dispatch_state == "settled" and outbox.probe_claimed_at is None
    assert outbox.last_error_code == "probe_approval_revoked"
    assert action.status == "superseded"


@pytest.mark.asyncio
async def test_gateway_withholds_isolation_and_unapproved_kill_before_tls(
    dispatch_db, certificates
):
    db = dispatch_db
    await _approved(db, "no-dual-stack", op="ISOLATE_HOST")
    await _approved(db, "no-human")
    async with db() as session, session.begin():
        isolation = await session.get(orm.Action, "action-no-dual-stack")
        isolation.parameters = {}
        await _freeze_approval(session, isolation.action_id)
        approval = await session.get(orm.ApprovalRecordORM, "human-action-no-human")
        await session.delete(approval)
    assert await _service(db, OhosProbeSessionManager()).process_ready_outboxes() == 2
    now = int(datetime.now(UTC).timestamp() * 1000)
    async with _gateway(
        db,
        certificates,
        heartbeat={
            "disposition": {
                "operationCapabilities": {
                    "socTlsChannel": True,
                    "recoveryPending": False,
                    "network": {"dualStack": False, "state": "unverified", "checkedAtMs": now},
                }
            }
        },
    ) as (reader, _):
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(reader.readline(), 1.3)
    for key, reason in (
        ("no-dual-stack", "probe_dual_stack_unavailable"),
        ("no-human", "probe_approval_revoked"),
    ):
        outbox, _, _ = await _snapshot(db, key)
        assert outbox.last_error_code == reason
        assert outbox.probe_claimed_at is None


@pytest.mark.asyncio
async def test_migration_recovers_old_receipt_command_link(dispatch_db):
    db = dispatch_db
    await _approved(db, "old")
    async with db() as session, session.begin():
        outbox = await session.get(orm.DispositionOutbox, "old")
        outbox.latest_writeback_status = "accepted"
        outbox.delivery_status = "delivered"
        session.add(
            orm.DispositionReceipt(
                writeback_id=outbox.writeback_id,
                sequence=1,
                disposition_id=outbox.disposition_id,
                action_id=outbox.action_id,
                source_record_id=outbox.source_record_id,
                status="accepted",
                provider_record_id="cmd-legacy",
                provider_code="accepted",
                raw_result={
                    "device_id": DEVICE,
                    "command": {
                        "msgType": "COMMAND",
                        "commandId": "cmd-legacy",
                        "mac": "old-signature",
                        "operations": [
                            {
                                "op": "KILL_NATIVE_PROCESS",
                                "params": {
                                    "pid": 321,
                                    "startTicks": 987,
                                    "exePath": "/data/local/tmp/demo",
                                },
                            }
                        ],
                    },
                },
            )
        )
    migration = importlib.import_module("migrations.versions.0043_probe_dispatch_outbox")

    def migrate(connection):
        with Operations.context(MigrationContext.configure(connection)):
            migration.downgrade()
            migration.upgrade()

    async with db.kw["bind"].begin() as conn:
        await conn.run_sync(migrate)
    outbox, _, _ = await _snapshot(db, "old")
    assert outbox.probe_dispatch_state == "in_flight" and outbox.probe_command_id == "cmd-legacy"
    assert "mac" not in outbox.probe_command_body
    dispatch = ProbeCommandDispatcher(_service(db, OhosProbeSessionManager()))
    assert (await dispatch.receive(_receipt("cmd-legacy", legacy=True)))["verified"]


@pytest.mark.asyncio
async def test_uncommitted_gateway_claim_does_not_write_tls(dispatch_db, certificates):
    db = dispatch_db
    await _approved(db, "commit-failure")
    assert await _service(db, OhosProbeSessionManager()).process_ready_outboxes() == 1
    async with db() as session, session.begin():
        await session.execute(
            text("""
            CREATE FUNCTION reject_claim() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN RAISE EXCEPTION 'fixture commit failure'; END;
            $$
        """)
        )
        await session.execute(
            text("""
            CREATE CONSTRAINT TRIGGER fail_claim
            AFTER UPDATE ON disposition_outbox DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW WHEN (NEW.probe_dispatch_state = 'in_flight')
            EXECUTE FUNCTION reject_claim()
        """)
        )
    async with _gateway(db, certificates) as (reader, _):
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(reader.readline(), 1.5)
    pending, _, _ = await _snapshot(db, "commit-failure")
    assert pending.probe_dispatch_state == "queued" and pending.probe_claimed_at is None

    async with db() as session, session.begin():
        await session.execute(text("DROP TRIGGER fail_claim ON disposition_outbox"))
    async with _gateway(db, certificates) as (reader, _):
        command = json.loads(await asyncio.wait_for(reader.readline(), 3))
        assert command["commandId"] == pending.probe_command_id


@pytest.mark.asyncio
@pytest.mark.parametrize("operation", ["GET_HOST_ISOLATION", "COLLECT_EVIDENCE", "QUARANTINE_FILE"])
async def test_record_only_operations_leave_incident_open(dispatch_db, certificates, operation):
    db = dispatch_db
    await _approved(db, "record-only", op=operation)
    digest = hashlib.sha256(b"fixture").hexdigest()
    async with db() as session, session.begin():
        action = await session.get(orm.Action, "action-record-only")
        action.parameters = {
            "GET_HOST_ISOLATION": {},
            "COLLECT_EVIDENCE": {"kind": "processes"},
            "QUARANTINE_FILE": {
                "path": "/data/service/el1/public/edr_probe_response/inbox/safe-fixture",
                "stagingId": hashlib.sha256(
                    f"edr-inbox-v1:{'d'*64}:safe-fixture:{digest}:42:123".encode()
                ).hexdigest(),
                "sha256": digest,
            },
        }[operation]
        await _freeze_approval(session, action.action_id)
    assert await _service(db, OhosProbeSessionManager()).process_ready_outboxes() == 1
    async with _gateway(db, certificates) as (reader, writer):
        command = json.loads(await asyncio.wait_for(reader.readline(), 4))
        cmd_id = command["commandId"]
        expected = command["operations"][0]
        assert expected["op"] == operation
        artifact = hashlib.sha256(cmd_id.encode()).hexdigest()
        step = {
            "op": operation,
            "success": True,
            "readbackVerified": True,
            "targetDigest": hashlib.sha256(canonical_json(expected).encode()).hexdigest(),
        }
        if operation == "COLLECT_EVIDENCE":
            step["evidence"] = {
                "artifactId": artifact,
                "kind": "processes",
                "sha256": digest,
                "bytes": 7,
                "partial": False,
            }
        elif operation == "QUARANTINE_FILE":
            step["evidence"] = {
                "quarantineId": artifact,
                "sha256": digest,
                "scope": "inbox_staged",
                "targetLeaf": "safe-fixture",
                "sourceTag": "d" * 64,
                "copyDev": "42",
                "stagingId": expected["params"]["stagingId"],
                "copyIno": "123",
                "originalObjectVerified": False,
            }
        frame = {**_receipt(cmd_id), "results": [step]}
        writer.write(signed(frame) + b"\n")
        await writer.drain()
        assert json.loads(await asyncio.wait_for(reader.readline(), 3))["status"] == "committed"
    outbox, action, _ = await _snapshot(db, "record-only")
    assert outbox.latest_writeback_status == "confirmed" and action.status == "success"
    async with db() as session:
        event = await session.get(orm.SecurityEvent, "event-record-only")
        assert event.status == "executing" and event.closed_at is None
    from app.api.v1 import connectors
    from app.adapters.ohos_probe import server as transport

    manager = OhosProbeSessionManager()
    with patch.object(connectors, "get_session_factory", lambda:db), patch.object(
            transport, "get_ohos_probe_session_manager", lambda:manager):
        principal = Principal(subject="approver", tenant_id="ohos", roles=["approver"])
        result = await connectors.probe_verification(DEVICE, principal, command_id=cmd_id)
        assert result["execution_verified"] and not result["current_effect_verified"]
        assert result["event_status"] == "executing"
        async with db() as session, session.begin():
            (await session.get(orm.SecurityEvent, "event-record-only")).status = "closed"
        result = await connectors.probe_verification(DEVICE, principal, command_id=cmd_id)
        assert result["event_status"] == "closed"
        assert not result["current_effect_verified"]



@pytest.mark.asyncio
@pytest.mark.parametrize("scenario", [
    "normal", "reboot", "reverse", "round_trip", "regrant", "other_cycle", "offline", "missing",
    "post_approve", "delivery",
])
async def test_manual_draft_approval_outbox_tls(dispatch_db, certificates, monkeypatch, scenario):
    """从仅有来源和事件的库开始，真实创建审批及任务，经过 TLS 测试接收端。"""
    from app.api.v1 import actions, deps, schemas
    from app.core.guardrails import OutboundDispositionGuard
    from app.adapters.ohos_probe import server as transport
    from test_ohos_probe_operation_catalog import _device

    db = dispatch_db
    ref = dict(source_product="ohos_edr_probe", source_tenant_id="ohos",
               connector_id=DEVICE, source_kind="alert", source_object_id="source-demo")
    async with db() as session, session.begin():
        session.add(
            orm.SourceConnector(
                connector_id=DEVICE, source_product="ohos_edr_probe", display_name="测试"
            )
        )
        await session.flush()
        session.add(orm.SourceObject(source_record_id="source", **ref))
        await session.flush()
        session.add(
            orm.SecurityEvent(
                event_id="event",
                event_type="A1_PROCESS",
                title="测试",
                status="new",
                current_primary_source_record_id="source",
                creation_source_ref=ref,
                raw_alert_snapshot={
                    "normalized": {
                        "probe_policy_evidence": {
                            "attribution": "direct_process",
                            "independent_process": True,
                            "kernel_saw_exec": True,
                            "proc_snapshot_matched": True,
                            "exe_identity_matched": True,
                            "process": {**KILL_PARAMS, "uid": 2000},
                        }
                    }
                },
            )
        )
    device = _device()
    device.device_id = DEVICE
    device.process_observer_id = OBSERVER
    device.disposition_json["operationCapabilities"]["endpoint"].update(
        inboxQuarantine=True, inboxRestore=True, stagingProofV1=True, evidenceStaging=True,
        evidenceInbox=True, evidenceRead=True, evidenceReclaim=True)
    mgr = OhosProbeSessionManager(state_path="")
    monkeypatch.setattr(mgr,"get_session",lambda _:device)
    monkeypatch.setattr(transport,"get_ohos_probe_session_manager",lambda:mgr)
    monkeypatch.setattr("app.db.session.get_session_factory",lambda:db)
    sync = _service(db, OhosProbeSessionManager(state_path=""))
    sync._guard = OutboundDispositionGuard()
    monkeypatch.setattr(deps,"get_disposition_sync",AsyncMock(return_value=sync))
    engine = ApprovalEngine(db)
    principal = Principal(subject="approver",tenant_id="ohos",roles=["approver"])
    if scenario == "delivery":
        await _delivery_approval(db, certificates, engine, sync, principal)
        return
    path = "/data/service/el1/public/edr_probe_response/inbox/test"
    staged = {"path":path,"sha256":"a"*64,"stagingId":"c"*64}
    cases = [
        ("ISOLATE_HOST","host",DEVICE,{}), ("GET_HOST_ISOLATION","host",DEVICE,{}),
        ("RELEASE_HOST_ISOLATION","host",DEVICE,{}),
        ("COLLECT_EVIDENCE","host",DEVICE,{"kind":"processes"}),
        ("QUARANTINE_FILE","file",path,staged),
        ("RESTORE_QUARANTINED_FILE","file",path,{**staged,"quarantineId":"b"*64}),
        ("KILL_NATIVE_PROCESS","process","321",KILL_PARAMS),
    ]
    for op,kind,target,params in (cases if scenario == "normal" else cases[:1]):
        request = schemas.ActionDraftRequest(device_id=DEVICE,operation_code=op,target_type=kind,
            target=target,parameters=params,request_id="manual-"+op)
        if op == "RELEASE_HOST_ISOLATION":
            from app.core.errors import ShadowTraceError

            # 状态已解除时禁止再次送审，确认隔离后仍须能正常预览和申请。
            with pytest.raises(ShadowTraceError) as blocked:
                await actions.create_action_draft("event", request, principal, engine)
            assert blocked.value.status_code == 409 and blocked.value.details["reason"] == "no_capability"
            device.disposition_json["operationCapabilities"]["network"]["state"] = "isolated"
        preview = await actions.create_action_draft("event",request,principal,engine)
        assert preview.preview.parameters == params
        async with db() as session:
            assert await session.get(orm.Action,preview.action_id) is None
        request = request.model_copy(update={"preview_only":False,"preview_hash":preview.preview.preview_hash})
        created = await actions.create_action_draft("event",request,principal,engine)
        assert not created.idempotent
        assert (await actions.create_action_draft("event",request,principal,engine)).idempotent
        if scenario == "normal" and op != "KILL_NATIVE_PROCESS":
            await engine.reject(created.action_id,principal,comment="测试拒绝",decision_id="reject-"+op)
        if op == "RELEASE_HOST_ISOLATION":
            device.disposition_json["operationCapabilities"]["network"]["state"] = "released"
    async with db() as session:
        assert await session.scalar(select(orm.DispositionOutbox)) is None
    decision = dict(comment="测试确认",decision_id="confirm-manual")
    from pathlib import Path
    from app.core.errors import ApprovalDecisionConflictError
    if scenario == "reboot":
        device.boot_id = "77777777-2222-3333-4444-555555555555"
    if scenario == "reverse":
        device.disposition_json["operationCapabilities"]["network"]["state"] = "isolated"
    if scenario == "regrant":
        grants = Path(os.environ["OHOS_PROBE_ACCESS_POLICY"])
        original = grants.read_text()
        grants.write_text(original.replace('"respond": [', '"respond": [ '))
        grants.write_text(original)
        os.utime(grants, ns=(grants.stat().st_atime_ns, grants.stat().st_mtime_ns+2000000))
    if scenario == "round_trip":
        from app.adapters.ohos_probe.approval_scope import advance_target

        async with db() as session, session.begin():
            await advance_target(session, DEVICE, "ISOLATE_HOST")
            await advance_target(session, DEVICE, "RELEASE_HOST_ISOLATION")
    if scenario in {"reboot", "reverse", "regrant", "round_trip"}:
        with pytest.raises(ApprovalDecisionConflictError):
            await engine.approve(created.action_id,principal,**decision)
        async with db() as session:
            assert await session.scalar(select(orm.DispositionOutbox)) is None
            assert await session.scalar(select(orm.ActionExecutionJob)) is None
            assert (await session.scalar(select(orm.ApprovalRecordORM))).decided_at is None
        return
    if scenario == "normal":
        from app.api.v1 import events
        from app.models.enums import ActionStatus
        monkeypatch.setattr(deps, "_get_session_factory", lambda:db)
        monkeypatch.setattr(events, "_get_session_factory", lambda:db)
        page = await events.get_actions("event", principal, status=ActionStatus.WAITING_APPROVAL,
                                        event_service=SimpleNamespace(get_event=AsyncMock(return_value=True)))
        current, = page.items
        assert current.action_id == created.action_id and current.approval_id
        for stale in (None, "old-id"):
            with pytest.raises(ApprovalDecisionConflictError):
                await actions.approve_action(created.action_id, schemas.ActionApproveRequest(
                    **decision, approval_id=stale), principal, engine)
        decision["expected_approval_id"] = current.approval_id
    result = await engine.approve(created.action_id,principal,**decision)
    assert result.persisted_status.value == "approved"
    await engine.approve(created.action_id,principal,**decision)
    from app.services.probe_delivery_health import waiting

    async with db() as session:
        ready = await waiting(session, get_settings(), "event", DEVICE, "ohos")
        assert len(ready) == 1 and ready[0]["action_id"] == created.action_id
        assert ready[0]["status"] == "awaiting_schedule"
    assert await sync.process_ready_outboxes() == 1
    async with db() as session:
        row = (await session.scalars(select(orm.DispositionOutbox))).one()
        assert row.probe_dispatch_state == "queued"
        assert not await waiting(session, get_settings(), "event", DEVICE, "ohos")
        assert (await session.scalars(select(orm.ActionExecutionJob))).one().action_id == created.action_id
    if scenario != "normal":
        async with db() as session, session.begin():
            rec = await session.scalar(select(orm.ApprovalRecordORM))
            freeze = rec.detail["approval_freeze"]
            assert rec.detail["manual_draft"]["target_state_version"] == freeze["target_state_version"]
            assert row.probe_command_body["approval"]["approvalId"] == rec.approval_id
            if scenario == "other_cycle":
                # 更高轮次即使时间更早、操作者仍有权，也不能接管旧 outbox。
                session.add(orm.ApprovalRecordORM(
                    approval_id="cycle2", action_id=created.action_id, event_id="event",
                    plan_revision=1, approval_cycle=2, operator="approver", required_level="l3",
                    decision="require_approval", decided_at=rec.decided_at - timedelta(minutes=1),
                    detail={**rec.detail, "approval_freeze":{**freeze, "approval_id":"cycle2"}}))
            elif scenario == "offline":
                rec.detail = {**rec.detail, "approval_freeze":{**freeze, "business_expires_at_ms":1}}
                await _pin_fixture(session, await session.get(orm.Action, created.action_id))
            elif scenario == "missing":
                rec.detail = {**rec.detail, "approval_freeze":{}}
            else:
                device.disposition_json["operationCapabilities"]["network"]["state"] = "isolated"
        if scenario == "other_cycle":
            with pytest.raises(ApprovalDecisionConflictError):
                await engine.approve(created.action_id, principal, **decision)
        writer = SimpleNamespace(write=lambda _:pytest.fail("不得发包"))
        if scenario != "offline":
            monkeypatch.setattr(mgr, "writable_device_ids", lambda:[DEVICE])
            monkeypatch.setattr(mgr, "writable_connection", lambda _:writer)
        await ProbeCommandDispatcher(sync).tick(mgr, 30)
        blocked, failed, job = await _snapshot(db, row.outbox_id)
        assert blocked.probe_claimed_at is None and blocked.probe_dispatch_state == "settled"
        assert blocked.last_error_code == {"post_approve":"target_state_changed",
            "offline":"approval_business_expired"}.get(scenario, "probe_approval_revoked")
        assert failed.status == job.status == "failed"
        return
    async with _gateway(db, certificates) as (reader, writer):
        sent = json.loads(await asyncio.wait_for(reader.readline(),4))
        assert sent["commandId"] == row.probe_command_id
        assert sent["operations"] == [{"op":op,"params":params}]
        raw = signed(_receipt(row.probe_command_id)) + b"\n"
        for _ in range(2):
            writer.write(raw)
            await writer.drain()
            assert json.loads(await asyncio.wait_for(reader.readline(),3))["status"] == "committed"
    _, action, job = await _snapshot(db,row.outbox_id)
    assert action.status == job.status == "success"


def test_ioc_file_reopen_and_concurrent_writers(tmp_path):
    from app.adapters.ohos_probe.command import ProbeCommandValidationError

    path = str(tmp_path / "sessions.json")
    first = OhosProbeSessionManager(state_path=path)
    first.record_ioc_sent("d", {"version": "v1", "ipBlacklist": {"192.0.2.1": "A"}})
    assert first.confirm_ioc_sent("d", "other") == "drifted"
    assert first.confirm_ioc_sent("d", "v1") == "confirmed"
    other = OhosProbeSessionManager(state_path=path)
    assert other.device_ioc_baseline("d")["state"] == "confirmed"
    first.remember_device_ioc_state("d", {"version": "v2"})
    stale = OhosProbeSessionManager(state_path=path)
    other.remember_device_ioc_state("other", {"version": "v3"})
    first.remember_device_ioc_state("d", {"version": "v4"})
    with pytest.raises(ProbeCommandValidationError, match="ioc_revision_conflict"):
        stale.remember_device_ioc_state("d", {"version": "stale"})
    reload = OhosProbeSessionManager(state_path=path)
    assert reload.device_ioc_state("d") == {"version": "v4"}
    assert reload.device_ioc_state("other") == {"version": "v3"}
    assert reload.device_ioc_baseline("d")["confirmed_version"] == "v1"


@pytest.mark.asyncio
async def test_maintenance_survives_revision_conflict_and_shutdown(tmp_path, certificates, caplog):
    import fcntl

    from app.adapters.ohos_probe import server as transport

    path = str(tmp_path / "sessions.json")
    manager = OhosProbeSessionManager(state_path=path)
    other = OhosProbeSessionManager(state_path=path)

    def defer_stale_change(version):
        other.remember_device_ioc_state(DEVICE, {"version": version})
        with open(path + ".lock", "a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            manager.remember_device_ioc_state(DEVICE, {"version": "stale"})
        assert manager._state_dirty

    defer_stale_change("v1")
    listener = OhosProbeTCPServer(port=0, session_manager=manager, tls_config=config(certificates, "tls"))
    listener._maintenance_interval_s = 0.001
    advanced = asyncio.Event()
    cursors = []

    async def sweep(*, cursor, **kwargs):
        cursors.append(cursor)
        if len(cursors) == 2:
            raise OSError("transient sweep failure")
        if len(cursors) == 3:
            advanced.set()
        return {"next_cursor": ("a", "b")}

    with patch.object(transport, "sweep_retention", sweep), patch.object(
        manager, "expire_commands", side_effect=[RuntimeError("timeout"), [], []]
    ) as expire, patch.object(manager, "reclaim_evidence", side_effect=[OSError("ledger"), None, None]) as reclaim:
        await listener.start()
        try:
            await asyncio.wait_for(advanced.wait(), 2)
            assert listener.is_running and expire.await_count >= 3 and reclaim.await_count >= 3
            assert cursors[:3] == [None, ("a", "b"), ("a", "b")]
            assert "ioc_revision_conflict" in caplog.text
            assert manager.device_ioc_state(DEVICE) == {"version": "v1"}
            defer_stale_change("v2")
        finally:
            await asyncio.wait_for(listener.stop(), 2)
    assert not listener.is_running and listener._timeout_task is None
    assert manager.device_ioc_state(DEVICE) == {"version": "v2"}
    assert OhosProbeSessionManager(state_path=path).device_ioc_state(DEVICE) == {"version": "v2"}
    defer_stale_change("v3")
    manager._last_persist_ms = 0
    await manager.register_connection(DEVICE, None, conn_token="disconnected", peer_address=None)
    await manager.release_connection("disconnected")
    assert manager.device_ioc_state(DEVICE) == {"version": "v3"}
    assert not manager.get_session(DEVICE).connected


@pytest.mark.asyncio
async def test_dispatch_and_catalog_errors_are_independent():
    manager = OhosProbeSessionManager()
    listener = OhosProbeTCPServer(session_manager=manager)
    install_probe_hooks(listener)
    dispatcher = AsyncMock()
    dispatcher.tick.side_effect = [OSError("outbox"), None, None]
    dispatcher.recover_catalog.side_effect = [None, OSError("catalog"), None]
    with patch("app.api.v1.deps.get_disposition_sync", AsyncMock()), patch(
        "app.adapters.ohos_probe.runtime.ProbeCommandDispatcher", return_value=dispatcher
    ):
        for _ in range(3):
            await listener.on_dispatch_tick(manager, 30)
    assert dispatcher.tick.await_count == dispatcher.recover_catalog.await_count == 3


async def _queue_ioc(db, key, ip, version, *, full=False, parameters=None):
    command = await _approved(db, key, "UPDATE_IOC_RULES")
    async with db() as session, session.begin():
        row = await session.get(orm.Action, command.action_id)
        row.status = "pending"
        row.writeback_required = True
        row.writeback_readiness = "ready"
        row.updated_at = datetime.now(UTC)
        row.disposition_source_ref = command.source_locator.model_dump(mode="json")
        row.target_type, row.target = "ip", ip
        row.parameters = {"iocUpdate": {"op": "add", "version": version, "ipBlacklist": {ip: key}}}
        if parameters is not None:
            row.parameters = parameters
        if full:
            from app.adapters.ohos_probe.command import IOC_UPDATE_CATEGORY_KEYS, empty_ioc_category

            row.parameters = {
                "iocUpdate": {
                    **{name: empty_ioc_category(name) for name in IOC_UPDATE_CATEGORY_KEYS},
                    "version": version,
                    "op": "replace",
                    "ipBlacklist": {ip: key},
                }
            }
        outbox = await session.get(orm.DispositionOutbox, key)
        payload = command.model_dump(mode="json")
        payload["operation_params"]["canonical_target"] = "ip:" + ip
        outbox.command_payload = payload
        action = action_from_orm(row)
    from app.adapters.ohos_probe.adapter import probe_capability_manifest

    engine = ApprovalEngine(db, capability_manifest=probe_capability_manifest())
    decision = await engine.evaluate(action, None, 1, advance_plan=False)
    assert decision.decision.value == "require_approval", decision
    outcome = await engine.approve(
        action.action_id,
        Principal(subject="approver", tenant_id="ohos"),
        comment="确认规则增量",
        decision_id="approve-" + key,
    )
    assert outcome.persisted_status.value == "approved"
    async with db() as session, session.begin():
        row = await session.get(orm.Action, command.action_id)
        row.status = "executing"
        await _pin_fixture(session, row)
    assert await _service(db, OhosProbeSessionManager()).process_ready_outboxes() == 1
    assert (await _snapshot(db, key))[0].probe_dispatch_state == "queued"


async def _ioc_state(db):
    from app.adapters.ohos_probe.ioc_state import IOC_KIND

    async with db() as session:
        return (await session.get(orm.ProbeObservation, (DEVICE, IOC_KIND))).state


def _ioc_receipt(frame, version, suffix=""):
    command = frame["commandId"]
    target = {"op": "UPDATE_IOC_RULES", "params": frame["iocUpdate"]}
    return {
        "msgType": "COMMAND_RECEIPT",
        "deviceId": DEVICE,
        "commandId": command,
        "deliveryId": hashlib.sha256((command + suffix).encode()).hexdigest(),
        "timestampMs": int(datetime.now(UTC).timestamp() * 1000),
        "allSucceeded": True,
        "results": [
            {
                "op": target["op"],
                "success": True,
                "readbackVerified": True,
                "targetDigest": hashlib.sha256(canonical_json(target).encode()).hexdigest(),
                "evidence": {"iocVersion": version},
            }
        ],
    }


async def _ioc_ack(reader, writer, receipt):
    writer.write(signed(dict(receipt)) + b"\n")
    await writer.drain()
    ack = json.loads(await asyncio.wait_for(reader.readline(), 4))
    assert ack["deliveryId"] == receipt["deliveryId"] and ack["status"] == "committed"


@pytest.mark.asyncio
async def test_ioc_candidate_supplement_and_rollback(dispatch_db, certificates):
    from app.adapters.ohos_probe import server as transport
    from app.agents.response_agent import expand_rule_candidates
    from app.agents.rules.default_response_rules import ResponseRuleAction
    from app.api.v1 import connectors
    from app.models.entities import EntitySet, IPEntity
    from app.services.rollback_service import _rollback_parameters

    db = dispatch_db
    principal = Principal(subject="approver", tenant_id="ohos", roles=["approver"])

    async def verification(cid):
        with patch.object(connectors, "get_session_factory", lambda: db), patch.object(
            transport, "get_ohos_probe_session_manager", lambda: OhosProbeSessionManager()
        ):
            return await connectors.probe_verification(DEVICE, principal, command_id=cid)

    await _queue_ioc(db, "base", "192.0.2.1", "v1", parameters={
        "iocUpdate": {"op": "add", "version": "v1", "ipBlacklist": {"192.0.2.1": "A"}},
        "previousIocUpdate": {"version": "untrusted", "ipBlacklist": {}},
    })
    async with _gateway(db, certificates, heartbeat={"iocVersion": "builtin-2026.11"}) as (r, w):
        base = json.loads(await asyncio.wait_for(r.readline(), 4))
        await _ioc_ack(r, w, _ioc_receipt(base, "v1"))
    assert _rollback_parameters((await _snapshot(db, "base"))[1]) is None

    ip = "192.0.2.2"
    candidate, = expand_rule_candidates(
        [ResponseRuleAction("UPDATE_IOC_RULES")],
        EntitySet(ips=[IPEntity(entity_id="ip:b", address=ip)]),
    )
    await _queue_ioc(db, "increment", ip, None, parameters=candidate.parameters)
    async with _gateway(db, certificates, heartbeat={"iocVersion": "v1"}) as (r, w):
        frame = json.loads(await asyncio.wait_for(r.readline(), 4))
        cid = frame["commandId"]
        version = frame["iocUpdate"]["version"]
        assert version == cid
        assert set(frame["iocUpdate"]["ipBlacklist"]) == {"192.0.2.1", ip}
        await _ioc_ack(r, w, _ioc_receipt(frame, "", "missing"))
        assert not (await verification(cid))["verified"]
        await _ioc_ack(r, w, _ioc_receipt(frame, "wrong", "drift"))
        await _ioc_ack(r, w, _ioc_receipt(frame, version))
    assert (await _ioc_state(db))["confirmed"] == frame["iocUpdate"]
    view = await verification(cid)
    assert view["verified"] and view["event_status"] != "resolved"
    receipt, = view["receipts"]
    assert receipt["results"][0]["evidence"]["iocVersion"] == version
    assert set(receipt["prior_unverified_reasons"]) == {"ioc_readback_missing", "ioc_version_mismatch"}
    _, action, _ = await _snapshot(db, "increment")
    rollback = _rollback_parameters(action)["iocUpdate"]
    assert rollback["op"] == "replace" and rollback["ipBlacklist"] == base["iocUpdate"]["ipBlacklist"]

    # 回滚也走审批和真实下发；同一候选再次加入必须取得新版本。
    await _queue_ioc(db, "restore", ip, None, parameters={"iocUpdate": rollback})
    async with _gateway(db, certificates, heartbeat={"iocVersion": version}) as (r, w):
        restored = json.loads(await asyncio.wait_for(r.readline(), 4))
        assert restored["iocUpdate"]["ipBlacklist"] == base["iocUpdate"]["ipBlacklist"]
        await _ioc_ack(r, w, _ioc_receipt(restored, rollback["version"]))
    assert (await _ioc_state(db))["confirmed"] == restored["iocUpdate"]
    await _queue_ioc(db, "readd", ip, None, parameters=candidate.parameters)
    async with _gateway(db, certificates, heartbeat={"iocVersion": rollback["version"]}) as (r, w):
        repeated = json.loads(await asyncio.wait_for(r.readline(), 4))
        new_version = repeated["iocUpdate"]["version"]
        assert new_version != version and repeated["iocUpdate"]["ipBlacklist"] == frame["iocUpdate"]["ipBlacklist"]
        await _ioc_ack(r, w, _ioc_receipt(repeated, new_version))

    # 真正矛盾的终态不能被补证规则掩盖。
    async with _gateway(db, certificates, heartbeat={"iocVersion": new_version}) as (r, w):
        failed = _ioc_receipt(frame, version, "failed")
        failed["allSucceeded"] = False
        failed["results"][0].update(success=False, readbackVerified=False)
        await _ioc_ack(r, w, failed)
    conflict = await verification(cid)
    assert not conflict["verified"] and conflict["reason"] == "conflicting_receipts"
    assert (await _ioc_state(db))["confirmed"] == repeated["iocUpdate"]


@pytest.mark.asyncio
async def test_ioc_different_target_is_not_a_version_supplement(dispatch_db, certificates):
    # 旧回归把异目标和缺读回放在一个命令中，导致基线确认而回执查询仍显示冲突。
    db = dispatch_db
    await _queue_ioc(db, "first", "192.0.2.1", "v1")
    async with _gateway(db, certificates, heartbeat={"iocVersion": "builtin-2026.11"}) as (reader, writer):
        a = json.loads(await asyncio.wait_for(reader.readline(), 4))
        invalid = _ioc_receipt(a, "v1", "wrong-target")
        invalid["results"][0]["targetDigest"] = "a" * 64
        await _ioc_ack(reader, writer, invalid)
        assert "confirmed" not in await _ioc_state(db)
        await _ioc_ack(reader, writer, _ioc_receipt(a, "", "no-version"))
    async with _gateway(db, certificates, heartbeat={"iocVersion": "v1"}) as (reader, writer):
        await _ioc_ack(reader, writer, _ioc_receipt(a, "v0", "wrong"))
        await _ioc_ack(reader, writer, _ioc_receipt(a, "v1"))
    state = await _ioc_state(db)
    assert not state.get("confirmed") and state["drift"] == "conflicting_receipts"
    outbox, action, job = await _snapshot(db, "first")
    assert outbox.latest_writeback_status == action.status == job.status == "unknown"
    await _queue_ioc(db, "replacement", "192.0.2.2", "v2", full=True)
    async with _gateway(db, certificates, heartbeat={"iocVersion": "v1"}) as (reader, writer):
        replacement = json.loads(await asyncio.wait_for(reader.readline(), 4))
        await _ioc_ack(reader, writer, _ioc_receipt(replacement, "v2"))
    assert (await _ioc_state(db))["confirmed"] == replacement["iocUpdate"]


@pytest.mark.asyncio
async def test_ioc_real_outbox_restart_and_drift(dispatch_db, certificates):
    db = dispatch_db
    await _queue_ioc(db, "first", "192.0.2.1", "v1")
    async with _gateway(db, certificates, heartbeat={"iocVersion": "builtin-2026.11"}) as (
        reader,
        writer,
    ):
        a = json.loads(await asyncio.wait_for(reader.readline(), 4))
        assert list(a["iocUpdate"]["ipBlacklist"]) == ["192.0.2.1"]
        assert (await _ioc_state(db))["command_id"] == a["commandId"]
        missing = _ioc_receipt(a, "", "no-version")
        await _ioc_ack(reader, writer, missing)
        assert "confirmed" not in await _ioc_state(db)
    async with _gateway(db, certificates, heartbeat={"iocVersion": "v1"}) as (reader, writer):
        await _ioc_ack(reader, writer, _ioc_receipt(a, "v0", "wrong"))
        assert (await _ioc_state(db))["drift"] == "v0"
        await _ioc_ack(reader, writer, _ioc_receipt(a, "v1"))
        state = await _ioc_state(db)
        assert state["confirmed"] == a["iocUpdate"] and "sent" not in state and "drift" not in state
    await _queue_ioc(db, "second", "192.0.2.2", "v2")
    async with _gateway(db, certificates, heartbeat={"iocVersion": "v1"}) as (reader, writer):
        b = json.loads(await asyncio.wait_for(reader.readline(), 4))
        assert set(b["iocUpdate"]["ipBlacklist"]) == {"192.0.2.1", "192.0.2.2"}
        rollback = (await _snapshot(db, "second"))[0].probe_command_body["previousIocUpdate"]
        assert rollback["ipBlacklist"] == a["iocUpdate"]["ipBlacklist"]
        await _ioc_ack(reader, writer, _ioc_receipt(a, "v1", "late"))
        assert (await _ioc_state(db))["command_id"] == b["commandId"]
        await _ioc_ack(reader, writer, _ioc_receipt(b, "v2"))
        await _ioc_ack(reader, writer, _ioc_receipt(a, "v1"))
    await _queue_ioc(db, "third", "192.0.2.3", "v3")
    async with _gateway(db, certificates, heartbeat={"iocVersion": "v1"}) as (reader, _):
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(reader.readline(), 1.2)
        assert (await _snapshot(db, "third"))[0].latest_writeback_status == "failed"
    state = await _ioc_state(db)
    assert state["confirmed"] == b["iocUpdate"] and state["drift"] == "v1"


@pytest.mark.asyncio
async def test_ioc_parallel_claim_and_transaction_rollback(dispatch_db, certificates):
    db = dispatch_db
    for key, ip in (("a", "192.0.2.1"), ("b", "192.0.2.2")):
        await _queue_ioc(db, key, ip, key)
    manager = OhosProbeSessionManager()
    writer = AsyncMock()
    writer.write = lambda data: frames.append(json.loads(data))
    frames = []
    heartbeat = {
        "msgType": "HEARTBEAT",
        "deviceId": DEVICE,
        "iocVersion": "builtin-2026.11",
        "bootId": BOOT,
        "disposition": {"operationCapabilities": {"socTlsChannel": True}},
    }
    assert (await manager.handle_message(json.loads(signed(heartbeat))))["status"] == "ok"
    dispatcher = ProbeCommandDispatcher(_service(db, manager))
    with patch.object(manager, "writable_connection", return_value=writer):
        await asyncio.gather(*(dispatcher._send(key, manager) for key in ("a", "b")))
    assert len(frames) == 1, [(await _snapshot(db, key))[0].last_error_code for key in ("a", "b")]
    issued = frames[0]
    winner = issued["iocUpdate"]["version"]
    loser = "b" if winner == "a" else "a"
    assert (await _snapshot(db, loser))[0].last_error_code == "ioc_reapproval_required"
    message = _ioc_receipt(issued, winner)
    with patch.object(dispatcher, "_project", side_effect=RuntimeError("rollback")):
        with pytest.raises(RuntimeError, match="rollback"):
            await dispatcher.receive(message)
    assert "confirmed" not in await _ioc_state(db)
    async with db() as session:
        assert await session.get(orm.ProbeUplinkReceipt, (DEVICE, message["deliveryId"])) is None
    assert (await dispatcher.receive(message))["verified"]
    assert (await _ioc_state(db))["confirmed"] == issued["iocUpdate"]


@pytest.mark.asyncio
async def test_ioc_timeout_only_reapproved_full_can_supersede(dispatch_db, certificates):
    db = dispatch_db
    heartbeat = {"iocVersion": "builtin-2026.11"}
    await _queue_ioc(db, "before", "192.0.2.1", "v1")
    async with _gateway(db, certificates, heartbeat=heartbeat) as (reader, _):
        old = json.loads(await asyncio.wait_for(reader.readline(), 4))
    dispatcher = ProbeCommandDispatcher(_service(db, OhosProbeSessionManager()))
    await dispatcher._timeout("before", datetime.now(UTC) + timedelta(seconds=1))
    assert (await _ioc_state(db))["unknown"]
    await _queue_ioc(db, "incomplete", "192.0.2.2", "v2")
    await _queue_ioc(db, "replace", "192.0.2.3", "v3", full=True)
    async with _gateway(db, certificates, heartbeat=heartbeat) as (reader, writer):
        replacement = json.loads(await asyncio.wait_for(reader.readline(), 4))
        assert replacement["iocUpdate"]["version"] == "v3"
        await _ioc_ack(reader, writer, _ioc_receipt(old, "v1"))
        assert (await _ioc_state(db))["command_id"] == replacement["commandId"]
        await _ioc_ack(reader, writer, _ioc_receipt(replacement, "v3"))
    assert (await _ioc_state(db))["confirmed"] == replacement["iocUpdate"]
    from app.services.rollback_service import _rollback_parameters

    assert _rollback_parameters((await _snapshot(db, "replace"))[1]) is None
    assert (await _snapshot(db, "incomplete"))[0].last_error_code == "ioc_reapproval_required"
    await _queue_ioc(db, "reuse", "192.0.2.4", "v1")
    async with _gateway(db, certificates, heartbeat={"iocVersion": "v3"}) as (reader, _):
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(reader.readline(), 1.3)
    assert (await _snapshot(db, "reuse"))[0].last_error_code == "ioc_version_reused"
    assert (await _ioc_state(db))["confirmed"] == replacement["iocUpdate"]

@pytest.mark.asyncio
async def test_action_id_collision_and_legacy_plan_replay(dispatch_db):
    from app.agents.response_agent import _upsert_action_row, derive_stable_action_id
    from app.agents.verify_agent import VerifyAgent
    from app.models.action import Action
    from app.models.agent_io import ResponsePlan

    await _approved(dispatch_db, "legacy")
    fingerprints = ["synthetic-action-29732", "synthetic-action-130683"]
    ids = [derive_stable_action_id(fp) for fp in fingerprints]
    actions = [
        Action.model_validate({
            "action_id": aid, "event_id": "event-legacy", "plan_revision": 1,
            "action_fingerprint": fp, "action_category": "response",
            "action_name": "fixture", "tool_name": "fixture", "action_level": "l1",
            "execution_owner": "xdr_managed",
        })
        for aid, fp in zip(ids, fingerprints, strict=True)
    ]
    async with dispatch_db() as db, db.begin():
        for action in actions:
            await _upsert_action_row(db, action)
        assert all([await db.get(orm.Action, key) is not None for key in ids])
        old = await db.get(orm.Action, ids[0])
        old.action_id = ids[0][:12]
        old.idempotency_key = "old-key"
    plan = ResponsePlan(plan_id="fixture", actions=actions, generated_by="template")
    async with dispatch_db() as db, db.begin():
        await _upsert_action_row(db, actions[0])
    assert plan.actions[0].action_id == ids[0][:12] and plan.actions[0].idempotency_key == "old-key"
    agent = VerifyAgent(session_factory=dispatch_db)
    kwargs = dict(event_id="event-legacy", source_action=actions[0], verify_tool="fixture")
    verify = await agent._create_verification_action(**kwargs)
    async with dispatch_db() as db, db.begin():
        verification = await db.get(orm.Action, verify.action_id)
        verification.action_id = verify.action_id[:12]
    assert (await agent._create_verification_action(**kwargs)).action_id == verify.action_id[:12]


@pytest.mark.asyncio
async def test_evidence_registration_tls_reclaim_after_restart(dispatch_db, certificates, monkeypatch):
    """真实审批 outbox、TLS、归档、保全、误回执、断线、重试、证明与案件状态。"""
    from app.adapters.ohos_probe import server as transport
    from app.adapters.ohos_probe.evidence_transfer import EVIDENCE_RETENTION_MS
    from app.api.v1 import connectors

    db = dispatch_db
    monkeypatch.setattr(connectors, "get_session_factory", lambda:db)
    monkeypatch.setattr("app.db.session.get_session_factory", lambda:db)
    principal = Principal(subject="approver",tenant_id="ohos",roles=["approver"])
    await _approved(db, "collect", op="COLLECT_EVIDENCE")
    async with db() as session, session.begin():
        action = await session.get(orm.Action, "action-collect")
        action.parameters = {"kind":"processes"}
        await _freeze_approval(session, action.action_id)
    manager = OhosProbeSessionManager()
    monkeypatch.setattr(transport, "get_ohos_probe_session_manager", lambda:manager)
    assert await _service(db,manager).process_ready_outboxes() == 1
    async with _gateway(db, certificates, manager=manager) as (reader, writer):
        command = json.loads(await asyncio.wait_for(reader.readline(), 4))
        cid = command["commandId"]
        aid = hashlib.sha256(cid.encode()).hexdigest()
        digest = hashlib.sha256(b"abc").hexdigest()
        step = dict(op="COLLECT_EVIDENCE", success=True, readbackVerified=True,
                    targetDigest=hashlib.sha256(canonical_json(command["operations"][0]).encode()).hexdigest(),
                    evidence=dict(artifactId=aid, sha256=digest, bytes=3, kind="processes", partial=False))
        receipt = {**_receipt(cid), "results":[step]}
        for _ in range(2):
            await _ioc_ack(reader, writer, receipt)
        ledger = manager.evidence_ledger
        item, = ledger.signed_manifest()["artifacts"]
        assert item["state"] == "registered" and item["commandId"] == cid
        # 升级前未下载的制品能从可信回执补登记，沿用原提交时间。
        from app.adapters.ohos_probe.evidence_transfer import EvidenceLedger
        recovered = EvidenceLedger("key")
        await ProbeCommandDispatcher(_service(db, manager)).recover_catalog(recovered)
        assert recovered.signed_manifest()["artifacts"] == [item]
        # 启动扫描结束后才出现的缺档，即使已有 bytes 也必须重新查首次可信回执。
        legacy = EvidenceLedger("key")
        dispatcher = ProbeCommandDispatcher(_service(db, manager))
        dispatcher._recovery_started += timedelta(days=2)
        await dispatcher.recover_catalog(legacy)
        assert dispatcher._catalog_ready and not legacy.signed_manifest()["artifacts"]
        legacy._endpoint_reclaims[aid] = dict(
            artifact_id=aid, device_id=DEVICE, command_id=cid, sha256=digest, bytes=3,
            status="pending_endpoint_delete", requestedAtMs=item["committedMs"] + EVIDENCE_RETENTION_MS,
        )
        await dispatcher.recover_catalog(legacy)
        assert legacy.missing_reclaims() == [(DEVICE, cid)]
        dispatcher._repair_after = 0
        await dispatcher.recover_catalog(legacy)
        assert not legacy.missing_reclaims()
        assert legacy.signed_manifest()["artifacts"] == [{**item, "state": "pending_endpoint_delete"}]
        assert not ledger.confirm_handoff(aid, principal.subject)
        future = item["committedMs"] + EVIDENCE_RETENTION_MS + 1
        await connectors.set_evidence_legal_hold(DEVICE, aid, principal)
        await manager.reclaim_evidence(future)
        assert not ledger.pending_endpoint_reclaims()
        await connectors.set_evidence_legal_hold(DEVICE, aid, principal, False)
        # 孤儿回执不能触发删除确认。
        ledger.reclaim_expired(future)
        orphan = {**_receipt("orphan"), "results":[{**step, "op":"ROLLBACK_COLLECT_EVIDENCE"}]}
        await _ioc_ack(reader, writer, orphan)
        assert ledger.pending_endpoint_reclaims() and not ledger.deletion_proofs()
        work = asyncio.create_task(manager.reclaim_evidence(future))
        first = json.loads(await asyncio.wait_for(reader.readline(), 3))
        assert first["operations"][0]["op"] == "RECLAIM_EVIDENCE"
        params = first["operations"][0]["params"]
        assert params == dict(deviceId=DEVICE, collectCommandId=cid, artifactId=aid, sha256=digest, bytes=3)
        reply = {**params, "requestId":first["commandId"], "msgType":"EVIDENCE_CHUNK",
                 "readbackVerified":True, "detail":"ARTIFACT_REMOVAL_VERIFIED", "op":"RECLAIM_EVIDENCE", "ok":True}
        writer.write(signed({**reply, "collectCommandId":"wrong"}) + b"\n")
        await writer.drain()
        await work
        assert not ledger.deletion_proofs() and ledger.space_warning()["used_bytes"] == 3
    manager = OhosProbeSessionManager()
    result = await connectors.probe_verification(DEVICE, principal, command_id=cid)
    assert result["event_status"] == "executing" and result["execution_verified"]
    assert not result["current_effect_verified"]
    assert result["receipts"][0]["summary_consistency"] == "partial"
    async with _gateway(db, certificates, manager=manager) as (reader, writer):
        await _ioc_ack(reader, writer, receipt)
        work = asyncio.create_task(manager.reclaim_evidence(future + 61_000))
        retry = json.loads(await asyncio.wait_for(reader.readline(), 4))
        assert retry["commandId"] != first["commandId"] and retry["operations"] == first["operations"]
        writer.write(signed(reply) + b"\n")
        writer.write(signed({**reply,"requestId":retry["commandId"]}) + b"\n")
        await writer.drain()
        await work
        await _ioc_ack(reader, writer, receipt)
    ledger = OhosProbeSessionManager().evidence_ledger
    assert ledger.space_warning()["artifacts"] == 0 and not ledger.pending_endpoint_reclaims()
    proof, = ledger.deletion_proofs()
    assert proof.pop("signature") == ledger._sign(proof)
    assert (proof["device"], proof["command"], proof["requestId"]) == (DEVICE, cid, retry["commandId"])
    result = await connectors.probe_verification(DEVICE, principal, command_id=cid)
    assert result["receipts"][0]["results"][0]["evidence_state"] == "endpoint_removed_verified"


@pytest.mark.asyncio
async def test_missing_head_does_not_starve_same_device(dispatch_db, certificates, tmp_path):
    from app.adapters.ohos_probe.evidence_transfer import EVIDENCE_RETENTION_MS

    manager = OhosProbeSessionManager(state_path=str(tmp_path / "legacy"))
    ledger = manager.evidence_ledger
    missing, valid = "a" * 64, "b" * 64
    old = dict(artifact_id=missing, device_id=DEVICE, command_id="missing", sha256="c" * 64,
               requestedAtMs=1, status="pending_endpoint_delete")
    (tmp_path / "legacy.evidence-ledger").write_text(json.dumps({
        "artifacts": {}, "endpointReclaims": {missing: old},
    }))
    ledger.register(valid, DEVICE, "available", 3, "d" * 64, 1)
    async with _gateway(dispatch_db, certificates, manager=manager) as (reader, writer):
        async with asyncio.timeout(2):
            while not manager.get_session(DEVICE) or not manager.get_session(DEVICE).disposition_json:
                await asyncio.sleep(0.01)
        for i in range(4):
            work = asyncio.create_task(manager.reclaim_evidence(EVIDENCE_RETENTION_MS + 2 + i * 61_000))
            try:
                frame = json.loads(await asyncio.wait_for(reader.readline(), 2))
                params = frame["operations"][0]["params"]
                assert params["artifactId"] == valid
                reply = {**params, "msgType": "EVIDENCE_CHUNK", "requestId": frame["commandId"],
                         "op": "RECLAIM_EVIDENCE", "ok": False}
                writer.write(signed(reply) + b"\n")
                await writer.drain()
            finally:
                await work
    assert ledger.missing_reclaims() == [(DEVICE, "missing")]
    assert ledger.pending_endpoint_reclaims()[0] == old
    assert not ledger.deletion_proofs() and ledger.space_warning()["used_bytes"] == 3


def test_ledger_failure_and_two_writers(tmp_path, monkeypatch):
    from app.adapters.ohos_probe.evidence_transfer import EvidenceLedger, EvidenceTransferError

    path = str(tmp_path/"catalog")
    a, b = (EvidenceLedger("k",state_path=path) for _ in range(2))
    a.register("a"*64, DEVICE, "cmd1", 1, "c"*64, 100)
    assert b.space_warning()["used_bytes"] == 1
    a.set_legal_hold("a"*64, True)
    b.register("b"*64, DEVICE, "cmd2", 2, "e"*64, 100)
    assert a.space_warning()["used_bytes"] == 3 and b.is_held("a"*64)
    with patch("os.replace", side_effect=OSError("disk full")), pytest.raises(EvidenceTransferError):
        a.set_legal_hold("a" * 64, False)
    assert a.is_held("a" * 64) and EvidenceLedger("k", state_path=path).is_held("a" * 64)


async def _delivery_approval(db, certificates, engine, sync, approver):
    """两个独立身份、真实冻结和网关。只在隔离容器内消费本轮实际发出的三条命令。"""
    from pathlib import Path

    from app.api.v1 import actions, schemas
    from app.core.errors import ShadowTraceError

    root = Path(os.environ.get("EDR_PROBE_REPO", Path(__file__).resolve().parents[4]))
    requester = Principal(subject="export-reviewer", tenant_id="ohos", roles=["analyst"])
    runner = await asyncio.create_subprocess_exec(
        "bash",
        str(root / "tools/test_response_directories.sh"),
        "--exchange",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
    )
    try:
        proof = json.loads(await asyncio.wait_for(runner.stdout.readline(), 120))
        assert proof["source"] != proof["copy"]
        path = "/data/service/el1/public/edr_probe_response/inbox/incident.txt"
        staged = dict(path=path, stagingId=proof["stagingId"], sha256=proof["sha256"])
        quarantine_id = None
        for op in ("COLLECT_EVIDENCE", "QUARANTINE_FILE", "RESTORE_QUARANTINED_FILE"):
            params = dict(staged)
            collect = op == "COLLECT_EVIDENCE"
            if collect:
                params["kind"] = "file"
            elif quarantine_id:
                params["quarantineId"] = quarantine_id
            request = schemas.ActionDraftRequest(
                device_id=DEVICE,
                operation_code=op,
                target_type="host" if collect else "file",
                target=DEVICE if collect else path,
                parameters=params,
                request_id="transfer-" + op,
            )
            preview = await actions.create_action_draft("event", request, requester, engine)
            assert preview.preview.parameters == params
            frozen = request.model_copy(
                update={"preview_only": False, "preview_hash": preview.preview.preview_hash}
            )
            changed = frozen.model_copy(update={"parameters": {**params, "stagingId": "0" * 64}})
            with pytest.raises(ShadowTraceError) as denied:
                await actions.create_action_draft("event", changed, requester, engine)
            assert denied.value.details["reason"] == "preview_changed"
            created = await actions.create_action_draft("event", frozen, requester, engine)
            await engine.approve(
                created.action_id, approver, comment="核对独立副本", decision_id="decision-" + op
            )
            assert await sync.process_ready_outboxes() == 1
            async with db() as session:
                outbox = await session.scalar(
                    select(orm.DispositionOutbox).where(
                        orm.DispositionOutbox.action_id == created.action_id
                    )
                )
                assert outbox.probe_dispatch_state == "queued"
            async with _gateway(db, certificates) as (reader, writer):
                packet = await asyncio.wait_for(reader.readline(), 4)
                command = json.loads(packet)
                assert command["commandId"] == outbox.probe_command_id
                assert command["operations"] == [{"op": op, "params": params}]
                runner.stdin.write(packet)
                await runner.stdin.drain()
                reply = json.loads(await asyncio.wait_for(runner.stdout.readline(), 5))
                assert reply["commandId"] == command["commandId"]
                evidence = reply["results"][0]["evidence"]
                assert evidence["copyDev"] + ":" + evidence["copyIno"] == proof["copy"]
                if op == "QUARANTINE_FILE":
                    quarantine_id = evidence["quarantineId"]
                reply["deliveryId"] = hashlib.sha256(reply["commandId"].encode()).hexdigest()
                await _ioc_ack(reader, writer, reply)
                await _ioc_ack(reader, writer, reply)
            _, action, job = await _snapshot(db, outbox.outbox_id)
            assert action.status == job.status == "success"
            async with db() as session:
                assert (await session.get(orm.SecurityEvent, "event")).closed_at is None
        assert await asyncio.wait_for(runner.wait(), 5) == 0
    finally:
        runner.stdin.close()
        await runner.wait()
