import base64
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from importlib import import_module
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import select
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.adapters.ohos_probe import server
from app.adapters.ohos_probe.adapter import _command_body
from app.adapters.ohos_probe.command import (
    ALL_PROBE_TOOL_NAMES,
    ENDPOINT_RESPONSE_OPERATIONS,
    ProbeCommandValidationError,
    build_command_frame,
    build_recovery_operation,
    command_mac,
    device_mac,
    message_mac,
    verify_command_receipt,
)
from app.adapters.ohos_probe.evidence_transfer import CHUNK_BYTES, EvidenceTransferError
from app.adapters.ohos_probe.receipt_view import receipt_view
from app.adapters.ohos_probe.runtime import apply_probe_receipt
from app.api.v1 import connectors
from app.core.auth import Principal
from app.db import models as orm
from app.db.models import ProbeEvidenceDownloadAudit, ProbeUplinkReceipt

DEVICE = "p15-rk3568"
TOKEN = "p15-test-token"
KEY = "p15-device"
PATH = "/data/service/el1/public/edr_probe_response/inbox/incident.txt"
SHA256 = hashlib.sha256(b"abc").hexdigest()
QUARANTINE_ID = hashlib.sha256(b"p15-quarantine").hexdigest()
OPERATIONS = {
    "p15-quarantine": {
        "op": "QUARANTINE_FILE",
        "params": {"path": PATH, "sha256": SHA256, "stagingId": "a" * 64},
    },
    "p15-restore": {
        "op": "RESTORE_QUARANTINED_FILE",
        "params": {
            "path": PATH,
            "sha256": SHA256,
            "quarantineId": QUARANTINE_ID,
            "stagingId": "a" * 64,
        },
    },
    "p15-evidence": {
        "op": "COLLECT_EVIDENCE",
        "params": {"kind": "file", "path": PATH, "sha256": SHA256, "stagingId": "a" * 64},
    },
    "p15-kill": {
        "op": "KILL_NATIVE_PROCESS",
        "params": {"pid": 2147483647, "startTicks": 1, "exePath": "/data/local/tmp/fixture"},
    },
}


@pytest.fixture
def receipts():
    path = os.environ.get("EDR_P1_5_RECEIPTS")
    if not path:
        pytest.skip("用 tools/test_p1_5_endpoint_actions.sh 生成端侧回执")
    frames = [json.loads(line) for line in Path(path).read_text().splitlines()]
    # realfile 使用受限只读路径，和受信副本命令分别验证。
    return [frame for frame in frames if frame["commandId"] != "p15-real-collect"]


def operation_for(receipt):
    template = OPERATIONS[receipt["commandId"]]
    if template["op"] == "KILL_NATIVE_PROCESS":
        return template
    evidence = receipt["results"][0]["evidence"]
    identity = f"{evidence['copyDev']}:{evidence['copyIno']}"
    material = f"edr-inbox-v1:{'a'*64}:incident.txt:{SHA256}:{identity}"
    staging_id = hashlib.sha256(material.encode()).hexdigest()
    return {**template, "params": {**template["params"], "stagingId": staging_id}}


def test_explicit_commands_and_readback_binding(receipts):
    assert ENDPOINT_RESPONSE_OPERATIONS.isdisjoint(ALL_PROBE_TOOL_NAMES)
    for receipt in receipts:
        cid = receipt["commandId"]
        operation = operation_for(receipt)
        assert _command_body(operation["op"], {"parameters": operation["params"]}, "host:com.example") == (
            [operation], None,
        )
        frame, _ = build_command_frame(command_id=cid, operations=[operation], token=TOKEN)
        assert frame["mac"] == command_mac(TOKEN, cid, frame["timestampMs"], [operation], None)
        verified, _ = verify_command_receipt(receipt, expected_command_id=cid, expected_operation=operation)
        assert verified is (cid != "p15-kill")

    kill = OPERATIONS["p15-kill"]
    assert build_recovery_operation(kill["op"], kill["params"]) is None
    unsuccessful = dict(receipts[-1], allSucceeded=True)
    step = dict(unsuccessful["results"][0], success=True, readbackVerified=True)
    unsuccessful["results"] = [step]
    assert verify_command_receipt(unsuccessful, expected_operation=kill) == (False, "native_exit_unverified")
    step.update(killVerified=True, evidence={"pid": 12, "startTicks": 1})
    assert verify_command_receipt(unsuccessful, expected_operation=kill) == (False, "end_process_identity_mismatch")
    step["evidence"]["pid"] = kill["params"]["pid"]
    assert verify_command_receipt(unsuccessful, expected_operation=kill) == (True, "verified")
    assert verify_command_receipt(receipts[0], expected_operation=OPERATIONS["p15-evidence"]) == (
        False, "operation_mismatch",
    )


@pytest.mark.parametrize(("operation", "token"), [
    ({"op": "COLLECT_EVIDENCE", "params": {"kind": "shell", "command": "id"}}, TOKEN),
    ({"op": "COLLECT_EVIDENCE", "params": {"kind": "file", "path": "/etc/passwd"}}, TOKEN),
    ({"op": "QUARANTINE_FILE", "params": {"path": PATH + "/../extra", "sha256": SHA256}}, TOKEN),
    ({"op": "KILL_NATIVE_PROCESS", "params": {"pid": 1, "startTicks": 1, "exePath": "/data/local/tmp/test"}}, TOKEN),
    ({"op": "COLLECT_EVIDENCE", "params": {"kind": "processes"}}, None),
])
def test_out_of_scope_request_is_rejected(operation, token):
    with pytest.raises(ProbeCommandValidationError):
        build_command_frame(command_id="p15-denied", operations=[operation], token=token)


@pytest.mark.parametrize("suffix", [
    "edr_probe_tls/client.key", "edr_probe/ledger.json", "edr_probe_response/inbox/report",
    "edr_probe_response/evidence/report", "./edr_probe_response/quarantine/report",
    "/edr_probe_tls/client.key", "edr_probe_tls\x00/secret", "a\ud800/secret",
])
def test_realfile_cannot_bypass_private_channels(suffix):
    operation = {"op": "COLLECT_EVIDENCE",
                 "params": {"kind": "realfile", "path": "/data/service/el1/public/" + suffix}}
    with pytest.raises(ProbeCommandValidationError):
        build_command_frame(command_id="private", operations=[operation], token=TOKEN)


def test_mixed_endpoint_batch_is_rejected():
    with pytest.raises(ProbeCommandValidationError, match="standalone"):
        build_command_frame(command_id="p15-mixed", operations=list(OPERATIONS.values()), token=TOKEN)


@pytest.mark.asyncio
async def test_durable_receipt_and_replay(receipts, monkeypatch, tmp_path):
    url = os.environ.get("EDR_P1_5_DB_URL")
    if not url:
        pytest.skip("用 --postgres 启动本机隔离数据库")
    assert make_url(url).database == "edr_p15"
    engine = create_async_engine(url)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            def migrate(sync_conn):
                with Operations.context(MigrationContext.configure(sync_conn)):
                    import_module("migrations.versions.0040_probe_uplink_receipt").upgrade()
                    import_module("migrations.versions.0041_probe_evidence_download").upgrade()
            await conn.run_sync(migrate)
            await conn.run_sync(orm.Base.metadata.create_all, tables=[
                model.__table__ for model in (
                    orm.SecurityEvent, orm.SourceConnector, orm.SourceObject, orm.Action,
                    orm.DispositionOutbox,
                )
            ])
        state = str(tmp_path / "sessions.json")
        monkeypatch.setenv("OHOS_PROBE_TOKEN", TOKEN)
        monkeypatch.setattr(server, "load_device_registry", lambda: {DEVICE: KEY})
        manager = server.OhosProbeSessionManager(state_path=state)

        async def archive(receipt, in_flight, delivery_id):
            return await apply_probe_receipt(receipt, in_flight, delivery_id=delivery_id, session_factory=factory)

        manager.set_durable_receipt_callback(archive)
        messages = []
        for receipt in receipts:
            cid = receipt["commandId"]
            await manager.send_command(
                device_id=DEVICE, command_id=cid, operations=[operation_for(receipt)]
            )
            frame = dict(receipt, deliveryId=hashlib.sha256(cid.encode()).hexdigest())
            frame["deviceMac"] = device_mac(KEY, frame)
            frame["mac"] = message_mac(TOKEN, frame)
            messages.append(frame)
            outcome = await manager.handle_message(frame)
            assert outcome["status"] == ("failed" if cid == "p15-kill" else "verified")
        restarted = server.OhosProbeSessionManager(state_path=state)
        restarted.set_durable_receipt_callback(archive)
        for frame in messages:
            cid = frame["commandId"]
            saved = restarted.get_receipt(cid)
            assert saved is not None
            expected = frame["results"][0]
            for key in ("evidence", "rollbackSupported", "killVerified"):
                assert saved.to_dict()["results"][0].get(key) == expected.get(key)
            assert (await restarted.handle_message(frame))["status"] == "duplicate"
            assert (await restarted.handle_message(frame))["status"] == "duplicate"
        # 没有进程状态文件时，数据库交付键仍应保存首次提交的完整回执。
        fresh = server.OhosProbeSessionManager(state_path=str(tmp_path / "fresh.json"))
        fresh.set_durable_receipt_callback(archive)
        for frame in messages:
            assert (await fresh.handle_message(frame))["status"] == "duplicate"
        async with factory() as session:
            rows = (await session.scalars(select(ProbeUplinkReceipt))).all()
            assert len(rows) == len(receipts)
            by_id = {row.command_id: row.receipt for row in rows}
            assert by_id["p15-kill"]["results"][0]["rollbackSupported"] is False
            assert by_id["p15-evidence"]["results"][0]["evidence"]["bytes"] == 3
            for frame in messages:
                stored = by_id[frame["commandId"]]
                assert stored["orphan"] is False
                for key in ("evidence", "rollbackSupported", "killVerified"):
                    assert stored["results"][0].get(key) == frame["results"][0].get(key)

        # SOC 重启后从数据库找授权回执，无须恢复旧 command queue。
        evidence = by_id["p15-evidence"]["results"][0]["evidence"]
        monkeypatch.setattr(connectors, "get_session_factory", lambda: factory)
        monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: fresh)
        async def fetch(device, command, artifact, digest, size):
            assert (device, command, artifact, digest, size) == (
                DEVICE, "p15-evidence", evidence["artifactId"], SHA256, 3,
            )
            return b"abc"
        monkeypatch.setattr(fresh, "fetch_evidence", fetch)
        approver = Principal(subject="fixture-approver", roles=["approver"])
        listing = await connectors.probe_receipts(DEVICE, approver)
        isolated = next(item for item in listing["receipts"] if item["command_id"] == "p15-quarantine")
        assert isolated["verified"] and isolated["results"][0]["object_scope"] == "inbox_staged"
        assert isolated["results"][0]["latest_readback"]["status"] == "unknown"
        response = await connectors.download_probe_evidence(
            DEVICE, "p15-evidence", evidence["artifactId"], approver,
        )
        assert response.body == b"abc" and response.headers["X-Evidence-SHA256"] == SHA256
        listing = await connectors.probe_receipts(DEVICE, approver)
        collected = next(item for item in listing["receipts"] if item["command_id"] == "p15-evidence")
        assert collected["results"][0]["evidence_integrity"] == "sha256_verified"
        from fastapi import HTTPException
        with pytest.raises(HTTPException) as rejected:
            await connectors.download_probe_evidence("other-device", "p15-evidence", evidence["artifactId"], approver)
        assert rejected.value.status_code == 404
        async with factory() as session:
            audit = (await session.scalars(select(ProbeEvidenceDownloadAudit))).one()
            assert audit.principal == approver.subject and audit.status == "sha256_verified"
            first = response.headers["X-Evidence-Download-Id"]
            assert audit.download_id == first
        aid = evidence["artifactId"]
        other = Principal(subject="fixture-other", roles=["approver"])
        second = (await connectors.download_probe_evidence(
            DEVICE, "p15-evidence", aid, other,
        )).headers["X-Evidence-Download-Id"]

        async def custody(who):
            result = await connectors.probe_receipts(DEVICE, who)
            return next(row for row in result["receipts"] if row["command_id"] == "p15-evidence")["results"][0]

        assert (await custody(approver))["pending_download_ids"] == [first]
        assert (await custody(other))["pending_download_ids"] == [second]
        with pytest.raises(HTTPException) as foreign:
            await connectors.confirm_evidence_handoff(DEVICE, aid, other, first)
        assert foreign.value.status_code == 404
        await connectors.confirm_evidence_handoff(DEVICE, aid, approver, first)
        assert not (await custody(approver))["pending_download_ids"]
        assert not (await custody(other))["handoff_confirmed"]
        await connectors.confirm_evidence_handoff(DEVICE, aid, other, second)
        assert (await custody(approver))["evidence_state"] == "handed_off"
        async with factory() as session, session.begin():
            row = await session.scalar(select(ProbeUplinkReceipt).where(
                ProbeUplinkReceipt.command_id == "p15-evidence",
            ))
            row.committed_at = datetime.now(UTC) - timedelta(days=2)
        with pytest.raises(HTTPException) as expired:
            await connectors.download_probe_evidence(DEVICE, "p15-evidence", evidence["artifactId"], approver)
        assert expired.value.status_code == 410
    finally:
        await engine.dispose()


@pytest.mark.asyncio
async def test_evidence_transfer_binds_tls_connection_and_checks_complete_digest(monkeypatch):
    monkeypatch.setenv("OHOS_PROBE_TOKEN", TOKEN)
    monkeypatch.setattr(server, "load_device_registry", lambda: {DEVICE: KEY})
    manager = server.OhosProbeSessionManager()
    content = bytes(range(256)) * 1024
    digest = hashlib.sha256(content).hexdigest()
    artifact_id = hashlib.sha256(b"collect-id").hexdigest()
    received_offsets = []

    class Writer:
        corrupt = False
        secure = True

        def get_extra_info(self, key):
            return self if self.secure and key == "ssl_object" else None

        def is_closing(self):
            return False

        def write(self, wire):
            self.frame = json.loads(wire)

        async def drain(self):
            request = self.frame
            ops = request["operations"]
            assert request["mac"] == command_mac(TOKEN, request["commandId"], request["timestampMs"], ops, None)
            assert ops[0]["op"] == "READ_EVIDENCE_CHUNK"
            params = ops[0]["params"]
            assert params["deviceId"] == DEVICE and params["collectCommandId"] == "collect-id"
            offset = params["offset"]
            received_offsets.append(offset)
            chunk = content[offset:offset + CHUNK_BYTES]
            if self.corrupt and offset == 0:
                chunk = b"\x01" + chunk[1:]
            frame = {"msgType": "EVIDENCE_CHUNK", "deviceId": DEVICE, "requestId": request["commandId"],
                     "ok": True, "artifactId": artifact_id, "sha256": digest, "offset": offset,
                     "bytes": len(content), "data": base64.b64encode(chunk).decode()}
            frame["deviceMac"] = device_mac(KEY, frame)
            frame["mac"] = message_mac(TOKEN, frame)
            assert (await manager.handle_message(frame, writer=self, conn_token="other"))["status"] == "ignored"
            assert (await manager.handle_message(frame, writer=self, conn_token="fixture"))["status"] == "accepted"

    writer = Writer()
    await manager.register_connection(DEVICE, writer, conn_token="fixture")
    assert await manager.fetch_evidence(DEVICE, "collect-id", artifact_id, digest, len(content)) == content
    assert received_offsets == list(range(0, len(content), CHUNK_BYTES))
    writer.corrupt = True
    with pytest.raises(EvidenceTransferError, match="artifact_digest_mismatch"):
        await manager.fetch_evidence(DEVICE, "collect-id", artifact_id, digest, len(content))
    writer.secure = False
    with pytest.raises(EvidenceTransferError, match="authenticated_probe_offline"):
        await manager.fetch_evidence(DEVICE, "collect-id", artifact_id, digest, len(content))


def test_receipt_scope_and_live_status_are_separate():
    result = {"op": "QUARANTINE_FILE", "success": True, "readback_verified": True,
              "evidence": {"quarantineId": "sample"}}
    archived = {"command_id": "isolate-file", "verified": True, "all_succeeded": True, "results": [result]}
    readbacks = {"staged": {"isolate-file": {"checkedAtMs": 1000, "state": "quarantined"}}}
    def view(checks, connected, now):
        row = receipt_view(archived, checks, connected=connected, now_ms=now)
        assert row["verified"] and row["all_succeeded"]
        step = row["results"][0]
        assert step["object_scope"] == "inbox_staged" and step["original_object_verified"] is False
        return step["latest_readback"]["status"]

    assert view(readbacks, True, 1000) == "unknown"
    archived["timestamp_ms"] = 900
    assert view({}, True, 1000) == "unknown"
    assert view(readbacks, True, 1000) == "effective"
    assert view(readbacks, False, 1000) == "stale"
    assert view(readbacks, True, 300_000) == "stale"
    result["evidence"]["stagingId"] = "a" * 64
    sample = readbacks["staged"]["isolate-file"]
    sample.update(quarantineId="sample", stagingId="b" * 64)
    assert view(readbacks, True, 1000) == "unknown"
    sample.update(stagingId="a" * 64)
    assert view(readbacks, True, 1000) == "effective"
    sample.update(quarantineId="wrong")
    assert view(readbacks, True, 1000) == "unknown"
    result["evidence"].pop("stagingId")
    assert view({"staged": {"later": {"checkedAtMs": 1100, "quarantineId": "sample", "state": "restored"}}},
                True, 1100) == "superseded"


@pytest.mark.asyncio
async def test_evidence_download_requires_approver_before_accessing_archive(monkeypatch):
    import httpx
    from fastapi import FastAPI
    from fastapi.responses import JSONResponse

    from app.core.auth import AuthorizationError, get_principal

    app = FastAPI()
    app.include_router(connectors.router)
    app.dependency_overrides[get_principal] = lambda: Principal(subject="analyst", roles=["analyst"])
    app.add_exception_handler(AuthorizationError, lambda request, exc: JSONResponse({}, status_code=403))

    def forbidden_store_call():
        pytest.fail("下载角色校验必须发生在访问回执档案之前")
    monkeypatch.setattr(connectors, "get_session_factory", forbidden_store_call)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
        result = await client.post(f"/connectors/{DEVICE}/receipts/p15-evidence/artifacts/{SHA256}/download")
        assert result.status_code == 403
