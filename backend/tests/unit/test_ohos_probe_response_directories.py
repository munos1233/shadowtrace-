"""把 Linux 端侧实测的目录、回执、分块和删除证明通过本机 TLS 送入实际 SOC。"""

import asyncio
import hashlib
import json
import os
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi import HTTPException
from test_ohos_probe_dispatch import BOOT, OBSERVER, _gateway, _ioc_ack
from test_ohos_probe_dispatch import dispatch_db as dispatch_db
from test_ohos_probe_endpoint_actions import OPERATIONS
from test_ohos_probe_tls import DEVICE, signed
from test_ohos_probe_tls import authentication as authentication
from test_ohos_probe_tls import certificates as certificates

from app.adapters.ohos_probe import server
from app.adapters.ohos_probe.evidence_transfer import EVIDENCE_RETENTION_MS
from app.adapters.ohos_probe.operation_catalog import operation_catalog, target_capability_denial
from app.api.v1 import connectors
from app.core.auth import Principal


@pytest.mark.asyncio
async def test_linux_directory_replay(dispatch_db, certificates, monkeypatch):
    source = os.environ.get("EDR_RESPONSE_FRAMES")
    if not source:
        pytest.skip("用 tools/test_response_directories.sh 生成 Linux 实测帧")
    frames = json.loads(Path(source).read_text())
    db = dispatch_db
    monkeypatch.setattr(connectors, "get_session_factory", lambda: db)
    monkeypatch.setattr("app.db.session.get_session_factory", lambda: db)
    principal = Principal(subject="approver", tenant_id="ohos", roles=["approver"])
    manager = server.OhosProbeSessionManager()
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)

    def heartbeat(key):
        endpoint = dict(frames[key], checkedAtMs=int(datetime.now(UTC).timestamp() * 1000))
        return {"msgType": "HEARTBEAT", "deviceId": DEVICE, "bootId": BOOT,
                "processObserverId": OBSERVER, "disposition": {"operationCapabilities": {
            "endpoint": endpoint, "endpointRecoveryPending": False,
        }}}

    async def wait_sample(key):
        async with asyncio.timeout(3):
            while True:
                session = manager.get_session(DEVICE)
                caps = session.disposition_json.get("operationCapabilities", {}) if session else {}
                if (session and session.connected and manager.writable_connection(DEVICE)
                        and caps.get("endpoint", {}).get("directoryChecks") == frames[key]["directoryChecks"]):
                    return operation_catalog(session)
                await asyncio.sleep(0.01)

    async with _gateway(db, certificates, manager=manager, heartbeat=heartbeat("broken")) as (reader, writer):
        broken = await wait_sample("broken")
        for op in ("QUARANTINE_FILE", "RESTORE_QUARANTINED_FILE", "COLLECT_EVIDENCE"):
            assert broken["operations"][op] == "probe_endpoint_unavailable"
        page = await connectors.probe_operations(DEVICE, principal)
        assert page["endpoint_checks"] == frames["broken"]["directoryChecks"]
        writer.write(signed(heartbeat("badInbox")) + b"\n")
        await writer.drain()
        partial = await wait_sample("badInbox")
        assert target_capability_denial(partial, "COLLECT_EVIDENCE", {"kind": "processes"}) is None
        assert target_capability_denial(partial, "COLLECT_EVIDENCE", {"kind": "file"})
        writer.write(signed(heartbeat("ready")) + b"\n")
        await writer.drain()
        ready = await wait_sample("ready")
        assert ready["endpoint_checks"] == [] and ready["evidence_inbox"]
        for key in ("quarantine", "restore", "collect"):
            receipt = frames[key]
            cid = receipt["commandId"]
            delivery = frames["delivery"]
            operation = {
                **OPERATIONS[cid],
                "params": {**OPERATIONS[cid]["params"], "stagingId": delivery["stagingId"]},
            }
            from app.adapters.ohos_probe.command import verify_command_receipt

            (step,) = receipt["results"]
            proof = step["evidence"]
            assert (
                proof["copyDev"] + ":" + proof["copyIno"] == delivery["copy"] != delivery["source"]
            )
            for field, value in (
                ("stagingId", "0" * 64),
                ("sha256", "0" * 64),
                ("targetLeaf", "other.txt"),
                ("originalObjectVerified", True),
                ("scope", "original"),
                ("copyIno", None),
                ("copyIno", "9999999999"),
                ("sourceTag", "c" * 64),
            ):
                forged = dict(receipt, results=[dict(step, evidence={**proof, field: value})])
                assert verify_command_receipt(forged, expected_operation=operation) == (
                    False,
                    "staging_proof_mismatch",
                )
            assert target_capability_denial(ready, operation["op"], operation["params"]) is None
            await manager.send_command(device_id=DEVICE, command_id=cid,
                                       operations=[operation], require_active_writer=True)
            request = json.loads(await asyncio.wait_for(reader.readline(), 3))
            assert request["operations"] == [operation] and request["commandId"] == cid
            receipt["deliveryId"] = hashlib.sha256(cid.encode()).hexdigest()
            await _ioc_ack(reader, writer, receipt)
            await _ioc_ack(reader, writer, receipt)
            assert manager.get_receipt(cid).verified

    manager = server.OhosProbeSessionManager()
    cid = "p15-evidence"
    aid = hashlib.sha256(cid.encode()).hexdigest()
    async with _gateway(db, certificates, manager=manager, heartbeat=heartbeat("ready")) as (reader, writer):
        await wait_sample("ready")
        await _ioc_ack(reader, writer, frames["collect"])
        listing = await connectors.probe_receipts(DEVICE, principal)
        rows = {r["command_id"]: r for r in listing["receipts"]}
        for key in ("p15-quarantine", "p15-restore", "p15-evidence"):
            assert (
                rows[key]["results"][0]["evidence"]["stagingId"] == frames["delivery"]["stagingId"]
            )
            assert rows[key]["verified"] and rows[key]["results"][0]["object_scope"] == "inbox_staged"

        async def exchange(coroutine, op, reply):
            async def answer():
                request = json.loads(await asyncio.wait_for(reader.readline(), 3))
                expected = dict(deviceId=DEVICE, collectCommandId=cid, artifactId=aid,
                                sha256=hashlib.sha256(b"abc").hexdigest(), bytes=3)
                if op == "READ_EVIDENCE_CHUNK":
                    expected["offset"] = 0
                assert request["operations"] == [{"op": op, "params": expected}]
                writer.write(signed({**reply, "deviceId": DEVICE, "msgType": "EVIDENCE_CHUNK",
                                     "requestId": request["commandId"]}) + b"\n")
                await writer.drain()

            result, _ = await asyncio.gather(coroutine, answer())
            return result

        with pytest.raises(HTTPException) as denied:
            await connectors.download_probe_evidence(
                DEVICE, cid, aid, Principal(subject="outsider", tenant_id="ohos", roles=["approver"])
            )
        assert denied.value.status_code == 404
        response = await exchange(connectors.download_probe_evidence(DEVICE, cid, aid, principal),
                                  "READ_EVIDENCE_CHUNK", frames["chunk"])
        expected = hashlib.sha256(b"abc").hexdigest()
        assert response.body == b"abc" and hashlib.sha256(response.body).hexdigest() == expected
        assert response.headers["X-Evidence-SHA256"] == expected == frames["chunk"]["sha256"]
        await connectors.confirm_evidence_handoff(DEVICE, aid, principal, response.headers["X-Evidence-Download-Id"])
        future = int(datetime.now(UTC).timestamp() * 1000) + EVIDENCE_RETENTION_MS + 1000
        await exchange(manager.reclaim_evidence(future), "RECLAIM_EVIDENCE", frames["removed"])
        proof, = manager.evidence_ledger.deletion_proofs()
        assert proof["artifactId"] == aid and proof["sha256"] == expected
        await _ioc_ack(reader, writer, frames["collect"])
    # 不改归档时间。重启并重复收到成功回执后，拒绝必须由已验证删除触发。
    manager = server.OhosProbeSessionManager()
    with pytest.raises(HTTPException) as removed:
        await connectors.download_probe_evidence(DEVICE, cid, aid, principal)
    assert removed.value.status_code == 410 and removed.value.detail == "Evidence removed"
