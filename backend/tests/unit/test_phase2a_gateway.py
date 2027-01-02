"""Phase 2A 真实 PostgreSQL 审批、网关领取、TLS 和回执边界。"""

import asyncio
import hashlib
import json
import secrets
import time
from contextlib import AsyncExitStack

import pytest
from sqlalchemy import text
from test_ohos_probe_dispatch import (
    DEVICE,
    _approved,
    _freeze_approval,
    _gateway,
    _service,
    _snapshot,
)
from test_ohos_probe_dispatch import authentication as authentication
from test_ohos_probe_dispatch import certificates as certificates
from test_ohos_probe_dispatch import dispatch_db as dispatch_db
from test_ohos_probe_tls import TOKEN, signed

from app.adapters.ohos_probe.command import canonical_json, command_mac
from app.adapters.ohos_probe.command_contract import negotiate
from app.adapters.ohos_probe.server import OhosProbeSessionManager
from app.db import models as orm

OP = "GET_HOST_ISOLATION"


def _policy(monkeypatch, revision):
    entry = {"mode": "single_plane", "revision": revision, "minimumAuth": "v1_hmac"}
    monkeypatch.setenv("OHOS_PROBE_COMMAND_POLICIES", json.dumps({DEVICE: entry}))


def _heartbeat():
    return {
        "disposition": {
            "operationCapabilities": {
                "commandRouting": {"version": 1, "mode": "single_plane", "operations": [OP]},
                "socTlsChannel": True,
                "recoveryPending": False,
                "network": {
                    "dualStack": True,
                    "state": "released",
                    "checkedAtMs": time.time_ns() // 1_000_000,
                },
            },
        }
    }


async def _connected(manager):
    async with asyncio.timeout(5):
        while True:
            session = manager.get_session(DEVICE)
            if session and session.routing_authenticated and session.connected:
                contract = negotiate(DEVICE, session)
                assert contract.mode == "single_plane" and contract.reason is None
                assert contract.operations == {OP}
                return
            await asyncio.sleep(0.02)


async def _freeze(db, key):
    await _approved(db, key, op=OP)
    async with db() as session, session.begin():
        action = await session.get(orm.Action, f"action-{key}")
        action.parameters = {}
        await _freeze_approval(session, action.action_id)


async def _stage(db):
    # 审批和设备网关共用库，入队 worker 本身不持有任何在线连接。
    assert await _service(db, OhosProbeSessionManager()).process_ready_outboxes() == 1


async def _state(db, key, state):
    async with asyncio.timeout(6):
        while True:
            box, _, _ = await _snapshot(db, key)
            if box.probe_dispatch_state == state:
                return box
            await asyncio.sleep(0.04)


async def _silent(reader):
    with pytest.raises(TimeoutError):
        await asyncio.wait_for(reader.readline(), 0.3)


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", [True, False])
async def test_old_approval_after_policy_switch(dispatch_db, certificates, monkeypatch, legacy):
    db, key = dispatch_db, "contract-switch"
    manager = OhosProbeSessionManager()
    if legacy:
        # 原审批沿用旧端兼容摘要，切换后目标与操作均未改变。
        monkeypatch.delenv("OHOS_PROBE_COMMAND_POLICIES", raising=False)
        await _freeze(db, key)
    _policy(monkeypatch, 7)
    async with _gateway(db, certificates, heartbeat=_heartbeat(), manager=manager) as (reader, _):
        await _connected(manager)
        if not legacy:
            # 新审批的设备、启动代次、目标与新心跳一致，只有产品策略修订发生变化。
            monkeypatch.setattr(
                "app.adapters.ohos_probe.server.get_ohos_probe_session_manager", lambda: manager
            )
            await _freeze(db, key)
            _policy(monkeypatch, 8)
        await _stage(db)
        box = await _state(db, key, "settled")
        assert box.last_error_code == "target_state_changed"
        assert box.latest_writeback_status == "failed" and box.probe_claimed_at is None
        await _silent(reader)


@pytest.mark.asyncio
async def test_approved_response_cannot_cross_owner_epoch(dispatch_db, certificates, monkeypatch):
    db, key = dispatch_db, "response-epoch"
    manager = OhosProbeSessionManager()
    monkeypatch.setattr(
        "app.adapters.ohos_probe.server.get_ohos_probe_session_manager", lambda: manager
    )
    _policy(monkeypatch, 7)
    heartbeat = _heartbeat()
    caps = heartbeat["disposition"]["operationCapabilities"]
    caps["commandRouting"]["maxStepsByOwner"] = {"collector": 31, "response": 1}
    caps["responseOwner"] = {"sa": 3598, "approval": "device_grant", "ready": True, "epoch": 1}
    async with _gateway(db, certificates, heartbeat=heartbeat, manager=manager) as (reader, writer):
        await _connected(manager)
        await _freeze(db, key)
        session = manager.get_session(DEVICE)
        assert negotiate(DEVICE, session).response_owner.epoch == 1
        caps["responseOwner"]["epoch"] = 2
        heartbeat.update(
            msgType="HEARTBEAT", deviceId=DEVICE, bootId=session.boot_id,
            processObserverId=session.process_observer_id,
        )
        writer.write(signed(heartbeat) + b"\n")
        await writer.drain()
        async with asyncio.timeout(5):
            while negotiate(DEVICE, manager.get_session(DEVICE)).response_owner.epoch != 2:
                await asyncio.sleep(0.01)
        await _stage(db)
        box = await _state(db, key, "settled")
        assert box.last_error_code == "target_state_changed"
        assert box.latest_writeback_status == "failed" and box.probe_claimed_at is None
        await _silent(reader)


@pytest.mark.asyncio
async def test_single_plane_signed_command_and_receipt(dispatch_db, certificates, monkeypatch):
    db, key = dispatch_db, "contract-ok"
    manager = OhosProbeSessionManager()
    monkeypatch.setattr(
        "app.adapters.ohos_probe.server.get_ohos_probe_session_manager", lambda: manager
    )
    _policy(monkeypatch, 7)
    async with _gateway(db, certificates, heartbeat=_heartbeat(), manager=manager) as (
        reader,
        writer,
    ):
        await _connected(manager)
        await _freeze(db, key)
        await _stage(db)
        frame = json.loads(await asyncio.wait_for(reader.readline(), 5))
        assert set(frame) == {"msgType", "commandId", "timestampMs", "operations", "mac"}
        assert frame["msgType"] == "COMMAND" and frame["operations"] == [{"op": OP, "params": {}}]
        cid = frame["commandId"]
        assert frame["mac"] == command_mac(
            TOKEN, cid, frame["timestampMs"], frame["operations"], None
        )
        box = await _state(db, key, "in_flight")
        assert box.probe_command_id == cid and box.probe_claimed_at
        digest = hashlib.sha256(canonical_json(frame["operations"][0]).encode()).hexdigest()
        reply = {
            "msgType": "COMMAND_RECEIPT",
            "deviceId": DEVICE,
            "commandId": cid,
            "deliveryId": hashlib.sha256(cid.encode()).hexdigest(),
            "timestampMs": time.time_ns() // 1_000_000,
            "allSucceeded": True,
            "results": [
                {"op": OP, "success": True, "readbackVerified": True, "targetDigest": digest}
            ],
        }
        writer.write(signed(reply) + b"\n")
        await writer.drain()
        ack = json.loads(await asyncio.wait_for(reader.readline(), 5))
        assert ack["status"] == "committed" and ack["deliveryId"] == reply["deliveryId"]
    box, action, _ = await _snapshot(db, key)
    assert box.probe_dispatch_state == "settled"
    assert box.latest_writeback_status == "confirmed" and action.status == "success"


@pytest.mark.asyncio
async def test_claim_commit_crosses_tls_connection_change(dispatch_db, certificates, monkeypatch):
    db, key = dispatch_db, "contract-reconnect"
    manager = OhosProbeSessionManager()
    monkeypatch.setattr(
        "app.adapters.ohos_probe.server.get_ohos_probe_session_manager", lambda: manager
    )
    _policy(monkeypatch, 7)
    gate = secrets.randbelow(2**30)
    # 在临时 schema 内延迟提交，不替换实际网关、授权验证或写入逻辑。
    async with db() as session, session.begin():
        await session.execute(
            text(f"""
            CREATE FUNCTION delay_claim() RETURNS trigger LANGUAGE plpgsql AS $$
            BEGIN PERFORM pg_advisory_xact_lock(9318, {gate}); RETURN NEW; END;
            $$
        """)
        )
        await session.execute(
            text("""
            CREATE CONSTRAINT TRIGGER wait_for_claim
            AFTER UPDATE ON disposition_outbox DEFERRABLE INITIALLY DEFERRED
            FOR EACH ROW WHEN (NEW.probe_dispatch_state = 'in_flight')
            EXECUTE FUNCTION delay_claim()
        """)
        )
    async with AsyncExitStack() as stack:
        first, _ = await stack.enter_async_context(
            _gateway(db, certificates, heartbeat=_heartbeat(), manager=manager)
        )
        await _connected(manager)
        await _freeze(db, key)
        async with db() as barrier, barrier.begin():
            await barrier.execute(text("SELECT pg_advisory_xact_lock(9318, :k)"), {"k": gate})
            await _stage(db)
            async with asyncio.timeout(6):
                while not await barrier.scalar(
                    text("""
                    SELECT EXISTS(SELECT 1 FROM pg_locks WHERE locktype = 'advisory'
                        AND classid=9318 AND objid=CAST(:k AS oid) AND NOT granted)
                """),
                    {"k": gate},
                ):
                    await asyncio.sleep(0.02)
            # 主动退休旧连接的设备绑定，但仍保留旧客户端，能检测向旧 socket 的误写。
            old = manager.writable_connection(DEVICE)
            await manager.release_connection(manager._conn_tokens[DEVICE])
            second, _ = await stack.enter_async_context(
                _gateway(db, certificates, heartbeat=_heartbeat(), manager=manager)
            )
            await _connected(manager)
            assert old and manager.writable_connection(DEVICE) is not old
        box = await _state(db, key, "in_flight")
        assert box.probe_claimed_at and box.probe_command_id
        await asyncio.gather(_silent(first), _silent(second))
        # 领取事务已提交，有不确定性，只能走既有超时和迟到回执流程。
        still, _, _ = await _snapshot(db, key)
        assert still.probe_command_id == box.probe_command_id
        assert still.probe_dispatch_state == "in_flight"
