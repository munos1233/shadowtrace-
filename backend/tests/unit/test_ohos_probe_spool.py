"""验证 spool 线路格式和持久确认边界。"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import sqlite3
import subprocess
import zlib
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.adapters.ohos_probe.protocol import MAX_SPOOLED_FRAME_BYTES, NDJSONStreamParser, decode_replay
from app.adapters.ohos_probe.evidence_transfer import CHUNK_BYTES
from app.adapters.ohos_probe.runtime import apply_probe_receipt, ingest_probe_event
from app.adapters.ohos_probe.server import CommandReceiptRecord, InFlightCommandRecord, OhosProbeSessionManager, OhosProbeTCPServer
from app.adapters.ohos_probe.translator import translate_security_event
from test_ohos_probe_tls import (
    DEVICE, authentication, certificates, client, config, event, instruct, line, provision, signed, tls_client_binary,
)


def reliable(frame: bytes) -> dict:
    message = json.loads(frame)
    message.pop("mac", None)
    message.pop("deviceMac", None)
    message["deliveryId"] = hashlib.sha256(json.dumps(message, sort_keys=True).encode()).hexdigest()
    return message


def replay_envelope(raw: bytes) -> bytes:
    driver = os.environ.get("EDR_P0_3_SPOOL")
    if not driver:
        pytest.skip("run tools/test_p0_3_spool.sh to build the C++ spool driver")
    result = subprocess.run([driver, "--replay"], input=raw + b"\n", check=True, capture_output=True, timeout=5)
    envelope = result.stdout.removesuffix(b"\n")
    assert json.loads(envelope)["msgType"] == "SPOOL_REPLAY"
    return envelope


@asynccontextmanager
async def replay_listener(tls, manager, listener=OhosProbeTCPServer):
    server = listener(port=0, session_manager=manager, tls_config=tls)
    await server.start()
    assert server.is_running, server.bind_error
    try:
        yield server
    finally:
        await server.stop()


class DropFirstAck(OhosProbeTCPServer):
    async def _send_uplink_ack(self, writer, delivery_id: str) -> None:
        writer.close()
        await writer.wait_closed()


@pytest.mark.asyncio
async def test_committed_event_replays_idempotently_after_ack_loss_and_soc_restart(
    certificates: Path, tls_client_binary: str, tmp_path: Path,
) -> None:
    directory = provision(tmp_path / "probe", certificates)
    database = tmp_path / "events.sqlite"
    with sqlite3.connect(database) as connection:
        connection.execute("CREATE TABLE events (identity TEXT PRIMARY KEY, payload TEXT NOT NULL)")
    driver = os.environ.get("EDR_P0_3_SPOOL")
    if not driver:
        pytest.skip("run tools/test_p0_3_spool.sh to build the C++ spool driver")
    legacy = json.loads(event(7))
    legacy["payload"].update({
        "clientSecret": "AUDITMARKER",
        "url": "https://u:AUDITMARKER@a.invalid/?api-key=AUDITMARKER&ok=2#access_token=AUDITMARKER",
    })
    # 用真实旧 pending 迁移、重开 SQLite、重签、TLS 首发及压缩补传串起各层。
    migrated = subprocess.run(
        [driver, "--migrate-event"], input=json.dumps(legacy).encode(),
        check=True, capture_output=True, timeout=5,
    ).stdout
    assert b"AUDITMARKER" not in migrated and b"ok=2" in migrated
    message = json.loads(migrated)
    plain = signed(dict(message))
    compressed = replay_envelope(plain)
    ingested = []

    async def commit_event(translated) -> None:
        assert "AUDITMARKER" not in repr(translated)
        assert "ok=2" in repr(translated.raw_payload)
        assert "deliveryId" not in translated.raw_payload
        assert "mac" not in translated.raw_payload
        with sqlite3.connect(database) as connection:
            connection.execute("INSERT OR IGNORE INTO events VALUES (?, ?)", (
                translated.idempotency_key, json.dumps(translated.raw_payload, sort_keys=True),
            ))
        ingested.append(translated.idempotency_key)

    manager = OhosProbeSessionManager(state_path=str(tmp_path / "old-session.json"))
    manager.set_event_ingest_callback(commit_event)
    async with replay_listener(config(certificates, "tls"), manager, DropFirstAck) as server:
        async with client(tls_client_binary, server.bound_port, "127.0.0.1", directory, "tls") as process:
            assert await line(process) == b"TLS_READY resumed=0"
            await instruct(process, b"WRITE " + plain)
            await instruct(process, b"READ")
            assert await line(process) == b""
            assert await process.wait() == 4
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM events").fetchone() == (1,)

    # 第二个管理器没有第一条连接的内存幂等状态。
    restarted = OhosProbeSessionManager(state_path=str(tmp_path / "new-session.json"))
    restarted.set_event_ingest_callback(commit_event)
    async with replay_listener(config(certificates, "tls"), restarted) as server:
        async with client(tls_client_binary, server.bound_port, "127.0.0.1", directory, "tls") as process:
            assert await line(process) == b"TLS_READY resumed=0"
            await instruct(process, b"WRITE " + compressed)
            await instruct(process, b"READ")
            response = json.loads((await line(process)).removeprefix(b"DOWNLINK "))
            assert response == {"msgType": "UPLINK_ACK", "deliveryId": message["deliveryId"], "status": "committed"}
            await instruct(process, b"CLOSE")
            assert await line(process) == b"TLS_CLOSED"
            assert await process.wait() == 0
    assert ingested == [f"{DEVICE}:p02-tls-7"] * 2
    with sqlite3.connect(database) as connection:
        assert connection.execute("SELECT count(*) FROM events").fetchone() == (1,)


@pytest.mark.asyncio
async def test_failing_event_commit_and_forged_replay_never_get_ack(
    certificates: Path, tls_client_binary: str, tmp_path: Path,
) -> None:
    directory = provision(tmp_path / "probe", certificates)
    failed = []

    async def commit_failure(translated) -> None:
        failed.append(translated.event_id)
        raise OSError("injected commit failure")

    manager = OhosProbeSessionManager()
    manager.set_event_ingest_callback(commit_failure)
    good = signed(reliable(event(9)))
    forged = json.loads(good)
    forged["mac"] = "0" * 64
    raw_forged = json.dumps(forged, separators=(",", ":")).encode()
    async with replay_listener(config(certificates, "tls"), manager) as server:
        for frame in (good, replay_envelope(raw_forged)):
            async with client(tls_client_binary, server.bound_port, "127.0.0.1", directory, "tls") as process:
                assert await line(process) == b"TLS_READY resumed=0"
                await instruct(process, b"WRITE " + frame)
                await instruct(process, b"READ")
                assert await line(process) == b""
                assert await process.wait() == 4
    assert failed == ["p02-tls-9"]
    assert not manager.get_ingested_events()


@pytest.mark.asyncio
async def test_runtime_rejects_fail_soft_ingest(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.api.v1 import deps
    from app.ingestion.source_ingester import SourceIngester

    async def unused_service():
        return object()

    async def rejected(self, alert, *, source_type):
        return SimpleNamespace(accepted=False, source_record_id="", error_code="bad-source")

    monkeypatch.setattr(deps, "get_event_service", unused_service)
    monkeypatch.setattr(SourceIngester, "ingest_source_alert", rejected)
    with pytest.raises(ValueError, match="not committed"):
        await ingest_probe_event(translate_security_event(json.loads(event(10))))


def receipt_message() -> dict:
    return reliable(json.dumps({
        "msgType": "COMMAND_RECEIPT", "schemaVersion": "1.0", "deviceId": DEVICE,
        "commandId": "p03-command", "timestampMs": 1, "allSucceeded": True,
        "results": [{"op": "UPDATE_WATCH_DIRS", "success": True, "errCode": 0, "readbackVerified": True}],
    }).encode())


@pytest.mark.asyncio
async def test_receipt_commit_failure_leaves_command_retryable() -> None:
    manager = OhosProbeSessionManager()
    await manager.send_command(device_id=DEVICE, command_id="p03-command", operations=[
        {"op": "UPDATE_WATCH_DIRS", "params": {"mode": "ADD", "dirs": ["/data/local/tmp"]}},
    ])
    message = receipt_message()
    attempts = []

    async def durable(receipt, in_flight, delivery_id):
        attempts.append((delivery_id, in_flight is not None))
        if len(attempts) == 1:
            raise OSError("first receipt transaction failed")

    manager.set_durable_receipt_callback(durable)
    with pytest.raises(OSError):
        await manager.handle_message(json.loads(signed(dict(message))))
    assert manager.get_receipt("p03-command") is None
    assert (await manager.handle_message(json.loads(signed(dict(message)))))["status"] == "verified"
    assert (await manager.handle_message(json.loads(signed(dict(message)))))["status"] == "duplicate"
    assert attempts == [(message["deliveryId"], True), (message["deliveryId"], True), (message["deliveryId"], False)]


def test_bounded_inflate_and_no_nested_envelopes() -> None:
    def pack(data: bytes) -> bytes:
        return json.dumps({
            "msgType": "SPOOL_REPLAY", "codec": "zlib", "data": base64.b64encode(zlib.compress(data)).decode(),
        }).encode() + b"\n"

    for raw in (b"x" * (MAX_SPOOLED_FRAME_BYTES + 1), pack(b"{}\n"), b"{}\n{}\n"):
        parser = NDJSONStreamParser(max_frame_bytes=MAX_SPOOLED_FRAME_BYTES, accept_spool=True)
        envelopes = parser.feed(pack(raw))
        assert len(envelopes) == 1
        assert decode_replay(envelopes[0]) is None


@pytest.mark.asyncio
async def test_tls_receipt_ack_is_after_archival(
    certificates: Path, tls_client_binary: str, tmp_path: Path,
) -> None:
    directory = provision(tmp_path / "probe", certificates)
    archive = tmp_path / "receipts.sqlite"
    with sqlite3.connect(archive) as transaction:
        transaction.execute("CREATE TABLE receipts (delivery TEXT PRIMARY KEY)")
    manager = OhosProbeSessionManager()

    async def archive_receipt(receipt, in_flight, delivery_id):
        assert receipt.orphan and in_flight is None
        with sqlite3.connect(archive) as transaction:
            transaction.execute("INSERT OR IGNORE INTO receipts VALUES (?)", (delivery_id,))

    manager.set_durable_receipt_callback(archive_receipt)
    message = receipt_message()
    async with replay_listener(config(certificates, "tls"), manager) as server:
        async with client(tls_client_binary, server.bound_port, "127.0.0.1", directory, "tls") as process:
            assert await line(process) == b"TLS_READY resumed=0"
            for _ in range(2):
                await instruct(process, b"WRITE " + signed(dict(message)))
                await instruct(process, b"READ")
                ack = json.loads((await line(process)).removeprefix(b"DOWNLINK "))
                assert ack == {"msgType": "UPLINK_ACK", "deliveryId": message["deliveryId"], "status": "committed"}
                with sqlite3.connect(archive) as transaction:
                    assert transaction.execute("SELECT count(*) FROM receipts").fetchone() == (1,)
            await instruct(process, b"CLOSE")
            assert await line(process) == b"TLS_CLOSED"
            assert await process.wait() == 0


@pytest.mark.asyncio
async def test_evidence_chunks_use_real_tls_and_bypass_receipt_spool(
    certificates: Path, tls_client_binary: str, tmp_path: Path,
) -> None:
    directory = provision(tmp_path / "probe", certificates)
    payload = bytes(range(256)) * 200
    digest = hashlib.sha256(payload).hexdigest()
    artifact = hashlib.sha256(b"collect-on-probe").hexdigest()
    manager = OhosProbeSessionManager()
    async with replay_listener(config(certificates, "tls"), manager) as server:
        async with client(tls_client_binary, server.bound_port, "127.0.0.1", directory, "tls") as process:
            assert await line(process) == b"TLS_READY resumed=0"
            await instruct(process, b"WRITE " + signed({"msgType": "HEARTBEAT", "deviceId": DEVICE}))
            for _ in range(100):
                session = manager.get_session(DEVICE)
                if session is not None and session.connected:
                    break
                await asyncio.sleep(0.01)
            fetch = asyncio.create_task(manager.fetch_evidence(DEVICE, "collect-on-probe", artifact, digest, len(payload)))
            try:
                for offset in range(0, len(payload), CHUNK_BYTES):
                    await instruct(process, b"READ")
                    cmd = json.loads((await line(process)).removeprefix(b"DOWNLINK "))
                    assert cmd["operations"][0]["params"]["offset"] == offset
                    frame = {"msgType": "EVIDENCE_CHUNK", "deviceId": DEVICE, "requestId": cmd["commandId"],
                             "ok": True, "offset": offset, "artifactId": artifact, "sha256": digest,
                             "bytes": len(payload),
                             "data": base64.b64encode(payload[offset:offset + CHUNK_BYTES]).decode()}
                    await instruct(process, b"WRITE " + signed(frame))
                assert await fetch == payload
                assert manager.get_orphan_receipts() == []
            finally:
                if not fetch.done():
                    fetch.cancel()
                    await asyncio.gather(fetch, return_exceptions=True)
            await instruct(process, b"CLOSE")
            assert await line(process) == b"TLS_CLOSED"


@pytest.mark.asyncio
async def test_postgres_receipt_dedup_and_atomic_rollback() -> None:
    url = os.environ.get("EDR_P0_3_PG_URL")
    if not url:
        pytest.skip("set EDR_P0_3_PG_URL for the real PostgreSQL transaction check")
    import importlib
    import uuid

    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from sqlalchemy import func, select, text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.db.models import ProbeUplinkReceipt

    schema = f"p03_{uuid.uuid4().hex}"
    admin = create_async_engine(url)
    async with admin.begin() as connection:
        await connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": schema}})
    try:
        def upgrade(connection):
            migration = importlib.import_module("migrations.versions.0040_probe_uplink_receipt")
            with Operations.context(MigrationContext.configure(connection)):
                migration.upgrade()

        async with engine.begin() as connection:
            await connection.run_sync(upgrade)
        factory = async_sessionmaker(engine)
        receipt = CommandReceiptRecord(
            command_id="p03-command", device_id=DEVICE, timestamp_ms=1, all_succeeded=True, results=[],
        )
        await apply_probe_receipt(receipt, None, session_factory=factory, delivery_id="a" * 64)
        await apply_probe_receipt(receipt, None, session_factory=factory, delivery_id="a" * 64)
        command = InFlightCommandRecord(
            command_id="p03-command", device_id=DEVICE, event_id=None, action_ids=["missing-action"],
            command_payload={}, sent_at=datetime.now(UTC),
        )
        # 刻意省略 action 表，验证回写失败回滚同事务中的 receipt INSERT。
        with pytest.raises(Exception, match="action"):
            await apply_probe_receipt(receipt, command, session_factory=factory, delivery_id="b" * 64)
        async with factory() as session:
            assert await session.scalar(select(func.count()).select_from(ProbeUplinkReceipt)) == 1
            assert await session.get(ProbeUplinkReceipt, (DEVICE, "b" * 64)) is None
    finally:
        await engine.dispose()
        async with admin.begin() as connection:
            await connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()
