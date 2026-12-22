from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path

import pytest
from sqlalchemy import select, text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.adapters.ohos_probe import server
from app.adapters.ohos_probe.command import device_mac, message_mac
from app.adapters.ohos_probe.runtime import ingest_probe_event
from app.adapters.ohos_probe.translator import build_source_alert, translate_security_event
from tests.unit.test_ohos_probe_user_session import _MemoryRedis


@pytest.fixture
def frames():
    path = os.environ.get("EDR_P1_4_EVENTS")
    if not path:
        pytest.skip("用 tools/test_p1_4_exec_evidence.sh 生成端侧帧")
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def _assert_evidence(normalized):
    alert, hap, native, cached = normalized
    assert alert["ioc_rule_id"] == "builtin.exec.encoded_argument"
    assert alert["severity"] == "medium"
    assert alert["command_line_signal"]["kind"] == "base64"
    assert alert["command_line_signal"]["argument_index"] == 1
    assert hap["audit_only"] is True and hap["auto_investigate"] is False
    assert hap["signature_source_event_id"] == native["signature_source_event_id"] == "p14-source-exec"
    assert hap["hap_signature"]["scope"] == "installed_hap"
    assert hap["hap_signature"]["runtime_integrity"] == "unverified"
    assert hap["hap_signature"]["certificate_status"] == "digest_confirmed"
    assert len(hap["hap_signature"]["certificate_sha256"]) == 64
    assert hap["hap_signature"]["certificate_subject_cn"] == "EDR P1-4 fixture"
    assert hap["hap_signature"]["bundle_version_code"] == 27
    assert native["executable_integrity"]["fs_verity"] == "unsupported"
    assert native["executable_integrity"]["scope"] == "executable_path"
    assert cached["hap_signature"] == hap["hap_signature"]
    assert cached["executable_integrity"] == native["executable_integrity"]


def test_typed_projection(frames):
    translated = [translate_security_event(frame) for frame in frames]
    assert all(event.accepted for event in translated)
    _assert_evidence([build_source_alert(event).normalized for event in translated])
    invalid = dict(frames[0], payload={
        "commandLineSignal": {"kind": "base64", "argumentIndex": True, "argumentBytes": 64, "entropyMilli": 4800},
        "command_line_signal": {"kind": "base64"},
        "sourceEventId": "forged",
    })
    attrs = translate_security_event(invalid).normalized_attributes
    assert "command_line_signal" not in attrs and "signature_source_event_id" not in attrs


@pytest.mark.asyncio
async def test_signature_collector_gap_is_not_evidence(monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from app.api.v1 import deps
    from app.db import session as db_session
    from app.ingestion.source_ingester import SourceIngester

    message = {
        "msgType": "SECURITY_EVENT", "deviceId": "rk3568", "eventId": "gap-1",
        "category": "A9_SYS_LOG", "severity": "MEDIUM",
        "source": {"layer": "SIGNATURE", "domain": "COLLECTOR", "eventName": "COLLECTOR_GAP"},
        "payload": {"reason": "signature_budget", "dropped": 3},
    }
    ingest = AsyncMock(return_value=SimpleNamespace(accepted=True, source_record_id="gap", idempotent=False))
    monkeypatch.setattr(SourceIngester, "ingest_source_alert", ingest)
    monkeypatch.setattr(deps, "get_event_service", AsyncMock())
    monkeypatch.setattr(db_session, "get_session_factory", lambda: None)
    assert await ingest_probe_event(translate_security_event(message))
    ingest.assert_awaited_once()
    assert ingest.await_args.args[0].normalized["source_event_name"] == "COLLECTOR_GAP"

    message["source"] = {"layer": "SIGNATURE", "domain": "CODE_SIGNATURE", "eventName": "SIGNATURE_EVIDENCE"}
    message["category"] = "SYSTEM_CONTROL"
    with pytest.raises(ValueError, match="invalid signature sample"):
        await ingest_probe_event(translate_security_event(message))
    ingest.assert_awaited_once()


@pytest.mark.asyncio
async def test_postgres_ingest_ack_and_replay(frames, monkeypatch, tmp_path):
    from app.api.v1 import deps
    from app.db import models as orm
    from app.db import session as db_session
    from app.services.context_service import EventContextStore
    from app.services.degraded_flag_service import DegradedFlagService
    from app.services.event_service import EventService, _security_event_from_row

    url = os.environ.get("EDR_P1_4_DB_URL")
    if not url:
        pytest.skip("用 tools/test_p1_4_exec_evidence.sh --postgres 启动本机临时库")
    assert make_url(url).database == "edr_p14"
    engine = create_async_engine(url, connect_args={"timeout": 10, "command_timeout": 10})
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as connection:
            await connection.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
            await connection.run_sync(orm.Base.metadata.create_all)
        store = EventContextStore(_MemoryRedis(), factory)
        service = EventService(factory, store, degraded_flags=DegradedFlagService(store, factory))

        async def event_service():
            return service

        monkeypatch.setattr(deps, "get_event_service", event_service)
        monkeypatch.setattr(db_session, "get_session_factory", lambda: factory)
        monkeypatch.setenv("OHOS_PROBE_TOKEN", "p14-test")
        monkeypatch.setattr(server, "load_device_registry", lambda: {"p14-rk3568": "p14-device"})
        manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "initial-session.json"))
        manager.set_event_ingest_callback(ingest_probe_event, durable=True)
        messages = []
        for frame in frames:
            message = dict(frame, deliveryId=hashlib.sha256(frame["eventId"].encode()).hexdigest())
            message["deviceMac"] = device_mac("p14-device", message)
            message["mac"] = message_mac("p14-test", message)
            messages.append(message)
            assert (await manager.handle_message(message))["status"] == "ingested"
        latency = manager.get_session("p14-rk3568").alert_ingest_status()
        assert latency["recent_count"] == 0
        assert latency["rule_only_total"] == 1
        assert latency["recent_p95_event_to_commit_ms"] is None
        heartbeat = {"msgType": "HEARTBEAT", "deviceId": "p14-rk3568"}
        heartbeat["deviceMac"] = device_mac("p14-device", heartbeat)
        heartbeat["mac"] = message_mac("p14-test", heartbeat)
        assert (await manager.handle_message(heartbeat))["status"] == "ok"
        loaded = server.OhosProbeSessionManager(state_path=str(tmp_path / "initial-session.json"))
        assert loaded.get_session("p14-rk3568").alert_ingest_status() == latency
        restarted = server.OhosProbeSessionManager(state_path=str(tmp_path / "restart-session.json"))
        restarted.set_event_ingest_callback(ingest_probe_event, durable=True)
        for message in messages:
            assert (await restarted.handle_message(message))["status"] == "duplicate"
        assert restarted.get_session("p14-rk3568").alert_ingest_status()["recent_count"] == 0

        async with factory() as session:
            rows = (await session.scalars(
                select(orm.SourceObject).where(orm.SourceObject.connector_id == "p14-rk3568")
            )).all()
            # 两个冷签名只形成证据，不能各自建案。热缓存仍随下一条真实事件入库。
            assert len(rows) == 2
            by_event = {row.raw_payload["eventId"]: row for row in rows}
            original = by_event[frames[0]["eventId"]]
            cached = by_event[frames[3]["eventId"]]
            event = await session.scalar(select(orm.SecurityEvent).join(orm.SourceEventLink).where(
                orm.SourceEventLink.source_record_id == original.source_record_id
            ))
            assert event is not None
            evidence = _security_event_from_row(event).attributes["signature_evidence"]
            assert len(evidence) == 2
            hap = next(x for x in evidence if x["scope"] == "installed_hap")
            native = next(x for x in evidence if x["scope"] == "executable_path")
            assert hap["certificate_sha256"] == cached.normalized["hap_signature"]["certificate_sha256"]
            assert hap["runtime_integrity"] == "unverified" and native["fs_verity"] == "unsupported"
            assert original.normalized["command_line_signal"]["kind"] == "base64"
    finally:
        await engine.dispose()
