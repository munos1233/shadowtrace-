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


@pytest.fixture
def frames():
    path = os.environ.get("EDR_P1_2_EVENTS")
    if not path:
        pytest.skip("run tools/test_p1_2_hisysevent.sh to build the probe frames")
    return [json.loads(line) for line in Path(path).read_text().splitlines()]


def test_probe_frames_project_typed_user_context(frames):
    expected = {
        "OS_ACCOUNT_SWITCH": {"user_id": 101, "previous_user_id": 100},
        "OS_ACCOUNT_LIFE_CYCLE": {"user_id": 102, "account_operation": "create"},
        "DISTRIBUTED_ACCOUNT_CHANGE": {
            "user_id": 101, "account_operation_code": 2, "previous_state": 0, "new_state": 1,
        },
        "SCREEN_LOCKED": {"user_id": 101, "user_context_source": "ces.want.userId"},
        "SCREEN_UNLOCKED": {"user_id": 101, "user_context_source": "ces.want.userId"},
    }
    for frame in frames[:5]:
        translated = translate_security_event(frame)
        assert translated.accepted and not translated.auto_investigate
        alert = build_source_alert(translated)
        assert alert.normalized["audit_only"] is True and alert.normalized["event_type"] == "A9_SYS_LOG"
        name = frame["source"]["eventName"]
        for field, value in expected.pop(name).items():
            assert alert.normalized[field] == value
    assert not expected
    for frame, user_id in zip(frames[5:], [100, 101], strict=True):
        assert build_source_alert(translate_security_event(frame)).normalized["user_id"] == user_id

    invalid = dict(frames[0], payload={"userId": True, "user_id": 100, "previousUserId": "101"})
    attrs = translate_security_event(invalid).normalized_attributes
    assert "user_id" not in attrs and "previous_user_id" not in attrs


class _MemoryRedis:
    def __init__(self):
        self.fields = {}

    async def ping(self):
        return True

    def get_client(self):
        return self

    async def hset(self, key, *, mapping):
        self.fields.setdefault(key, {}).update(mapping)

    async def hget(self, key, field):
        return self.fields.get(key, {}).get(field)

    async def rpush(self, key, value):
        pass


@pytest.mark.asyncio
async def test_user_session_frames_commit_and_replay_idempotently(frames, monkeypatch, tmp_path):
    from app.api.v1 import deps
    from app.db import models as orm
    from app.db import session as db_session
    from app.services.context_service import EventContextStore
    from app.services.degraded_flag_service import DegradedFlagService
    from app.services.event_service import EventService

    url = os.environ.get("EDR_P1_2_DB_URL")
    if not url:
        pytest.skip("run tools/test_p1_2_hisysevent.sh --postgres for an isolated PostgreSQL")
    assert make_url(url).database == "edr_p12"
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
        monkeypatch.setenv("OHOS_PROBE_TOKEN", "p12-test")
        monkeypatch.setattr(server, "load_device_registry", lambda: {"p12-rk3568": "p12-device"})
        manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "initial-session.json"))
        manager.set_event_ingest_callback(ingest_probe_event, durable=True)
        signed = []
        for frame in frames:
            delivery_id = hashlib.sha256(frame["eventId"].encode()).hexdigest()
            message = dict(frame, deliveryId=delivery_id)
            message["deviceMac"] = device_mac("p12-device", message)
            message["mac"] = message_mac("p12-test", message)
            signed.append(message)
            result = await manager.handle_message(message)
            assert result["status"] == "ingested", result

        restarted = server.OhosProbeSessionManager(state_path=str(tmp_path / "restart-session.json"))
        restarted.set_event_ingest_callback(ingest_probe_event, durable=True)
        for message in signed[:5]:
            assert (await restarted.handle_message(message))["status"] == "duplicate"

        async with factory() as session:
            sources = (await session.scalars(
                select(orm.SourceObject).where(orm.SourceObject.connector_id == "p12-rk3568")
            )).all()
            assert len(sources) == len(frames)
            by_name = {row.normalized["source_event_name"]: row for row in sources}
            assert by_name["OS_ACCOUNT_SWITCH"].normalized["previous_user_id"] == 100
            assert by_name["OS_ACCOUNT_LIFE_CYCLE"].normalized["account_operation"] == "create"
            assert by_name["DISTRIBUTED_ACCOUNT_CHANGE"].normalized["new_state"] == 1
            for frame in frames[:5]:
                name = frame["source"]["eventName"]
                row = by_name[name]
                assert row.normalized["user_id"] == frame["payload"]["userId"]
                assert row.normalized["audit_only"] is True
                assert row.raw_payload["payload"] == frame["payload"]
                assert "mac" not in row.raw_payload and "deliveryId" not in row.raw_payload
                assert row.normalized["user_id"] == frame["payload"]["userId"]
                if "previousUserId" in frame["payload"]:
                    assert row.normalized["previous_user_id"] == frame["payload"]["previousUserId"]
                event = await session.scalar(select(orm.SecurityEvent).join(orm.SourceEventLink).where(
                    orm.SourceEventLink.source_record_id == row.source_record_id
                ))
                # 账号审计是遥测，不升成 new 的安全事件。身份仍留在来源上。
                assert event is None
    finally:
        await engine.dispose()
