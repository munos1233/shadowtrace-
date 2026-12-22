"""New probe records split into telemetry or one security event, with a closed action vocabulary."""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
import pytest_asyncio
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.adapters.ohos_probe.runtime import ingest_probe_event
from app.adapters.ohos_probe.server import OhosProbeSessionManager
from app.adapters.ohos_probe.translator import build_source_alert, translate_security_event
from app.api.v1 import deps
from app.core.errors import ValidationError
from app.db import models, session
from app.ingestion.probe_telemetry import requires_security_event
from app.services import event_alert_groups as board
from app.services.behavior_observation_resolver import build_behavior_observation
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_service import EventService
from tests.unit.test_ohos_probe_user_session import _MemoryRedis

BOOT = "11111111-2222-3333-4444-555555555555"


def _frame(name, event_name, *, ms=1_780_000_000_000, severity="LOW", detection=None, payload=None,
           subject=None, category="A1_PROCESS"):
    body = {
        "msgType": "SECURITY_EVENT",
        "deviceId": "board",
        "bootId": BOOT,
        "eventId": name,
        "timestampMs": ms,
        "category": category,
        "source": {"layer": "KERNEL_NETLINK", "domain": "PROC", "eventName": event_name},
        "subject": {"pid": 101, "startTicks": 50, "execGen": 2, "bundleName": "app.shared"} | (subject or {}),
        "payload": payload or {},
        "detection": {"severity": severity, "iocMatched": False} | (detection or {}),
    }
    return body


def _row(normalized, product="ohos_edr_probe"):
    now = datetime(2026, 1, 1, tzinfo=UTC)
    return SimpleNamespace(
        source_kind="alert",
        source_product=product,
        source_tenant_id="ohos",
        connector_id="board",
        source_object_id="obj",
        source_object_type=None,
        current_state_version=1,
        source_record_id="row",
        raw_payload_hash=None,
        current_concurrency_token=None,
        normalized=normalized,
        source_updated_at=now,
        ingested_at=now,
    )


def test_closed_vocabulary_does_not_invent_account_actions():
    executed = build_source_alert(translate_security_event(_frame("exec", "PROC_EXEC")))
    connected = build_source_alert(translate_security_event(
        _frame("net", "NET_CONNECT", category="A3_NETWORK", payload={"remoteIp": "192.0.2.10"})
    ))
    assert executed.normalized["action"] == "execute"
    assert executed.normalized["category"] == "process"
    assert connected.normalized["action"] == "connect"
    assert connected.normalized["action"] != "egress"
    assert "login" not in (executed.normalized["action"], connected.normalized["action"])
    fork = build_source_alert(translate_security_event(_frame("fork", "PROC_FORK")))
    assert requires_security_event(fork.normalized) is False
    high = build_source_alert(translate_security_event(_frame("high", "PROC_EXEC", severity="HIGH")))
    assert requires_security_event(high.normalized) is True
    ioc = build_source_alert(translate_security_event(
        _frame("ioc", "PROC_EXEC", detection={"iocMatched": True, "ruleId": "rule-1"})
    ))
    assert requires_security_event(ioc.normalized) is True


def test_process_roles_and_legacy_host_are_not_promoted_to_users():
    trusted = build_behavior_observation(
        row=_row({
            "hostname": "board",
            "source_event_name": "PROC_EXEC",
            "action": "execute",
            "category": "process",
            "boot_id": BOOT,
            "pid": 101,
            "process_start_ticks": 50,
            "process_exec_generation": 2,
            "subject_observation": "kernel_event",
            "path": "/data/local/tmp/a",
            "dst_ip": "192.0.2.10",
        }),
        detection_scope_id="scope",
    )
    roles = {item.role: item for item in trusted.entity_refs}
    assert roles["device"].entity_type == "device"
    assert roles["subject"].entity_id == f"{BOOT}:101:50:2"
    assert roles["object"].entity_id == "/data/local/tmp/a"
    assert roles["destination"].entity_id == "192.0.2.10"
    assert "user" not in {item.entity_type for item in trusted.entity_refs}

    candidate = build_behavior_observation(
        row=_row({
            "hostname": "board",
            "source_event_name": "PROC_EXEC",
            "action": "execute",
            "category": "process",
            "boot_id": BOOT,
            "pid": 101,
            "process_start_ticks": 50,
            "subject_observation": "fd_candidate",
        }),
        detection_scope_id="scope",
    )
    assert {item.role for item in candidate.entity_refs if item.entity_type == "process"} == {"candidate"}

    incomplete = build_behavior_observation(
        row=_row({
            "hostname": "board",
            "source_event_name": "PROC_EXEC",
            "action": "execute",
            "category": "process",
            "pid": 101,
            "subject_observation": "kernel_event",
        }),
        detection_scope_id="scope",
    )
    assert all(item.entity_type != "process" for item in incomplete.entity_refs)

    legacy = build_behavior_observation(
        row=_row({"hostname": "old-host"}, product="other"),
        detection_scope_id="scope",
    )
    assert [item.entity_type for item in legacy.entity_refs] == ["host"]
    with pytest.raises(ValidationError, match="empty_probe_action"):
        build_behavior_observation(
            row=_row({"hostname": "board", "source_event_name": "UNMAPPED"}),
            detection_scope_id="scope",
        )


@pytest_asyncio.fixture
async def probe_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("EDR_OBSERVATION_PG_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for the probe telemetry fixture")
    admin = create_async_engine(url)
    schema = f"telemetry_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(
        url, connect_args={"server_settings": {"search_path": f"{schema},public"}}
    )
    try:
        async with engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


async def _send(factory, message, monkeypatch, tmp_path):
    store = EventContextStore(_MemoryRedis(), factory)
    service = EventService(factory, store, degraded_flags=DegradedFlagService(store, factory))

    async def event_service():
        return service

    monkeypatch.setattr(deps, "get_event_service", event_service)
    monkeypatch.setattr(session, "get_session_factory", lambda: factory)
    gateway = OhosProbeSessionManager(state_path=str(tmp_path / f"{uuid.uuid4().hex}.json"))
    gateway.set_event_ingest_callback(ingest_probe_event, durable=True)
    return await gateway.handle_message(message, conn_token="board")


@pytest.mark.asyncio
async def test_forks_stay_telemetry_until_one_object_is_promoted(probe_db, monkeypatch, tmp_path):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    first = await _send(probe_db, _frame("fork-a", "PROC_FORK"), monkeypatch, tmp_path)
    second = await _send(probe_db, _frame("fork-b", "PROC_FORK", ms=1_780_000_000_100), monkeypatch, tmp_path)
    assert first["status"] == second["status"] == "ingested"
    again = await _send(probe_db, _frame("fork-a", "PROC_FORK"), monkeypatch, tmp_path)
    assert again["status"] == "duplicate"

    async def counts():
        async with probe_db() as db:
            return (
                await db.scalar(select(func.count()).select_from(models.SourceObject)),
                await db.scalar(select(func.count()).select_from(models.BehaviorObservation)),
                await db.scalar(select(func.count()).select_from(models.SecurityEvent)),
            )

    sources, observations, events = await counts()
    assert (sources, observations, events) == (2, 2, 0)
    replay_sources, replay_observations, replay_events = await counts()
    assert (replay_sources, replay_observations, replay_events) == (2, 2, 0)

    async with probe_db() as db:
        observation = (await db.scalars(select(models.BehaviorObservation))).first()
        assert observation is not None
        assert observation.action == "fork" and observation.category == "process"
        assert observation.normalized_attributes["source_event_name"] == "PROC_FORK"
        assert {item["role"] for item in observation.entity_refs} >= {"device", "subject"}

    promoted = await _send(probe_db, _frame(
        "fork-a", "PROC_EXEC", ms=1_780_000_001_000, severity="LOW",
        detection={"iocMatched": True, "ruleId": "ioc-1"},
    ), monkeypatch, tmp_path)
    assert promoted["status"] == "ingested"
    repeated = await _send(probe_db, _frame(
        "fork-a", "PROC_EXEC", ms=1_780_000_001_000, severity="LOW",
        detection={"iocMatched": True, "ruleId": "ioc-1"},
    ), monkeypatch, tmp_path)
    assert repeated["status"] == "duplicate"
    async with probe_db() as db:
        assert await db.scalar(select(func.count()).select_from(models.SecurityEvent)) == 1
        assert await db.scalar(select(func.count()).select_from(models.SourceObject)) == 2
        alerts = await board.list_groups(db, None, board.GroupFilters(category="alerts"))
        telemetry = await board.list_groups(db, None, board.GroupFilters(category="telemetry"))
        raw = await board.list_raw_sources(db, None, board.BoardFilters())
    assert {item.event_name for item in alerts.items} == {"PROC_EXEC"}
    assert alerts.total == 1
    assert {item.event_name for item in telemetry.items} == {"PROC_FORK"}
    assert telemetry.total >= 1
    assert {item.event_name for item in raw.items} == {"PROC_FORK", "PROC_EXEC"}
    assert any(item.security_event_id is None for item in raw.items)
    assert any(item.security_event_id for item in raw.items)
