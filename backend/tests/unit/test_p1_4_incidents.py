"""Cases follow file identity and execution generation, not proximity or a shared directory prefix."""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.adapters.ohos_probe.runtime import ingest_probe_event
from app.adapters.ohos_probe.server import OhosProbeSessionManager
from app.api.v1 import deps
from app.db import models, session
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_service import EventService
from app.services.probe_incident_assembler import assemble_probe_incidents
from tests.unit.test_ohos_probe_user_session import _MemoryRedis

START = datetime(2026, 12, 14, tzinfo=UTC)
BOOT = "11111111-2222-3333-4444-555555555555"
OTHER_BOOT = "77777777-2222-3333-4444-555555555555"
TENANT = "lab"


def _obs(key, kind, path, seconds, *, boot=BOOT, pid=40, ticks=100, generation=1,
         observation="kernel_event", timing=None, remote=None):
    names = {"write": "FILE_CLOSE_WRITE", "exec": "PROC_EXEC", "connect": "TCP_CONNECTION"}
    actions = {"write": "close_write", "exec": "execute", "connect": "connect"}
    at = START + timedelta(seconds=seconds)
    digest = hashlib.sha256(key.encode()).hexdigest()
    attrs = {
        "source_event_name": names[kind],
        "file_path": path,
        "exe_path": path,
        "boot_id": boot,
        "pid": pid,
        "process_start_ticks": ticks,
        "process_exec_generation": generation,
        "subject_observation": observation,
    }
    if kind == "connect":
        attrs["state"] = "ESTABLISHED"
    if timing:
        attrs["process_identity_timing"] = timing
    if remote:
        attrs["remote_ip"] = remote
    return models.BehaviorObservation(
        observation_id=key,
        source_tenant_id=TENANT,
        detection_scope_id="lab",
        source_product="fixture",
        connector_id="board",
        source_kind="alert",
        source_object_id=key,
        source_revision=1,
        source_ref={
            "source_product": "fixture", "connector_id": "board", "source_kind": "alert",
            "source_object_id": key, "source_revision": 1,
        },
        observed_at=at,
        ingested_at=at,
        entity_refs=[],
        action=actions[kind],
        category="process" if kind != "write" else "file",
        normalized_attributes=attrs,
        schema_version="1.0",
        projection_schema_version="1.0",
        content_hash=digest,
        observation_hash=digest,
        idempotency_key=key,
        provenance={"source_record_id": key},
    )


@pytest_asyncio.fixture
async def incident_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("EDR_OBSERVATION_PG_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for the incident fixture")
    admin = create_async_engine(url)
    schema = f"incident_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": f"{schema},public"}})
    try:
        async with engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


@pytest.mark.asyncio
async def test_same_file_and_generation_form_one_case(incident_db):
    path = "/data/local/tmp/payload"
    async with incident_db() as db, db.begin():
        db.add_all([
            _obs("connect", "connect", path, 50, remote="192.0.2.10"),
            _obs("write", "write", "/data/local/tmp/sub/../payload", 0),
            _obs("exec", "exec", path, 30),
        ])
        db.add(models.SecurityEvent(
            event_id="evt-exec",
            event_type="A1_PROCESS",
            title="exec",
            status="new",
            creation_source_ref={"source_object_id": "exec", "source_tenant_id": TENANT, "connector_id": "board"},
        ))
    assert (await assemble_probe_incidents(incident_db))["created"] == 1
    again = await assemble_probe_incidents(incident_db)
    assert again["created"] == 0 and again["updated"] == 1
    async with incident_db() as db:
        rows = list(await db.scalars(select(models.ProbeIncident)))
        assert len(rows) == 1
        case = rows[0]
        assert case.file_path == path
        assert [step["relation"] for step in case.timeline] == ["同一文件", "同一执行代次", "首次非回环连接"]
        assert [step["action"] for step in case.timeline] == ["close_write", "execute", "connect"]
        assert {step["object_path"] for step in case.timeline} == {path}
        assert {step["subject_strength"] for step in case.timeline} == {"可信执行代次"}
        rendered = repr(case.timeline)
        assert "egress" not in rendered and "外传" not in rendered and "导致" not in rendered
        assert "敏感" not in case.title
        assert case.security_event_ids == ["evt-exec"]
        event = await db.get(models.SecurityEvent, "evt-exec")
        assert event is not None and event.status == "new"
        assert await db.scalar(select(func.count()).select_from(models.SecurityEvent)) == 1
        assert await db.scalar(select(func.count()).select_from(models.ProbeIncident)) == 1


@pytest.mark.asyncio
async def test_missing_connect_and_rejected_pairs(incident_db):
    async with incident_db() as db, db.begin():
        db.add_all([
            _obs("solo-write", "write", "/data/local/tmp/solo", 0),
            _obs("solo-exec", "exec", "/data/local/tmp/solo", 20),
            _obs("other-write", "write", "/data/local/tmp/a", 0),
            _obs("other-exec", "exec", "/data/local/tmp/b", 10),
            _obs("reuse-write", "write", "/data/local/tmp/reuse", 0, ticks=100),
            _obs("reuse-exec", "exec", "/data/local/tmp/reuse", 10, ticks=200),
            _obs("boot-write", "write", "/data/local/tmp/boot", 0, boot=BOOT),
            _obs("boot-exec", "exec", "/data/local/tmp/boot", 10, boot=OTHER_BOOT),
            _obs("fd-write", "write", "/data/local/tmp/fd", 0, observation="fd_candidate"),
            _obs("fd-exec", "exec", "/data/local/tmp/fd", 10, observation="fd_candidate"),
            _obs("backup-write", "write", "/data/local/tmp/payload.bin", 0),
            _obs("backup-exec", "exec", "/data/local/tmp/backup/updater", 10),
            _obs("loop-write", "write", "/data/local/tmp/loop", 0, pid=9, ticks=9, generation=2),
            _obs("loop-exec", "exec", "/data/local/tmp/loop", 10, pid=9, ticks=9, generation=2),
            _obs("loop-connect", "connect", "/data/local/tmp/loop", 20, pid=9, ticks=9, generation=2, remote="127.0.0.1"),
            _obs("solo-foreign", "connect", "/data/local/tmp/solo", 30, pid=99, ticks=99, generation=9, remote="192.0.2.20"),
            _obs("edge-write", "write", "/data/local/tmp/edge", 0, pid=3, ticks=3, generation=3),
            _obs("edge-exec", "exec", "/data/local/tmp/edge", 60, pid=3, ticks=3, generation=3),
            _obs("edge-connect", "connect", "/data/local/tmp/edge", 120, pid=3, ticks=3, generation=3, remote="192.0.2.30"),
            _obs("late-write", "write", "/data/local/tmp/late", 0, pid=4, ticks=4, generation=4),
            _obs("late-exec", "exec", "/data/local/tmp/late", 61, pid=4, ticks=4, generation=4),
            _obs("gen-write", "write", "/data/local/tmp/gen", 0, pid=5, ticks=5, generation=1),
            _obs("gen-exec", "exec", "/data/local/tmp/gen", 10, pid=5, ticks=5, generation=2),
            _obs("live-write", "write", "/data/local/tmp/live", 0, timing="live_lookup"),
            _obs("live-exec", "exec", "/data/local/tmp/live", 10, timing="live_lookup"),
            _obs("gap-write", "write", "/data/local/tmp/gapboot", 0, pid=6, ticks=6, generation=1),
            _obs("gap-exec", "exec", "/data/local/tmp/gapboot", 10, pid=6, ticks=6, generation=1, boot=""),
            _obs("upgrade-write", "write", "/data/local/tmp/upgrade/pkg.tar", 0, pid=8, ticks=8, generation=1),
            _obs("upgrade-exec", "exec", "/data/local/tmp/upgrade/installer", 5, pid=8, ticks=8, generation=1),
        ])
    await assemble_probe_incidents(incident_db)
    async with incident_db() as db:
        rows = list(await db.scalars(select(models.ProbeIncident)))
        by_path = {row.file_path: row for row in rows}
        assert set(by_path) == {"/data/local/tmp/solo", "/data/local/tmp/loop", "/data/local/tmp/edge"}
        solo = by_path["/data/local/tmp/solo"]
        assert solo.evidence_strength == "connect_unverified"
        assert solo.missing_steps == ["外联未证实"]
        assert any(
            step["relation"] == "缺失步骤" and step["detail"] == "外联未证实" and step["source_id"] is None
            for step in solo.timeline
        )
        assert all(step["action"] != "connect" for step in solo.timeline)
        assert by_path["/data/local/tmp/loop"].evidence_strength == "connect_unverified"
        assert [step["relation"] for step in by_path["/data/local/tmp/edge"].timeline] == [
            "同一文件", "同一执行代次", "首次非回环连接",
        ]
        pending = list(await db.scalars(select(models.ProbePendingCorrelation)))
        assert {row.reason for row in pending} == {"fd_candidate", "live_lookup", "missing_generation"}
        assert {row.file_path for row in pending if row.reason == "fd_candidate"} == {"/data/local/tmp/fd"}


@pytest.mark.asyncio
async def test_source_commit_does_not_wait_for_a_case(incident_db, monkeypatch, tmp_path):
    def explode(_factory):
        raise RuntimeError("incident assembly unavailable")

    monkeypatch.setattr("app.services.probe_incident_assembler.schedule_probe_incidents", explode)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    store = EventContextStore(_MemoryRedis(), incident_db)
    service = EventService(incident_db, store, degraded_flags=DegradedFlagService(store, incident_db))

    async def event_service():
        return service

    monkeypatch.setattr(deps, "get_event_service", event_service)
    monkeypatch.setattr(session, "get_session_factory", lambda: incident_db)
    gateway = OhosProbeSessionManager(state_path=str(tmp_path / "session.json"))
    gateway.set_event_ingest_callback(ingest_probe_event, durable=True)
    message = {
        "msgType": "SECURITY_EVENT", "deviceId": "board", "eventId": "fork-case",
        "timestampMs": 1_780_000_000_000, "category": "A1_PROCESS",
        "source": {"layer": "KERNEL_NETLINK", "domain": "PROC", "eventName": "PROC_FORK"},
        "subject": {"pid": 7, "startTicks": 11}, "detection": {"severity": "LOW"},
    }
    assert (await gateway.handle_message(message, conn_token="board"))["status"] == "ingested"
    async with incident_db() as db:
        assert await db.scalar(select(func.count()).select_from(models.SourceObject)) == 1
        assert await db.scalar(select(func.count()).select_from(models.ProbeIncident)) == 0
