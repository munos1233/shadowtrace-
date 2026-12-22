"""Incremental shadow sequences stay outside the source commit and do not invent account actions."""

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
from app.adapters.ohos_probe.translator import translate_security_event
from app.api.v1 import deps
from app.db import models, session
from app.detection.sequences.releases import GEO_SENSITIVE_SEQUENCE_V1 as GEO
from app.detection.sequences.releases import IDENTITY_EXFIL_SEQUENCE_V1 as EXFIL
from app.models.detection_rule import DetectionRuleDefinition
from app.models.feature_snapshot import FEATURE_CONTRACT_VERSION
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.detection_rule_resolver import compile_rule_definition
from app.services.event_service import EventService
from app.services.sequence_shadow_follow import catch_up_sequence_shadow
from tests.unit.test_ohos_probe_user_session import _MemoryRedis

START = datetime(2026, 12, 1, tzinfo=UTC)
TENANT = "lab"
SCOPE = "lab"


def _rule(release, *, scope=SCOPE, max_scan=1000):
    return compile_rule_definition(DetectionRuleDefinition(
        rule_id=release.sequence_id,
        rule_version=1,
        operator="event_sequence",
        feature_contract_version=FEATURE_CONTRACT_VERSION,
        detection_scope_id=scope,
        window_kind="7d",
        group_key_fields=["entity_type", "entity_id"],
        threshold=len(release.sequence_steps),
        severity="high",
        match_criteria=release.as_match_criteria(),
        max_observation_scan=max_scan,
    ))


def _package(package_id, rules):
    digest = hashlib.sha256(package_id.encode()).hexdigest()
    return models.DetectionRulePackage(
        package_id=package_id,
        source_tenant_id=TENANT,
        package_version=1,
        runtime_state="shadow_active",
        rules=[rule.model_dump(mode="json") for rule in rules],
        provenance={"author": "p1-3"},
        content_hash=digest,
        idempotency_key=f"{TENANT}:{package_id}",
        schema_version="1.0",
    )


def _observation(key, seconds, step, *, user=None, host_first=False, ingested_at=None, scope=SCOPE):
    at = START + timedelta(seconds=seconds)
    refs = []
    if user:
        refs.append({"entity_type": "user", "entity_id": user, "role": "subject"})
    refs.append({"entity_type": "host", "entity_id": "dev", "role": "device"})
    if host_first:
        refs.reverse()
    digest = hashlib.sha256(key.encode()).hexdigest()
    return models.BehaviorObservation(
        observation_id=key,
        source_tenant_id=TENANT,
        detection_scope_id=scope,
        source_product="fixture",
        connector_id="lab",
        source_kind="alert",
        source_object_id=key,
        source_revision=1,
        source_ref={
            "source_product": "fixture",
            "connector_id": "lab",
            "source_kind": "alert",
            "source_object_id": key,
            "source_revision": 1,
        },
        observed_at=at,
        ingested_at=ingested_at or at,
        entity_refs=refs,
        action=step.get("action"),
        category=step.get("category"),
        normalized_attributes={},
        schema_version="1.0",
        projection_schema_version="1.0",
        content_hash=digest,
        observation_hash=digest,
        idempotency_key=key,
        provenance={"source_record_id": key},
    )


@pytest_asyncio.fixture
async def shadow_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("EDR_OBSERVATION_PG_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for the sequence shadow fixture")
    admin = create_async_engine(url)
    schema = f"seqshadow_{uuid.uuid4().hex}"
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


async def _counts(factory, scope=None):
    async with factory() as db:
        candidate_filters = []
        error_filters = []
        if scope is not None:
            candidate_filters.append(models.CandidateDetection.detection_scope_id == scope)
        return (
            await db.scalar(select(func.count()).select_from(models.CandidateDetection).where(*candidate_filters)),
            await db.scalar(select(func.count()).select_from(models.DetectionRuleRuntimeError).where(*error_filters)),
            await db.scalar(select(func.count()).select_from(models.SequenceWeakContext)),
            await db.scalar(select(func.count()).select_from(models.DetectionRulePackage)),
        )


@pytest.mark.asyncio
async def test_incremental_shadow_sequences(shadow_db):
    login, access = GEO.sequence_steps
    assert (await catch_up_sequence_shadow(shadow_db))["packages"] == 0
    assert (await _counts(shadow_db))[3] == 0

    async with shadow_db() as db, db.begin():
        db.add(_package("pkg-identity", [_rule(GEO), _rule(EXFIL)]))
        db.add(_observation("a", 0, login, user="alice"))
    first = await catch_up_sequence_shadow(shadow_db)
    assert first["candidates"] == 0

    async with shadow_db() as db, db.begin():
        db.add(_observation(
            "recent", GEO.max_step_gap_seconds + 1, login, user="alice",
            ingested_at=START + timedelta(hours=2),
        ))
        db.add(_observation(
            "late", GEO.max_step_gap_seconds + 61, access, user="alice",
            ingested_at=START + timedelta(hours=3),
        ))
    assert (await catch_up_sequence_shadow(shadow_db))["candidates"] == 1
    assert (await catch_up_sequence_shadow(shadow_db))["candidates"] == 0
    assert (await _counts(shadow_db, SCOPE))[0] == 1

    async with shadow_db() as db, db.begin():
        db.add(_observation(
            "u1", 10, login, user="alice", host_first=True,
            ingested_at=START + timedelta(days=3),
        ))
        db.add(_observation(
            "u2", 70, access, user="bob", host_first=True,
            ingested_at=START + timedelta(days=3, minutes=1),
        ))
        db.add(_observation(
            "fork", 80, {"action": "fork", "category": "process"},
            ingested_at=START + timedelta(days=3, minutes=2),
        ))
        db.add(_observation(
            "connect", 90, {"action": "connect", "category": "network"},
            ingested_at=START + timedelta(days=3, minutes=3),
        ))
    await catch_up_sequence_shadow(shadow_db)
    candidates, _, weak, _ = await _counts(shadow_db, SCOPE)
    assert candidates == 1 and weak == 1

    async with shadow_db() as db, db.begin():
        db.add(_package("pkg-overflow", [_rule(GEO, scope="overflow", max_scan=2)]))
        db.add(_observation("over-login", 0, login, user="alice", scope="overflow", ingested_at=START))
        db.add(_observation("over-access", 0, access, user="alice", scope="overflow", ingested_at=START))
    overflow = await catch_up_sequence_shadow(shadow_db)
    assert overflow["errors"] == 1
    assert (await _counts(shadow_db, "overflow"))[0] == 0


@pytest.mark.asyncio
async def test_source_commit_does_not_wait_for_detection(shadow_db, monkeypatch, tmp_path):
    def explode(_factory):
        raise RuntimeError("detection unavailable")

    monkeypatch.setattr("app.services.sequence_shadow_follow.schedule_sequence_shadow", explode)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    store = EventContextStore(_MemoryRedis(), shadow_db)
    service = EventService(shadow_db, store, degraded_flags=DegradedFlagService(store, shadow_db))

    async def event_service():
        return service

    monkeypatch.setattr(deps, "get_event_service", event_service)
    monkeypatch.setattr(session, "get_session_factory", lambda: shadow_db)
    gateway = OhosProbeSessionManager(state_path=str(tmp_path / "session.json"))
    gateway.set_event_ingest_callback(ingest_probe_event, durable=True)
    message = {
        "msgType": "SECURITY_EVENT",
        "deviceId": "board",
        "eventId": "fork-ack",
        "timestampMs": 1_780_000_000_000,
        "category": "A1_PROCESS",
        "source": {"layer": "KERNEL_NETLINK", "domain": "PROC", "eventName": "PROC_FORK"},
        "subject": {"pid": 7, "startTicks": 11},
        "detection": {"severity": "LOW"},
    }
    result = await gateway.handle_message(message, conn_token="board")
    assert result["status"] == "ingested"
    async with shadow_db() as db:
        assert await db.scalar(select(func.count()).select_from(models.SourceObject)) == 1
        assert await db.scalar(select(func.count()).select_from(models.CandidateDetection)) == 0
