"""PostgreSQL fixtures shared by core regression tests."""

from __future__ import annotations

import hashlib
import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db import models
from app.models.detection_rule import DetectionRuleDefinition
from app.models.feature_snapshot import FEATURE_CONTRACT_VERSION
from app.services.detection_rule_resolver import compile_rule_definition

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
        provenance={"author": "core"},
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


def _upload(seconds, *, account="acct-1", session="sess-1", tenant="lab", exception=None, quantity=128):
    body = {
        "audit_action": "egress",
        "account": account,
        "session_id": session,
        "destination": "203.0.113.50",
        "direction": "upload",
        "upload_bytes": quantity,
        "result": "success",
        "occurred_at": (datetime(2026, 12, 14, tzinfo=UTC) + timedelta(seconds=seconds)).isoformat(),
    }
    if exception:
        body["audit_exception"] = exception
    return tenant, "upload_audit", body


def _url() -> str | None:
    return os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("EDR_OBSERVATION_PG_URL")


@pytest_asyncio.fixture
async def shadow_db():
    url = _url()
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


@pytest_asyncio.fixture
async def audit_db():
    url = _url()
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for the cross-domain fixture")
    admin = create_async_engine(url)
    schema = f"crossdom_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(
        url, connect_args={"server_settings": {"search_path": f"{schema},public"}}
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(models.Base.metadata.create_all)
        async with factory() as db, db.begin():
            db.add(
                models.SourceConnector(
                    connector_id="audit",
                    source_product="account_audit",
                    display_name="audit",
                )
            )
        yield factory
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()
