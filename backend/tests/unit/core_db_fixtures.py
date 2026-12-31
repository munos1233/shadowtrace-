"""PostgreSQL fixtures shared by core regression tests."""

from __future__ import annotations

import hashlib
import os
import uuid
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy import text
from sqlalchemy.engine import make_url
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.db import models
from app.models.detection_rule import DetectionRuleDefinition
from app.models.feature_snapshot import FEATURE_CONTRACT_VERSION
from app.services.detection_rule_resolver import compile_rule_definition

START = datetime(2026, 12, 1, tzinfo=UTC)
TENANT = "lab"
SCOPE = "lab"


def _rule(release, *, scope=SCOPE, max_scan=1000):
    return compile_rule_definition(
        DetectionRuleDefinition(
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
        )
    )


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


def _upload(
    seconds, *, account="acct-1", session="sess-1", tenant="lab", exception=None, quantity=128
):
    body = {
        "audit_action": "egress",
        "account": account,
        "session_id": session,
        "destination": "203.0.113.50",
        "direction": "upload",
        "upload_bytes": quantity,
        "result": "success",
        "occurred_at": (
            datetime(2026, 12, 14, tzinfo=UTC) + timedelta(seconds=seconds)
        ).isoformat(),
    }
    if exception:
        body["audit_exception"] = exception
    return tenant, "upload_audit", body


def validate_test_database_url(url: str) -> str:
    parsed = make_url(url)
    if (
        parsed.drivername != "postgresql+asyncpg"
        or parsed.database not in {"ci_test", "shadowtrace_ci", "core_test", "release_test"}
        or "database" in parsed.query
    ):
        pytest.fail("需要使用独立的 Core 测试数据库")
    return url


@asynccontextmanager
async def _isolated_schema(prefix: str):
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("EDR_OBSERVATION_PG_URL")
    if not url:
        pytest.skip("需要为 Core 关联回放设置 EDR_PROBE_TIMELINE_PG_URL")
    admin = create_async_engine(validate_test_database_url(url))
    schema = f"{prefix}_{uuid.uuid4().hex}"
    engine = create_async_engine(
        url, connect_args={"server_settings": {"search_path": f"{schema},public"}}
    )
    created = False
    try:
        async with admin.begin() as conn:
            assert await conn.scalar(text("SELECT current_database()")) == make_url(url).database
            await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public"))
            await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        async with engine.begin() as conn:
            assert await conn.scalar(text("SELECT current_schema()")) == schema
            # public 提供 vector 类型，但已迁移的公有同名表不能参与 checkfirst 判断。
            await conn.run_sync(models.Base.metadata.create_all, checkfirst=False)
            tables = await conn.scalars(
                text("SELECT tablename FROM pg_tables WHERE schemaname = current_schema()")
            )
            assert {table.name for table in models.Base.metadata.tables.values()} <= set(tables)
        yield async_sessionmaker(engine, expire_on_commit=False)
    finally:
        await engine.dispose()
        try:
            if created:
                async with admin.begin() as conn:
                    await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        finally:
            await admin.dispose()


@pytest_asyncio.fixture
async def shadow_db():
    async with _isolated_schema("seqshadow") as factory:
        yield factory


@pytest_asyncio.fixture
async def audit_db():
    async with _isolated_schema("crossdom") as factory:
        async with factory() as db, db.begin():
            db.add(
                models.SourceConnector(
                    connector_id="audit",
                    source_product="account_audit",
                    display_name="audit",
                )
            )
        yield factory
