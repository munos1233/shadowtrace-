"""Batch 2A B2: event publication consistency, migration 0089, backfill and OHOS preservation."""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta
from importlib import import_module
from unittest.mock import AsyncMock

import pytest
import pytest_asyncio
from alembic.migration import MigrationContext
from alembic.operations import Operations
from pydantic import ValidationError
from sqlalchemy import func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.core.config import Settings
from app.db import models as m
from app.db.backfill_event_publications import publication_page
from app.ingestion.source_ingester import SourceIngester
from app.models.enums import EventType, Severity, SourceDisposition, SourceObjectKind
from app.models.source import SourceLog, SourceReference
from app.services.auto_investigate_policy import AutoInvestigatePolicyService
from app.services.context_service import EventContextStore
from app.services.degraded_flag_service import DegradedFlagService
from app.services.event_evidence import primary_reference, response_source
from app.services.event_service import EventService, IngestableSource
from app.services.evidence_projection import EvidenceProjection, EvidenceQueryScope
from app.services.investigation_intent_service import (
    InvestigationIntentService,
    resolve_response_link_role,
)

START = datetime(2026, 12, 20, tzinfo=UTC)


@pytest_asyncio.fixture
async def pub_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("DATABASE_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for B2 publication tests")
    admin = create_async_engine(url)
    schema = f"pub_b2_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(
        url, connect_args={"server_settings": {"search_path": f"{schema},public"}}
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    try:
        async with engine.begin() as conn:
            await conn.run_sync(m.Base.metadata.create_all)
        yield factory
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


def _make_store(factory):
    store = AsyncMock(spec=EventContextStore)
    store.sync_source_publication.return_value = True
    store.init_context.return_value = AsyncMock(initialized=True, redis_ok=True)
    store.set.return_value = AsyncMock(redis_ok=True)
    store.get.return_value = None
    store.delete_cached_context.return_value = None
    return store


def _make_service(factory, store, *, auto_enabled=False):
    settings = Settings(
        APP_ENV="test",
        SOURCE_MODE="mock_xdr",
        AUTO_INVESTIGATE_ENABLED=auto_enabled,
        AUTO_INVESTIGATE_MIN_SEVERITY="medium",
        LLM_MODE="mock",
        SIMULATION_ENABLED=True,
    )
    policy = AutoInvestigatePolicyService(settings)
    intents = InvestigationIntentService(factory, settings=settings, policy=policy)
    intents.schedule_dispatch = lambda **kw: None
    degraded = DegradedFlagService(store, factory)
    events = EventService(
        factory,
        store,
        degraded_flags=degraded,
        investigation_intent=intents,
    )
    return events, intents, policy, settings


def _ref(
    kind: SourceObjectKind,
    object_id: str,
    *,
    connector: str = "conn-a",
    product: str = "mock_xdr",
    tenant: str = "lab",
    token: str = "t1",
    updated_at: datetime | None = None,
    parent_id: str | None = None,
    object_type: str | None = None,
) -> SourceReference:
    return SourceReference(
        source_kind=kind,
        source_product=product,
        source_tenant_id=tenant,
        connector_id=connector,
        source_object_id=object_id,
        source_object_type=object_type,
        parent_source_object_id=parent_id,
        source_disposition=SourceDisposition.PENDING,
        source_concurrency_token=token,
        source_updated_at=updated_at or START,
    )


def test_source_log_rejects_non_bool_withdrawn():
    ref = _ref(SourceObjectKind.LOG, "log-1")
    with pytest.raises(ValidationError):
        SourceLog(reference=ref, normalized={"withdrawn": "yes"})
    ok = SourceLog(reference=ref, normalized={"withdrawn": True})
    assert ok.normalized["withdrawn"] is True


@pytest.mark.asyncio
async def test_primary_update_republishes_and_expires_pending_approval(pub_db):
    store = _make_store(pub_db)
    events, _intents, _policy, _settings = _make_service(pub_db, store)
    first = await events.ingest_source_object(
        IngestableSource(
            reference=_ref(SourceObjectKind.ALERT, "a-1", token="v1", updated_at=START),
            title="Initial low alert",
            description="v1",
            event_type=EventType.A1_PROCESS,
            severity=Severity.LOW,
            normalized={"hostname": "host-1", "severity": "low"},
            source_type="mock_xdr",
        )
    )
    async with pub_db() as db, db.begin():
        ev = await db.get(m.SecurityEvent, first.event_id)
        assert ev.published_source_version == 1
        assert len(ev.evidence_digest) == 64
        v1 = ev.investigation_version
        db.add(
            m.Action(
                action_id="act-draft-1",
                event_id=first.event_id,
                plan_revision=1,
                action_fingerprint="fp-draft-1",
                action_category="response",
                action_name="isolate_host",
                tool_name="isolate_host",
                action_level="l3",
                status="waiting_approval",
                idempotency_key="draft-1",
            )
        )
        await db.flush()
        db.add(
            m.ApprovalRecordORM(
                approval_id="apr-draft-1",
                action_id="act-draft-1",
                event_id=first.event_id,
                plan_revision=1,
                approval_cycle=1,
                required_level="l3",
                decision="require_approval",
                detail={"manual_draft": {"target": "host-1"}},
            )
        )

    updated = await events.ingest_source_object(
        IngestableSource(
            reference=_ref(
                SourceObjectKind.ALERT,
                "a-1",
                token="v2",
                updated_at=START + timedelta(seconds=10),
            ),
            title="Escalated high alert",
            description="v2",
            event_type=EventType.A1_PROCESS,
            severity=Severity.HIGH,
            normalized={"hostname": "host-2", "severity": "high"},
            source_type="mock_xdr",
        )
    )
    assert not updated.idempotent
    async with pub_db() as db:
        ev = await db.get(m.SecurityEvent, first.event_id)
        assert ev.severity == "high"
        assert ev.title == "Escalated high alert"
        assert ev.published_source_version == 2
        assert ev.investigation_version > v1
        assert ev.entities["hosts"][0]["hostname"] == "host-2"
        act = await db.get(m.Action, "act-draft-1")
        apr = await db.get(m.ApprovalRecordORM, "apr-draft-1")
        assert act.status == "superseded"
        assert act.writeback_block_reason == "approval_evidence_missing"
        assert apr.detail.get("expired_at") is not None


@pytest.mark.asyncio
async def test_promotion_updates_role_and_blocks_second_incident_hijack(pub_db):
    store = _make_store(pub_db)
    events, _intents, _policy, _settings = _make_service(pub_db, store)
    alert_ref = _ref(SourceObjectKind.ALERT, "a-prom", token="a1", updated_at=START)
    res_alert = await events.ingest_source_object(
        IngestableSource(
            reference=alert_ref,
            title="Orphan alert",
            event_type=EventType.A1_PROCESS,
            severity=Severity.LOW,
            normalized={"hostname": "host-a"},
            source_type="mock_xdr",
        )
    )
    async with pub_db() as db:
        assert await resolve_response_link_role(db, res_alert.event_id) == "provisional"

    inc_ref = _ref(
        SourceObjectKind.INCIDENT, "inc-1", token="i1", updated_at=START + timedelta(seconds=5)
    )
    promoted = await events.ingest_source_object(
        IngestableSource(
            reference=inc_ref,
            title="Promoted incident",
            event_type=EventType.A1_PROCESS,
            severity=Severity.HIGH,
            normalized={"hostname": "host-inc"},
            related_alert_refs=[alert_ref],
            source_type="mock_xdr",
        )
    )
    assert promoted.promoted
    assert promoted.event_id == res_alert.event_id
    async with pub_db() as db:
        ev = await db.get(m.SecurityEvent, promoted.event_id)
        assert ev.severity == "high"
        assert ev.title == "Promoted incident"
        assert await resolve_response_link_role(db, promoted.event_id) == "primary"
        assert await response_source(db, ev) is not None
        alert_link = await db.scalar(
            select(m.SourceEventLink).where(
                m.SourceEventLink.source_record_id == res_alert.source_record_id,
                m.SourceEventLink.event_id == promoted.event_id,
            )
        )
        assert alert_link.role == "related"
        assert alert_link.promotion_status == "promoted"

    # Second incident claiming the already-promoted alert must NOT hijack it.
    inc2_ref = _ref(
        SourceObjectKind.INCIDENT, "inc-2", token="i2", updated_at=START + timedelta(seconds=10)
    )
    second = await events.ingest_source_object(
        IngestableSource(
            reference=inc2_ref,
            title="Competing incident",
            event_type=EventType.A1_PROCESS,
            severity=Severity.CRITICAL,
            normalized={"hostname": "host-2"},
            related_alert_refs=[alert_ref],
            source_type="mock_xdr",
        )
    )
    assert second.event_id != promoted.event_id
    async with pub_db() as db:
        err = await db.scalar(
            select(m.DataQualityError).where(
                m.DataQualityError.event_id == promoted.event_id,
                m.DataQualityError.error_category == "primary_source_conflict",
            )
        )
        assert err is not None
        ev = await db.get(m.SecurityEvent, promoted.event_id)
        assert ev.current_primary_source_record_id == promoted.source_record_id


@pytest.mark.asyncio
async def test_supporting_log_update_withdraw_conflict_and_projection(pub_db):
    store = _make_store(pub_db)
    events, _intents, _policy, _settings = _make_service(pub_db, store)
    ingester = SourceIngester(events, pub_db, source_mode="mock_xdr")
    inc_ref = _ref(SourceObjectKind.INCIDENT, "inc-sup", token="i1", updated_at=START)
    res = await events.ingest_source_object(
        IngestableSource(
            reference=inc_ref,
            title="Parent incident",
            event_type=EventType.A1_PROCESS,
            severity=Severity.HIGH,
            normalized={},
            source_type="mock_xdr",
        )
    )
    log_ref = _ref(
        SourceObjectKind.LOG,
        "log-1",
        parent_id="inc-sup",
        token="l1",
        updated_at=START + timedelta(seconds=1),
    )
    await ingester._persist_supporting_object(
        SourceLog(
            reference=log_ref,
            raw_payload={"hostname": "stale-raw-host", "channel": "edr_log"},
            normalized={"hostname": "log-host-1", "channel": "edr_log"},
        ),
        source_type="mock_xdr",
    )
    async with pub_db() as db:
        ev = await db.get(m.SecurityEvent, res.event_id)
        assert ev.entities["hosts"][0]["hostname"] == "log-host-1"

    # Changing parent_source_object_id on existing supporting object must fail.
    bad_ref = log_ref.model_copy(
        update={
            "parent_source_object_id": "other-parent",
            "source_concurrency_token": "l2",
            "source_updated_at": START + timedelta(seconds=2),
        }
    )
    with pytest.raises(ValueError, match="supporting_parent_conflict"):
        await ingester._persist_supporting_object(
            SourceLog(reference=bad_ref, normalized={"hostname": "x"}), source_type="mock_xdr"
        )

    # Withdrawing the log clears its entities and excludes it from EvidenceProjection.
    withdraw_ref = log_ref.model_copy(
        update={
            "parent_source_object_id": None,
            "source_concurrency_token": "l3",
            "source_updated_at": START + timedelta(seconds=3),
        }
    )
    await ingester._persist_supporting_object(
        SourceLog(
            reference=withdraw_ref,
            normalized={"withdrawn": True, "channel": "edr_log"},
        ),
        source_type="mock_xdr",
    )
    async with pub_db() as db:
        ev = await db.get(m.SecurityEvent, res.event_id)
        assert ev.entities == {}
        assert ev.raw_alert_snapshot.get("withdrawn") is not True

    proj = EvidenceProjection(pub_db)
    scope = EvidenceQueryScope(
        source_tenant_id="lab",
        connector_ids=["conn-a"],
        source_product="mock_xdr",
    )
    snap_at = datetime.now(UTC) + timedelta(hours=1)
    rows = await proj._source_rows(frozenset({"edr_log"}), scope, snap_at)
    assert rows == []

    # Revise a supporting log and confirm EvidenceProjection does not leak v1 raw_payload.
    log2_ref = _ref(
        SourceObjectKind.LOG,
        "log-2",
        parent_id="inc-sup",
        token="m1",
        updated_at=START + timedelta(seconds=4),
    )
    await ingester._persist_supporting_object(
        SourceLog(
            reference=log2_ref,
            raw_payload={"hostname": "v1-secret-host", "channel": "log_ch"},
            normalized={"hostname": "v1-host", "channel": "log_ch"},
        ),
        source_type="mock_xdr",
    )
    await ingester._persist_supporting_object(
        SourceLog(
            reference=log2_ref.model_copy(
                update={
                    "source_concurrency_token": "m2",
                    "source_updated_at": START + timedelta(seconds=5),
                }
            ),
            normalized={"channel": "log_ch"},
        ),
        source_type="mock_xdr",
    )
    log_rows = await proj._source_rows(frozenset({"log_ch"}), scope, snap_at)
    assert len(log_rows) == 1
    assert "hostname" not in log_rows[0].record
    assert log_rows[0].source_reference.raw_payload_hash is None


@pytest.mark.asyncio
async def test_backfill_publication_page_and_migration_0089_conflict(pub_db):
    store = _make_store(pub_db)
    events, _intents, policy, _settings = _make_service(pub_db, store)
    first = await events.ingest_source_object(
        IngestableSource(
            reference=_ref(SourceObjectKind.INCIDENT, "inc-bf-1", token="t1", updated_at=START),
            title="BF 1",
            event_type=EventType.A1_PROCESS,
            severity=Severity.HIGH,
            normalized={"hostname": "bf-host", "severity": "high"},
            source_type="mock_xdr",
        )
    )
    second = await events.ingest_source_object(
        IngestableSource(
            reference=_ref(SourceObjectKind.INCIDENT, "inc-bf-2", token="t1", updated_at=START),
            title="BF 2",
            event_type=EventType.A1_PROCESS,
            severity=Severity.LOW,
            normalized={},
            source_type="mock_xdr",
        )
    )
    async with pub_db() as db, db.begin():
        ev = await db.get(m.SecurityEvent, first.event_id)
        ev.severity = "low"
        ev.evidence_digest = ev.published_source_version = None

    plan = await publication_page(pub_db, store, policy, tenant="lab")
    assert plan["applied"] is False
    by_id = {item["event_id"]: item for item in plan["items"]}
    assert by_id[first.event_id]["decision"] == "reproject"
    assert by_id[first.event_id]["effective_severity"] == "high"
    assert by_id[second.event_id]["decision"] == "unchanged"

    other_tenant = await publication_page(pub_db, store, policy, tenant="elsewhere")
    assert other_tenant["items"] == []

    # Mutate row_version to verify stale plan_sha256 rejection.
    async with pub_db() as db, db.begin():
        ev = await db.get(m.SecurityEvent, first.event_id)
        ev.row_version += 1
    with pytest.raises(ValueError, match="重新预览"):
        await publication_page(pub_db, store, policy, tenant="lab", expected=plan["plan_sha256"])

    fresh = await publication_page(pub_db, store, policy, tenant="lab")
    done = await publication_page(
        pub_db, store, policy, tenant="lab", expected=fresh["plan_sha256"]
    )
    assert done["applied"] is True
    assert done["cache_pending"] == []
    replay = await publication_page(pub_db, store, policy, tenant="lab")
    assert {item["decision"] for item in replay["items"]} == {"unchanged"}

    # Migration 0089 downgrade -> duplicate primary -> upgrade isolates conflict.
    migration = import_module("migrations.versions.0089_event_publication")

    def migrate(conn, fn):
        with Operations.context(MigrationContext.configure(conn)):
            fn()

    async with pub_db() as db, db.begin():
        await db.run_sync(lambda s: migrate(s.connection(), migration.downgrade))
        await db.execute(
            text(
                "INSERT INTO source_event_link "
                "(event_id, source_record_id, role, promotion_status) "
                "VALUES (:e, :s, 'primary', 'promoted')"
            ),
            {"e": first.event_id, "s": second.source_record_id},
        )
        await db.run_sync(lambda s: migrate(s.connection(), migration.upgrade))
        ev = await db.get(m.SecurityEvent, first.event_id)
        assert ev.primary_conflict is True
        assert primary_reference(ev) is None
        assert (
            await db.scalar(
                select(func.count())
                .select_from(m.SourceEventLink)
                .where(
                    m.SourceEventLink.event_id == first.event_id,
                    m.SourceEventLink.role == "conflicting_primary",
                )
            )
            == 2
        )
    with pytest.raises(IntegrityError):
        async with pub_db() as db, db.begin():
            await db.execute(
                text(
                    "INSERT INTO source_event_link "
                    "(event_id, source_record_id, role, promotion_status) "
                    "VALUES (:e, :s, 'primary', 'promoted')"
                ),
                {"e": second.event_id, "s": first.source_record_id},
            )
