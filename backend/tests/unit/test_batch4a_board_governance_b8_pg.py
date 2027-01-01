"""Batch 4A regression tests: B8 event board server-side sorting, snapshot
consistency, hidden-link isolation, and governance/candidate/promotion paging
with active-approval gate on isolated PostgreSQL.
"""

from __future__ import annotations

import os
import re
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.api.v1 import deps
from app.api.v1 import detection_governance as gov_api
from app.api.v1 import detection_promotion as prom_api
from app.api.v1 import events as events_api
from app.api.v1.errors import register_exception_handlers
from app.core.auth import Principal, get_principal
from app.core.config import Settings
from app.core.errors import ValidationError
from app.db import models as m
from app.db.orm.detection_promotion import DetectionPromotionORM
from app.models.detection_governance import DetectionGovernancePromotionGateResult
from app.models.detection_promotion import DetectionPromotionRequest
from app.models.enums import ActionCategory, ActionLevel, ActionStatus, ExecutionOwner
from app.services import business_scope
from app.services.detection_governance_service import (
    DetectionGovernanceService,
    _resolve_active_approval,
    _row_to_decision,
)
from app.services.detection_promotion_service import DetectionPromotionService
from app.services.detection_rule_runtime import DetectionRuleRuntimeService
from app.services.event_service import EventService

pytestmark = pytest.mark.asyncio
STAMP = datetime(2026, 12, 17, tzinfo=UTC)
HASH = "a" * 64


@pytest_asyncio.fixture
async def b8_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("DATABASE_URL")
    if not url:
        pytest.skip("set DATABASE_URL for Batch 4A PG tests")
    admin = create_async_engine(url)
    schema = f"b8_{uuid.uuid4().hex}"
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


def _ref(tenant: str, conn: str, obj_id: str) -> dict:
    return {
        "source_product": "portlab",
        "source_tenant_id": tenant,
        "connector_id": conn,
        "source_kind": "alert",
        "source_object_type": "alert-v1",
        "source_object_id": obj_id,
    }


def _gov_records(tenant: str, package: str, count: int):
    for i in range(1, count + 1):
        suffix = f"{tenant}-{package}-{i:02d}"
        yield m.CandidateDetection(
            candidate_detection_id=f"c-{suffix}",
            source_tenant_id=tenant,
            package_id=package,
            package_version=1,
            detection_scope_id="scope",
            cutoff_at=STAMP,
            rule_id="rule",
            rule_version=1,
            operator="event_count",
            window_kind="hour",
            matched_value=1,
            severity="high",
            provenance={},
            content_hash=HASH,
            idempotency_key=suffix,
            schema_version="1.0",
        )
        if i > 21:
            continue
        decision_id = f"d-{suffix}"
        refs = dict(
            package_id=package,
            package_version=1,
            package_content_hash=HASH,
            detection_scope_id="scope",
            feature_contract_version="1",
        )
        payload = dict(
            decision_id=decision_id,
            tenant_id=tenant,
            decision="approve",
            binding_hash=HASH,
            decision_hash=HASH,
            reviewer_subject="reviewer",
            decided_at=STAMP.isoformat(),
            policy_version="test",
            candidate_binding=dict(
                candidate_set_hash=HASH,
                candidate_refs=refs,
                detection_scope_id="scope",
                feature_contract_version="1",
            ),
            evaluation_binding=dict(
                evaluation_id="eval",
                dataset_id="dataset",
                dataset_version="1",
                dataset_content_hash=HASH,
                artifact_hash=HASH,
                code_sha="a" * 7,
            ),
            threshold_binding=dict(manifest_version="1"),
        )
        yield m.DetectionGovernanceDecisionORM(
            decision_id=decision_id,
            tenant_id=tenant,
            decision="approve",
            binding_hash=HASH,
            decision_hash=HASH,
            reviewer_subject="reviewer",
            decided_at=STAMP,
            payload=payload,
        )
        yield DetectionPromotionORM(
            promotion_id=f"p-{suffix}",
            tenant_id=tenant,
            promotion_key=suffix,
            status="pending",
            decision_id=decision_id,
            candidate_detection_id=f"c-{suffix}",
            candidate_content_hash=HASH,
            package_id=package,
            package_version=1,
            package_content_hash=HASH,
            detection_scope_id="scope",
            updated_at=STAMP,
        )


def _decision(identity: str, kind: str, supersedes: str | None = None, stamp: datetime = STAMP):
    row = next(
        item
        for item in _gov_records("lab", "pkg", 1)
        if isinstance(item, m.DetectionGovernanceDecisionORM)
    )
    row.decision_id = identity
    row.decision = kind
    row.supersedes_decision_id = supersedes
    row.decided_at = stamp
    row.payload.update(
        decision_id=identity,
        decision=kind,
        supersedes_decision_id=supersedes,
        decided_at=stamp.isoformat(),
    )
    return row


async def _seed_events(factory, events_spec):
    async with factory() as db, db.begin():
        conns = {c for _, _, c, *_ in events_spec}
        for c in conns:
            db.add(m.SourceConnector(connector_id=c, source_product="portlab", display_name=c))
        await db.flush()
        for eid, tenant, conn, created_at, severity, score, snap, status in events_spec:
            ref = _ref(tenant, conn, f"src-{eid}")
            db.add(
                m.SourceObject(
                    source_record_id=f"src-{eid}",
                    source_product="portlab",
                    source_tenant_id=tenant,
                    connector_id=conn,
                    source_kind="alert",
                    source_object_type="alert-v1",
                    source_object_id=f"src-{eid}",
                    source_updated_at=created_at,
                    ingested_at=created_at,
                    current_state_version=1,
                    current_concurrency_token=f"tok-{eid}",
                    current_source_disposition="pending",
                    normalized={},
                    raw_payload={},
                )
            )
            db.add(
                m.SecurityEvent(
                    event_id=eid,
                    event_type="A1_PROCESS",
                    title=eid,
                    status=status,
                    severity=severity,
                    risk_score=score,
                    event_context_snapshot=snap,
                    creation_source_ref=ref,
                    disposition_source_ref=ref,
                    source_reference_snapshots=[ref],
                    created_at=created_at,
                    updated_at=created_at,
                    occurred_at=created_at,
                )
            )
            await db.flush()
            db.add(m.SourceEventLink(source_record_id=f"src-{eid}", event_id=eid, role="primary"))


async def test_event_board_sort_ties_real_zero_and_hidden_links(b8_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    settings = Settings(APP_ENV="test")
    actor = Principal(subject="alice", tenant_id="lab", roles=["analyst"])
    import app.core.config as cfg_mod

    for mod in (events_api, business_scope, cfg_mod):
        monkeypatch.setattr(mod, "get_settings", lambda: settings)

    now = datetime.now(UTC)
    ids = [f"evt-b8-{i}" for i in range(5)]
    specs = [
        (
            ids[i],
            "lab",
            "lab-main",
            now - timedelta(minutes=[4, 0, 2, 2, 1][i]),
            ["high", "critical", "medium", "high", "low"][i],
            [0, 71, 71, 43, 0][i],
            {"risk_assessment": {"risk_score": 0 if i == 0 else False}},
            "new",
        )
        for i in range(5)
    ]
    await _seed_events(b8_db, specs)

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(events_api.router, prefix="/api/v1")
    app.dependency_overrides[get_principal] = lambda: actor
    app.dependency_overrides[deps.get_event_service] = lambda: EventService(
        b8_db, AsyncMock(), degraded_flags=AsyncMock()
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        for field, direction, order in (
            (None, None, [1, 4, 2, 3, 0]),
            ("created_at", "asc", [0, 2, 3, 4, 1]),
            ("severity", "asc", [4, 2, 0, 3, 1]),
            ("severity", "desc", [1, 0, 3, 2, 4]),
            ("risk_score", "asc", [4, 0, 3, 1, 2]),
            ("risk_score", "desc", [1, 2, 3, 0, 4]),
        ):
            params = {"sort_by": field, "sort_order": direction} if field else {}
            combined = []
            for p in (1, 2, 3):
                r = await client.get("events", params={"page": p, "page_size": 2} | params)
                assert r.status_code == 200, r.text
                assert re.fullmatch(r"v1\.[0-9a-f]{64}", r.headers["x-soc-scope"])
                assert "no-store" in r.headers["cache-control"]
                body = r.json()
                assert (body["total"], body["page"], body["page_size"]) == (5, p, 2)
                combined.extend(body["items"])
            assert [it["event_id"] for it in combined] == [ids[i] for i in order]
            scores = {it["event_id"]: it["assessment_score"] for it in combined}
            assert scores[ids[0]] == 0 and scores[ids[4]] is None


async def test_raw_sources_hidden_link_isolation_and_snapshot(b8_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    settings = Settings(APP_ENV="test")
    actor = Principal(subject="alice", tenant_id="lab", roles=["analyst"])
    import app.core.config as cfg_mod

    for mod in (events_api, business_scope, cfg_mod):
        monkeypatch.setattr(mod, "get_settings", lambda: settings)

    now = datetime.now(UTC)
    await _seed_events(
        b8_db,
        [
            ("evt-a", "lab", "lab-main", now, "high", 70, {}, "new"),
            ("evt-second", "lab", "lab-second", now, "high", 70, {}, "triaging"),
            ("evt-b", "org2", "org2-main", now, "high", 70, {}, "closed"),
        ],
    )
    async with b8_db() as db, db.begin():
        ev_a = await db.get(m.SecurityEvent, "evt-a")
        ev_a.disposition_policy = "required"
        for key, targets in (
            ("only-hidden", ["evt-b", "evt-second"]),
            ("mixed", ["evt-b", "evt-a", "evt-second"]),
        ):
            db.add(
                m.SourceObject(
                    source_record_id=key,
                    source_product="portlab",
                    source_tenant_id="lab",
                    connector_id="lab-main",
                    source_kind="alert",
                    source_object_id=key,
                    source_updated_at=now,
                    ingested_at=now,
                )
            )
            await db.flush()
            for tid in targets:
                db.add(m.SourceEventLink(source_record_id=key, event_id=tid, role="related"))

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(events_api.router, prefix="/api/v1")
    app.dependency_overrides[get_principal] = lambda: actor
    app.dependency_overrides[deps.get_event_service] = lambda: EventService(
        b8_db, AsyncMock(), degraded_flags=AsyncMock()
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        actor.device_ids = frozenset({"lab-main"})
        r = await client.get("events/raw-sources")
        assert r.status_code == 200, r.text
        sources = r.json()
        assert sources["total"] == 3
        refs = {it["source_record_id"]: it["security_event_id"] for it in sources["items"]}
        assert refs["mixed"] == "evt-a" and refs["only-hidden"] is None
        for st in ("closed", "triaging"):
            rf = await client.get("events/raw-sources", params={"status": st})
            assert rf.status_code == 200 and rf.json()["total"] == 0
        rn = await client.get("events/raw-sources", params={"status": "new"})
        assert rn.json()["total"] == 2
        assert all(row["security_event_id"] == "evt-a" for row in rn.json()["items"])
        rg = await client.get("events/alert-groups", params={"category": "telemetry"})
        assert rg.status_code == 200 and rg.json()["total"] == 1
        gid = rg.json()["items"][0]["group_id"]
        rm = await client.get(f"events/alert-groups/{gid}/members")
        assert [it["event_id"] for it in rm.json()["items"]] == ["only-hidden"]
        assert rm.json()["items"][0]["status"] is None

        # Snapshot isolation across committed status + action update between count and rows.
        actor.device_ids = None
        original_scalar = AsyncSession.scalar
        committed = False

        async def change_after_count(reader, statement, *args, **kwargs):
            nonlocal committed
            total = await original_scalar(reader, statement, *args, **kwargs)
            if (
                not committed
                and getattr(statement, "is_select", False)
                and any(
                    getattr(t, "name", None) == m.SecurityEvent.__tablename__
                    for t in statement.get_final_froms()
                )
            ):
                committed = True
                async with b8_db() as wdb, wdb.begin():
                    row = await wdb.get(m.SecurityEvent, "evt-a")
                    row.status = "triaging"
                    wdb.add(
                        m.Action(
                            action_id="b8-snap-act",
                            event_id="evt-a",
                            plan_revision=1,
                            action_fingerprint="fp-b8-snap",
                            action_category=ActionCategory.RESPONSE.value,
                            action_name="ISOLATE_HOST",
                            tool_name="ISOLATE_HOST",
                            action_level=ActionLevel.L3.value,
                            execution_phase="immediate",
                            target_type="host",
                            target="h1",
                            parameters={},
                            status=ActionStatus.SUCCESS.value,
                            execution_owner=ExecutionOwner.XDR_MANAGED.value,
                            provider_name="mock",
                            auto_execute=False,
                            idempotency_key="idem-b8-snap",
                            writeback_required=True,
                            writeback_applicable=True,
                            writeback_readiness="ready",
                        )
                    )
            return total

        monkeypatch.setattr(AsyncSession, "scalar", change_after_count)
        before = (await client.get("events", params={"status": "new"})).json()
        assert committed and before["total"] == 1
        assert before["items"][0]["status"] == "new"
        assert before["items"][0]["writeback_readiness"] == "capability_unknown"


async def test_governance_paging_same_timestamp_scope_and_gate(b8_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    settings = Settings(APP_ENV="test")
    actor = Principal(subject="reviewer", tenant_id="lab", roles=["analyst", "approver"])
    import app.core.config as cfg_mod

    monkeypatch.setattr(business_scope, "get_settings", lambda: settings)
    monkeypatch.setattr(cfg_mod, "get_settings", lambda: settings)

    async with b8_db() as db, db.begin():
        db.add_all(_gov_records("lab", "pkg", 51))
        db.add_all(_gov_records("lab", "other", 2))
        db.add_all(_gov_records("blocked", "pkg", 4))

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(gov_api.router, prefix="/api/v1")
    app.include_router(prom_api.router, prefix="/api/v1")
    app.dependency_overrides[get_principal] = lambda: actor
    app.dependency_overrides[deps.get_detection_governance_service] = (
        lambda: DetectionGovernanceService(b8_db)
    )
    app.dependency_overrides[deps.get_detection_rule_runtime_service] = (
        lambda: DetectionRuleRuntimeService(b8_db)
    )
    app.dependency_overrides[deps.get_detection_promotion_service] = (
        lambda: DetectionPromotionService(
            b8_db, event_service=MagicMock(), source_ingester=MagicMock()
        )
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/detection/"
    ) as client:
        stamps = set()
        for path, field, prefix, size in (
            ("governance/decisions", "decision_id", "d", 20),
            ("candidates", "candidate_detection_id", "c", 50),
            ("promotions", "promotion_id", "p", 20),
        ):
            params = dict(tenant_id="lab", package_id="pkg")
            collected = []
            for p in (1, 2):
                r = await client.get(path, params=params | {"page": p})
                assert r.status_code == 200, r.text
                stamps.add(r.headers["x-soc-scope"])
                assert "no-store" in r.headers["cache-control"]
                body = r.json()
                assert (body["total"], body["page"], body["page_size"]) == (size + 1, p, size)
                collected.extend(it[field] for it in body["items"])
            assert collected == [f"{prefix}-lab-pkg-{i:02d}" for i in range(size + 1, 0, -1)]
            assert (await client.get(path, params=params | {"page": 10**21})).json()["items"] == []
            assert (await client.get(path, params={"tenant_id": "lab"})).json()["total"] == size + 3
            assert (
                await client.get(path, params=params | {"tenant_id": "blocked"})
            ).status_code == 404
            actor.device_ids = frozenset({"device"})
            assert (await client.get(path, params=params)).status_code == 404
            actor.device_ids = None
        assert len(stamps) == 1
        actor.subject = "another"
        changed = await client.get("candidates", params=dict(tenant_id="lab", package_id="pkg"))
        assert changed.headers["x-soc-scope"] not in stamps


def test_same_timestamp_revoke_is_independent_of_display_order():
    approve = _row_to_decision(_decision("old", "approve"))
    revoke = _row_to_decision(_decision("withdraw", "revoke", "old"))
    other = _row_to_decision(_decision("new", "approve"))
    reject = _row_to_decision(_decision("reject", "reject"))
    for chain in ([approve, revoke], [revoke, approve]):
        assert _resolve_active_approval(chain, now=STAMP) is None
        assert _resolve_active_approval([other, *chain], now=STAMP) == other
        assert _resolve_active_approval([reject, *chain, other], now=STAMP) is None


async def test_gate_independent_of_200_limit_and_explicit_decision_check(b8_db):
    service = DetectionGovernanceService(b8_db, now=lambda: STAMP + timedelta(minutes=1))

    async def active():
        return await service.resolve_active_approval(tenant_id="lab", binding_hash=HASH)

    async with b8_db() as db, db.begin():
        db.add(_decision("z-current", "approve"))
        db.add_all(_decision(f"y-{i}", "expire", f"historic-{i}") for i in range(201))
    assert (await active()).decision_id == "z-current"
    async with b8_db() as db, db.begin():
        db.add(_decision("a-withdraw", "revoke", "z-current"))
    assert await active() is None
    async with b8_db() as db, db.begin():
        db.add(_decision("a-renew", "approve"))
    assert (await active()).decision_id == "a-renew"
    async with b8_db() as db, db.begin():
        db.add(_decision("a-deny", "reject"))
    assert await active() is None
    async with b8_db() as db, db.begin():
        db.add(_decision("next", "approve", stamp=STAMP + timedelta(seconds=1)))
    assert (await active()).decision_id == "next"

    governance = AsyncMock(spec=DetectionGovernanceService)
    governance.evaluate_promotion_gate.return_value = DetectionGovernancePromotionGateResult(
        allowed=True, decision_id="current"
    )
    promotion = DetectionPromotionService(
        MagicMock(), governance=governance, event_service=MagicMock(), source_ingester=MagicMock()
    )
    with pytest.raises(ValidationError, match="active approval"):
        await promotion.promote_candidate(
            SimpleNamespace(tenant_id="lab"),
            DetectionPromotionRequest(
                tenant_id="lab", candidate_detection_id="candidate", decision_id="old"
            ),
        )
    governance.get_decision.assert_not_awaited()
