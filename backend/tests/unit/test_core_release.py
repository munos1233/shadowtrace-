"""发行镜像回放。仅使用 pytest 分配的独立数据库模式，不启用外部模型或处置。"""

import json
import secrets
from datetime import UTC, datetime, timedelta
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from sqlalchemy import func, select, text

from app.adapters.factory import response_manifest
from app.api.v1 import deps
from app.api.v1 import events as event_api
from app.api.v1.deps import (
    _get_session_factory,
    get_event_service,
    get_investigation_intent_service,
    get_state_machine,
)
from app.audit_export.producer import AuditExporter, ExportConfig, parse_event
from app.core.auth import ROLE_ANALYST, Principal, get_principal
from app.core.config import Settings, get_settings
from app.core.errors import InvestigationInProgressError
from app.db import models as m
from app.main import app
from app.services.action_execution_service import _has_active_outbox
from app.services.correlation_worker import drain_once
from app.services.event_service import EventService
from app.services.investigation_capability import InvestigationCapability
from app.services.investigation_intent_service import InvestigationIntentService


@pytest.fixture
def release_api(audit_db, monkeypatch):
    actor = Principal(subject="analyst", roles=[ROLE_ANALYST], tenant_id="lab")
    settings = Settings(
        _env_file=None,
        SOURCE_MODE="trusted_audit",
        DISPOSITION_MODE="disabled",
        DISPOSITION_ADAPTER_KIND="disabled",
        SIMULATION_ENABLED=False,
        LLM_MODE="openai_compatible",
        LLM_PRIMARY_MODEL="fixture-model",
        LLM_API_KEY="fixture",
        LLM_API_BASE_URL="https://fixture.invalid",
        TOOL_MODE="live",
        ORCHESTRATION_MODE="graph",
    )
    monkeypatch.setitem(app.dependency_overrides, _get_session_factory, lambda: audit_db)
    monkeypatch.setitem(app.dependency_overrides, get_principal, lambda: actor)
    monkeypatch.setitem(app.dependency_overrides, get_settings, lambda: settings)
    monkeypatch.setattr(event_api, "get_settings", lambda: settings)
    monkeypatch.setattr(event_api, "_get_session_factory", lambda: audit_db)
    monkeypatch.setattr(deps, "_get_session_factory", lambda: audit_db)
    return actor, settings


def events(key):
    session = dict(
        tenant_id="lab", account="account1", session_id=key, device="station", session_instance=key
    )
    ts = datetime.now(UTC) - timedelta(minutes=3)

    def point(name, offset, **data):
        return dict(
            session=session,
            event_id=key + name,
            completed_at=(ts + timedelta(seconds=offset)).isoformat(),
            revision=1,
            kind=name,
            **data,
        )

    receipt = dict(
        session=session,
        transfer_id="upload1",
        destination="offsite",
        sha256="a" * 64,
        committed_bytes=100000000,
        outcome="success",
    )
    return [
        point(
            "login", 0, anomalous=True, coarse_location="west", new_device=True, outcome="success"
        ),
        point(
            "read",
            20,
            resource_id="payroll",
            returned_rows=850,
            classification="sensitive",
            outcome="success",
        ),
        point(
            "upload",
            40,
            transfer_id="upload1",
            destination="offsite",
            destination_trust="untrusted",
            sent_bytes=100000000,
            sha256="a" * 64,
            receipt=receipt,
        ),
    ]


@pytest.mark.asyncio
async def test_signed_replay_and_late_evidence(audit_db, release_api, monkeypatch, tmp_path):
    actor, settings = release_api
    assert not response_manifest(settings).online
    cfg = dict(
        key_hex=secrets.token_hex(32),
        tenant_id="lab",
        devices=["station"],
        products=["account_audit", "business_audit", "upload_audit"],
    )
    grant = tmp_path / "authorities.json"
    grant.write_text(json.dumps({"suite": cfg}))
    monkeypatch.setenv("SOC_TRUSTED_AUDIT_FILE", str(grant))
    ids = set()

    async def checkpoint(version, score):
        for _ in range(5):
            if not await drain_once(audit_db):
                break
        async with audit_db() as db:
            case = (await db.scalars(select(m.CrossDomainIncident))).one()
            ids.add(case.incident_id)
            assert (case.publication_version, case.risk_score) == (version, score)
            history = (
                await db.scalars(select(m.IncidentRevision).order_by(m.IncidentRevision.revision))
            ).all()
            assert [h.revision for h in history] == list(range(1, version))
            assert all(h.incident_id == case.incident_id for h in history)
            for table in (m.Action, m.InvestigationIntent, m.DispositionOutbox):
                assert await db.scalar(select(func.count()).select_from(table)) == 0

    async with AuditExporter(
        ExportConfig(**cfg, issuer="suite", origin="https://local.test")
    ) as client:
        await client._client.aclose()
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="https://local.test"
        ) as local:
            client._client = local

            async def send(x):
                return await client.send(parse_event(json.dumps(x).encode()))

            login, read, upload = events("core-release")
            assert not (await send(upload))["duplicate"]
            await send(login)
            assert (await send(upload))["duplicate"]
            await checkpoint(1, 69)
            await send(read)
            await checkpoint(2, 77)
            response = await local.get("/api/v1/connectors")
            assert response.status_code == 200
            items = response.json()["items"]
            assert {x["source_product"] for x in items} == set(cfg["products"])
            assert all(x["capabilities"]["ENTITY_RESPONSE"] == "UNSUPPORTED" for x in items)
            assert cfg["key_hex"] not in response.text and "mock_xdr" not in response.text
            actor.tenant_id = "another"
            assert (await local.get("/api/v1/connectors")).json()["items"] == []
            actor.tenant_id = "lab"
            await send(
                dict(
                    session=upload["session"],
                    kind="withdraw",
                    event_id=upload["event_id"],
                    completed_at=upload["completed_at"],
                    revision=2,
                    previous_action="egress",
                )
            )
            await checkpoint(3, 44)
    assert len(ids) == 1


@pytest.mark.asyncio
async def test_core_outbox_executes_real_sql_without_device_columns(audit_db):
    async with audit_db() as db, db.begin():
        assert not await _has_active_outbox(db, "a")
        # 用会话临时表复现互斥回执，避免构造并触发真实的执行任务。
        await db.execute(
            text(
                "CREATE TEMP TABLE disposition_outbox(action_id text, "
                "delivery_status text,last_error_code text) ON COMMIT DROP"
            )
        )
        await db.execute(
            text("""INSERT INTO disposition_outbox VALUES
          ('a','ready',NULL),('b','failed','conflicting_receipts'),('c','delivered',NULL)""")
        )
        assert await _has_active_outbox(db, "a")
        assert await _has_active_outbox(db, "b")
        assert not await _has_active_outbox(db, "c")


@pytest.mark.asyncio
async def test_capability_contract_preview_and_locked_recheck(audit_db, release_api, monkeypatch):
    actor, settings = release_api
    async with audit_db() as db, db.begin():
        db.add(
            m.SecurityEvent(
                event_id="sample",
                title="sample",
                event_type="account_anomaly",
                creation_source_ref={
                    "source_tenant_id": "lab",
                    "source_product": "account_audit",
                    "source_kind": "log",
                    "connector_id": "audit",
                    "source_object_id": "sample",
                },
            )
        )
    service = InvestigationIntentService(audit_db, settings=settings)
    store = AsyncMock()
    store.get_full_context.return_value = {}
    store.get.return_value = None
    event_service = EventService(audit_db, store, degraded_flags=MagicMock())
    monkeypatch.setitem(app.dependency_overrides, get_event_service, lambda: event_service)
    monkeypatch.setitem(app.dependency_overrides, get_state_machine, lambda: None)
    monkeypatch.setitem(app.dependency_overrides, get_investigation_intent_service, lambda: service)

    async def deferred(**data):
        return data["task_id"]

    monkeypatch.setattr(event_api, "_schedule_investigation", deferred)
    path = "/api/v1/events/sample"
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://local.test"
    ) as local:
        listing = await local.get("/api/v1/events")
        assert listing.status_code == 200
        assert listing.json()["total"] == 1
        assert listing.json()["items"][0]["assessment_score"] is None
        detail = await local.get(path)
        assert detail.status_code == 200
        assert detail.json()["assessment_score"] is None
        assert detail.json()["full_loop_available"] is False
        resp = await local.get(path + "/investigation-capability")
        assert resp.status_code == 200
        assert resp.headers["Cache-Control"] == "private, no-store"
        preview = InvestigationCapability.model_validate(resp.json())
        assert preview.can_analyze and not preview.can_propose_response
        body = {
            "evidence_version": preview.evidence_version,
            "policy_version": preview.policy_version,
        }
        denied = await local.post(
            path + "/investigate", json={**body, "include_response_execution": True}
        )
        assert denied.status_code == 422 and "full_loop_unavailable" in denied.text
        async with audit_db() as db, db.begin():
            row = await db.get(m.SecurityEvent, "sample")
            row.raw_alert_snapshot = {"revision": 2, "severity": "medium"}
            row.event_context_snapshot = {"risk_assessment": {"risk_score": 0, "confidence": 0.0}}
        updated = (await local.get(path)).json()
        assert updated["assessment_score"] == 0 and updated["assessment_confidence"] == 0.0
        assert updated["detection_severity"] == "medium"
        stale = await local.post(path + "/investigate", json=body)
        assert stale.status_code == 409 and "investigation_preview_changed" in stale.text
        with pytest.raises(InvestigationInProgressError):
            await service.create_or_replay_http_intent(
                "sample",
                requested_by=actor.subject,
                request_idempotency_key="key",
                request_payload_sha256="a" * 64,
                orchestration_mode="graph",
                include_response_execution=False,
                generate_report=False,
                preview=preview,
                principal=actor,
            )
        actor.tenant_id = "another"
        assert (await local.get("/api/v1/events")).json()["total"] == 0
        assert (await local.get(path)).status_code == 404
        assert (await local.get(path + "/investigation-capability")).status_code == 404
        async with audit_db() as db:
            assert not await db.scalar(select(func.count()).select_from(m.InvestigationIntent))
        actor.tenant_id = "lab"
        fresh = (await local.get(path + "/investigation-capability")).json()
        assert fresh["evidence_version"] == preview.evidence_version + 1
        current = {k: fresh[k] for k in body}
        answers = [await local.post(path + "/investigate", json=current) for _ in range(2)]
        assert [r.status_code for r in answers] == [202, 202]
        assert answers[0].json()["intent_id"] == answers[1].json()["intent_id"]
        assert all(not r.json()["full_loop_available"] for r in answers)
    async with audit_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.InvestigationIntent)) == 1
        assert not await db.scalar(select(func.count()).select_from(m.Action))


def test_contract_matches_running_routes():
    paths = app.openapi()["paths"]
    assert "/api/v1/events/{event_id}/investigation-capability" in paths
    assert "/api/v1/incidents/behavior-coverage" in paths
    assert "/api/v1/ops/correlation" in paths
    assert not any("probe-timeline" in p or "/connectors/{device_id}" in p for p in paths)


@pytest.mark.asyncio
async def test_manual_reference_is_tenant_bound_and_never_grants_writeback(
    audit_db, release_api, monkeypatch
):
    from types import SimpleNamespace

    actor, _ = release_api
    store = AsyncMock()
    store.get.return_value = None
    store.get_full_context.return_value = {}
    store.init_context.return_value = SimpleNamespace(initialized=True, redis_ok=True)
    store.set.return_value = SimpleNamespace(redis_ok=True)
    service = EventService(audit_db, store, degraded_flags=AsyncMock())
    monkeypatch.setitem(app.dependency_overrides, get_event_service, lambda: service)
    ref = dict(
        source_kind="incident",
        source_product="audit_import",
        source_object_id="same",
        source_tenant_id="lab",
        connector_id="lab-connector",
        source_concurrency_token="ignored-client-value",
    )
    body = dict(
        title="identical", event_type="account_anomaly", severity="low", creation_source_ref=ref
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://local.test"
    ) as local:

        async def create():
            response = await local.post("/api/v1/events", json=body)
            assert response.status_code == 201, response.text
            return response.json()["event_id"]

        first = await create()
        assert await create() == first
        actor.tenant_id = "other"
        assert (await local.post("/api/v1/events", json=body)).status_code == 403
        ref["source_tenant_id"] = "other"
        second = await create()
        assert first != second
        events_page = (await local.get("/api/v1/events")).json()
        assert events_page["total"] == 1 and events_page["items"][0]["event_id"] == second
        assert (await local.get(f"/api/v1/events/{first}")).status_code == 404
        assert (await local.get(f"/api/v1/events/{second}/investigation-capability")).json()[
            "can_analyze"
        ]
    async with audit_db() as db:
        for key, tenant in [(first, "lab"), (second, "other")]:
            event = await db.get(m.SecurityEvent, key)
            assert event.source_type == "manual"
            assert event.creation_source_ref["source_tenant_id"] == tenant
            assert event.creation_source_ref["source_product"] == "audit_import"
            assert event.creation_source_ref.get("source_concurrency_token") is None
            assert event.disposition_source_ref is None
            assert event.current_primary_source_record_id is None
        assert await db.scalar(select(func.count()).select_from(m.SecurityEvent)) == 2
        assert not await db.scalar(select(func.count()).select_from(m.Action))
