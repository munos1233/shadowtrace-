"""Batch 3B regression tests: B5 device scoping across Principal, business_access,
APIs, services, ExecutionJobQueryService, and Socket.IO broadcast isolation.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI, HTTPException
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1 import (
    actions as actions_api,
)
from app.api.v1 import (
    behavior_observations as obs_api,
)
from app.api.v1 import (
    connectors as connectors_api,
)
from app.api.v1 import (
    dispositions as dispositions_api,
)
from app.api.v1 import (
    events as events_api,
)
from app.api.v1 import (
    knowledge as knowledge_api,
)
from app.api.v1 import (
    search as search_api,
)
from app.api.v1 import (
    source_records as source_api,
)
from app.api.v1.business_access import require_object_access
from app.api.v1.deps import (
    _get_session_factory,
    get_behavior_observation_service,
    get_disposition_sync,
    get_event_service,
    get_memory_governance,
    get_search_service,
)
from app.api.v1.errors import register_exception_handlers
from app.core import socketio_events
from app.core.auth import Principal, get_principal
from app.core.config import Settings, get_settings
from app.core.errors import ResourceNotFoundError
from app.core.socketio_events import GLOBAL_ROOM, _SocketSession, authorized_sessions
from app.core.socketio_manager import SocketIOManager
from app.db import models as m
from app.db.orm.memory_review import MemoryReviewORM
from app.models.enums import (
    ActionCategory,
    ActionLevel,
    ActionStatus,
    DispositionIntentKind,
    ExecutionOwner,
    OutboxDeliveryStatus,
    SourceDisposition,
    WritebackReadiness,
    WritebackStatus,
)
from app.services import business_scope
from app.services.behavior_observation_service import BehaviorObservationService
from app.services.disposition.outbox_store import _payload_sha256
from app.services.disposition_sync_service import DispositionSyncService
from app.services.event_service import EventService
from app.services.execution_job_query_service import ExecutionJobQueryService
from app.services.memory_governance import MemoryGovernance
from app.services.search_service import SearchService


@pytest_asyncio.fixture
async def b3b_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("DATABASE_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for Batch 3B PG tests")
    admin = create_async_engine(url)
    schema = f"b3b_{uuid.uuid4().hex}"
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


def _ref(tenant: str, connector: str, obj_id: str, kind: str = "alert") -> dict:
    return {
        "source_product": "ohos_probe",
        "source_tenant_id": tenant,
        "connector_id": connector,
        "source_kind": kind,
        "source_object_type": "alert-v1",
        "source_object_id": obj_id,
    }


async def _seed(factory):
    now = datetime.now(UTC)
    async with factory() as db, db.begin():
        for conn in ("dev-a", "dev-b"):
            db.add(
                m.SourceConnector(
                    connector_id=conn, source_product="ohos_probe", display_name=conn
                )
            )
        await db.flush()
        for key, conn in (("a", "dev-a"), ("b", "dev-b")):
            ref = _ref("t1", conn, f"src-{key}")
            db.add(
                m.SourceObject(
                    source_record_id=f"src-{key}",
                    source_product="ohos_probe",
                    source_tenant_id="t1",
                    connector_id=conn,
                    source_kind="alert",
                    source_object_type="alert-v1",
                    source_object_id=f"src-{key}",
                    source_updated_at=now,
                    ingested_at=now,
                    current_state_version=1,
                    current_concurrency_token=f"tok-{key}",
                    current_source_disposition=SourceDisposition.PENDING.value,
                    normalized={"message": f"needle-{key}"},
                    raw_payload={},
                )
            )
            db.add(
                m.SecurityEvent(
                    event_id=f"evt-{key}",
                    event_type="A1_PROCESS",
                    title=f"Event {key}",
                    status="waiting_approval",
                    severity="high",
                    creation_source_ref=ref,
                    disposition_source_ref=ref,
                    source_reference_snapshots=[ref],
                    created_at=now,
                    updated_at=now,
                )
            )
            await db.flush()
            db.add(
                m.Action(
                    action_id=f"act-{key}",
                    event_id=f"evt-{key}",
                    plan_revision=1,
                    action_fingerprint=f"fp-{key}",
                    action_category=ActionCategory.RESPONSE.value,
                    action_name="ISOLATE_HOST",
                    tool_name="ISOLATE_HOST",
                    action_level=ActionLevel.L3.value,
                    execution_phase="immediate",
                    target_type="host",
                    target=f"host-{key}",
                    parameters={},
                    status=ActionStatus.WAITING_APPROVAL.value,
                    execution_owner=ExecutionOwner.XDR_MANAGED.value,
                    provider_name="ohos_probe",
                    auto_execute=False,
                    idempotency_key=f"idem-{key}",
                    execution_job_id=f"job-{key}",
                    writeback_required=True,
                    writeback_applicable=True,
                    writeback_readiness=WritebackReadiness.READY.value,
                    disposition_source_ref=ref,
                )
            )
            db.add(
                m.ActionExecutionJob(
                    job_id=f"job-{key}",
                    event_id=f"evt-{key}",
                    action_id=f"act-{key}",
                    provider_name="ohos_probe",
                    idempotency_key=f"idem-{key}",
                    status="running",
                    attempt=1,
                    started_at=now,
                )
            )
            db.add(
                m.ApprovalRecordORM(
                    approval_id=f"apr-{key}",
                    action_id=f"act-{key}",
                    event_id=f"evt-{key}",
                    plan_revision=1,
                    approval_cycle=1,
                    required_level="l3",
                    decision="require_approval",
                    requested_at=now,
                    detail={},
                )
            )
            payload = {
                "disposition_id": f"disp-{key}",
                "action_id": f"act-{key}",
                "closure_cycle": 1,
                "intent_kind": DispositionIntentKind.ENTITY_ACTION_SUBMIT.value,
                "source_locator": ref,
                "operation_code": "submit_entity_action",
                "operation_params": {
                    "operation_code": "submit_entity_action",
                    "entity_action_code": "ISOLATE_HOST",
                    "canonical_target": f"host:host-{key}",
                },
                "operator_id": "alice",
                "idempotency_key": f"idem-{key}",
                "source_concurrency_token": f"tok-{key}",
                "execution_owner": ExecutionOwner.XDR_MANAGED.value,
            }
            db.add(
                m.DispositionOutbox(
                    outbox_id=f"box-{key}",
                    writeback_id=f"wb-{key}",
                    disposition_id=f"disp-{key}",
                    action_id=f"act-{key}",
                    event_id=f"evt-{key}",
                    closure_cycle=1,
                    source_record_id=f"src-{key}",
                    source_locator_hash=f"loc-{key}",
                    source_sequence=1,
                    logical_slot="default",
                    idempotency_key=f"idem-{key}",
                    intent_kind=DispositionIntentKind.ENTITY_ACTION_SUBMIT.value,
                    delivery_status=OutboxDeliveryStatus.READY.value,
                    latest_writeback_status=WritebackStatus.PENDING.value,
                    command_payload=payload,
                    command_payload_sha256=_payload_sha256(payload),
                )
            )
            db.add(
                m.ToolCallLog(
                    call_id=f"call-{key}",
                    event_id=f"evt-{key}",
                    action_id=f"act-{key}",
                    tool_name="query_asset_info",
                    tool_category="query",
                    parameters={"q": f"needle-{key}"},
                    result={"msg": f"needle-{key}"},
                    status="success",
                    started_at=now,
                    completed_at=now,
                )
            )
            db.add(
                m.BehaviorObservation(
                    observation_id=f"obs-{key}",
                    source_tenant_id="t1",
                    detection_scope_id="scope-1",
                    source_product="ohos_probe",
                    connector_id=conn,
                    source_kind="alert",
                    source_object_id=f"src-{key}",
                    source_revision=1,
                    source_ref={
                        "source_product": "ohos_probe",
                        "connector_id": conn,
                        "source_kind": "alert",
                        "source_object_id": f"src-{key}",
                        "source_object_type": "alert-v1",
                        "source_revision": 1,
                    },
                    observed_at=now,
                    ingested_at=now,
                    entity_refs=[],
                    action="exec",
                    category="process",
                    normalized_attributes={"connector_id": conn},
                    schema_version="1.0",
                    projection_schema_version="1.0",
                    content_hash=f"ch-{key}".ljust(64, "0"),
                    observation_hash=f"oh-{key}".ljust(64, "0"),
                    idempotency_key=f"obsi-{key}",
                    provenance={"source_record_id": f"src-{key}"},
                )
            )
            db.add(
                MemoryReviewORM(
                    review_id=f"rev-{key}",
                    kb_name="history_case",
                    candidate_type="history_case",
                    status="pending",
                    confidence=0.8,
                    payload={"event_id": f"evt-{key}", "summary": f"case-{key}"},
                    created_at=now,
                )
            )


def test_principal_device_ids_narrowing(monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    settings = Settings(
        APP_ENV="test", SOC_DEVICE_GRANTS='{"t1":{"alice":["dev-a","dev-b"]}}'
    )
    narrowed = Principal(
        subject="alice",
        tenant_id="t1",
        roles=["analyst"],
        device_ids=frozenset({"dev-a", "dev-c"}),
    )
    assert business_scope.scope_for(narrowed, settings) == ("t1", frozenset({"dev-a"}))

    orphan = Principal(subject="x", roles=["analyst"], device_ids=frozenset({"dev-a"}))
    with pytest.raises(HTTPException) as exc:
        business_scope.scope_for(orphan, Settings(APP_ENV="test"))
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_b5_scoped_apis_and_object_access_pg(b3b_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    await _seed(b3b_db)
    settings = Settings(
        APP_ENV="test", SOC_DEVICE_GRANTS='{"t1":{"alice":["dev-a"]}}'
    )
    alice = Principal(subject="alice", tenant_id="t1", roles=["analyst", "approver"])
    import app.api.v1.deps as deps_mod
    import app.core.config as cfg_mod

    monkeypatch.setattr(deps_mod, "_get_session_factory", lambda: b3b_db)
    monkeypatch.setattr(cfg_mod, "get_settings", lambda: settings)
    monkeypatch.setattr(events_api, "_get_session_factory", lambda: b3b_db)
    monkeypatch.setattr(events_api, "_try_get_session_factory", lambda: b3b_db)
    monkeypatch.setattr(events_api, "get_settings", lambda: settings)
    monkeypatch.setattr(actions_api, "_get_session_factory", lambda: b3b_db)
    monkeypatch.setattr(business_scope, "get_settings", lambda: settings)

    fake_mgr = SimpleNamespace(
        list_sessions=lambda: [
            SimpleNamespace(
                device_id="dev-a",
                connected=False,
                os_version="5.0",
                probe_build_version="1.0",
                heartbeat_received_at=None,
                uptime_sec=0,
                collection_coverage={},
                collection_coverage_received_at_ms=0,
                last_seen_at=datetime.now(UTC),
                disposition_json={},
                stats_json={},
                command_status="",
                alert_ingest_status=lambda: {},
            ),
            SimpleNamespace(
                device_id="dev-b",
                connected=False,
                os_version="5.0",
                probe_build_version="1.0",
                heartbeat_received_at=None,
                uptime_sec=0,
                collection_coverage={},
                collection_coverage_received_at_ms=0,
                last_seen_at=datetime.now(UTC),
                disposition_json={},
                stats_json={},
                command_status="",
                alert_ingest_status=lambda: {},
            ),
        ]
    )
    import app.adapters.ohos_probe.server as probe_srv

    monkeypatch.setattr(probe_srv, "get_ohos_probe_session_manager", lambda: fake_mgr)

    app = FastAPI()
    register_exception_handlers(app)
    guarded = [Depends(require_object_access)]
    app.include_router(events_api.router, prefix="/api/v1", dependencies=guarded)
    app.include_router(actions_api.router, prefix="/api/v1", dependencies=guarded)
    app.include_router(dispositions_api.router, prefix="/api/v1", dependencies=guarded)
    app.include_router(connectors_api.router, prefix="/api/v1")
    app.include_router(source_api.router, prefix="/api/v1")
    app.include_router(obs_api.router, prefix="/api/v1")
    app.include_router(search_api.router, prefix="/api/v1")
    app.include_router(knowledge_api.router, prefix="/api/v1")

    app.dependency_overrides[get_principal] = lambda: alice
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[_get_session_factory] = lambda: b3b_db
    app.dependency_overrides[get_event_service] = lambda: EventService(
        b3b_db, AsyncMock(), degraded_flags=AsyncMock()
    )
    app.dependency_overrides[get_disposition_sync] = lambda: DispositionSyncService(
        b3b_db, context_store=AsyncMock(), adapter_registry=AsyncMock()
    )
    app.dependency_overrides[get_behavior_observation_service] = (
        lambda: BehaviorObservationService(b3b_db)
    )
    app.dependency_overrides[get_search_service] = lambda: SearchService(b3b_db)
    app.dependency_overrides[get_memory_governance] = lambda: MemoryGovernance(
        b3b_db, case_kb_service=AsyncMock(), profile_service=AsyncMock()
    )

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        # Events list & object guard
        r = await client.get("/api/v1/events")
        assert r.status_code == 200
        assert [i["event_id"] for i in r.json()["items"]] == ["evt-a"]
        assert r.headers.get("x-soc-scope", "").startswith("v1.")

        assert (await client.get("/api/v1/events/evt-a/actions")).status_code == 200
        assert (await client.get("/api/v1/events/evt-b/actions")).status_code == 404
        assert (await client.get("/api/v1/dispositions/disp-b")).status_code == 404
        assert (await client.get("/api/v1/writebacks/wb-b")).status_code == 404
        assert (await client.get("/api/v1/events/evt-a/dispositions")).status_code == 200

        # Pending approvals
        r = await client.get("/api/v1/approvals/pending")
        assert r.status_code == 200
        assert [i["action_id"] for i in r.json()["items"]] == ["act-a"]

        # Tool calls
        r = await client.get("/api/v1/tool-calls")
        assert r.status_code == 200
        assert [i["call_id"] for i in r.json()["items"]] == ["call-a"]

        # Connectors
        r = await client.get("/api/v1/connectors")
        assert r.status_code == 200
        assert r.headers["cache-control"] == "private, no-store"
        assert r.headers.get("x-soc-scope", "").startswith("v1.")
        assert [i["connector_id"] for i in r.json()["items"]] == ["dev-a"]

        # Source records
        assert (await client.get("/api/v1/source-records/src-a")).status_code == 200
        assert (await client.get("/api/v1/source-records/src-b")).status_code == 404
        r = await client.post(
            "/api/v1/ingestion/source-records",
            json={
                "reference": _ref("t1", "dev-b", "src-forbidden"),
                "normalized": {},
                "raw_payload": {},
            },
        )
        assert r.status_code == 403

        # Behavior observations
        r = await client.get("/api/v1/behavior-observations", params={"source_tenant_id": "t1"})
        assert r.status_code == 200
        assert [i["observation_id"] for i in r.json()["items"]] == ["obs-a"]
        r = await client.get("/api/v1/behavior-observations", params={"source_tenant_id": "t2"})
        assert r.status_code == 403

        # Search
        r = await client.get("/api/v1/search", params={"q": "needle"})
        assert r.status_code == 200
        assert [i["doc_id"] for i in r.json()["items"]] == ["call-a"]
        assert r.json()["total"] == 1

        # Knowledge reviews
        r = await client.get("/api/v1/knowledge/reviews")
        assert r.status_code == 200
        assert [i["review_id"] for i in r.json()["items"]] == ["rev-a"]
        assert (
            await client.post(
                "/api/v1/knowledge/reviews/rev-b/reject", json={"reason": "out of scope"}
            )
        ).status_code == 404

    # ExecutionJobQueryService denies out-of-scope job
    job_svc = ExecutionJobQueryService(b3b_db)
    assert (await job_svc.get_execution_job("job-a", principal=alice)).job_id == "job-a"
    with pytest.raises(ResourceNotFoundError):
        await job_svc.get_execution_job("job-b", principal=alice)


@pytest.mark.asyncio
async def test_socketio_authorized_sessions_and_mismatched_envelope(b3b_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    await _seed(b3b_db)
    valid_evt_a = "evt-20260101-aaaaaaaa"
    valid_evt_b = "evt-20260101-bbbbbbbb"
    now = datetime.now(UTC)
    ref_a = _ref("t1", "dev-a", "src-a")
    async with b3b_db() as db, db.begin():
        db.add(
            m.SecurityEvent(
                event_id=valid_evt_a,
                event_type="A1_PROCESS",
                title="Event A valid id",
                status="waiting_approval",
                severity="high",
                creation_source_ref=ref_a,
                disposition_source_ref=ref_a,
                source_reference_snapshots=[ref_a],
                created_at=now,
                updated_at=now,
            )
        )
    settings = Settings(
        APP_ENV="test", SOC_DEVICE_GRANTS='{"t1":{"alice":["dev-a"],"bob":["dev-b"]}}'
    )
    monkeypatch.setattr(business_scope, "get_settings", lambda: settings)
    import app.api.v1.deps as deps_mod
    import app.core.config as cfg_mod

    monkeypatch.setattr(deps_mod, "_get_session_factory", lambda: b3b_db)
    monkeypatch.setattr(cfg_mod, "get_settings", lambda: settings)

    alice_s = _SocketSession(
        principal=Principal(subject="alice", tenant_id="t1", roles=["analyst"]),
        auth_fingerprint="fp-alice",
        rooms={GLOBAL_ROOM},
    )
    bob_s = _SocketSession(
        principal=Principal(subject="bob", tenant_id="t1", roles=["analyst"]),
        auth_fingerprint="fp-bob",
        rooms={GLOBAL_ROOM},
    )
    allowed = await authorized_sessions(valid_evt_a, [("sid-a", alice_s), ("sid-b", bob_s)])
    assert allowed == {"sid-a"}

    manager = SocketIOManager(redis=AsyncMock())
    manager._sio.emit = AsyncMock()  # type: ignore[method-assign]
    manager._sessions._sessions["sid-a"] = alice_s
    manager._sessions._sessions["sid-b"] = bob_s
    manager._increment_sequence = AsyncMock(return_value=1)  # type: ignore[method-assign]
    manager._disconnect_invalid_sessions = AsyncMock(return_value=True)  # type: ignore[method-assign]
    monkeypatch.setattr(socketio_events, "get_settings", lambda: settings, raising=False)

    channel = f"shadowtrace:events:{valid_evt_a}".encode()

    # Mismatched event_id inside payload is dropped before emit.
    await manager._dispatch(
        channel,
        json.dumps(
            {
                "message_type": "event_created",
                "event_id": valid_evt_a,
                "payload": {"event_id": valid_evt_b},
            }
        ).encode(),
    )
    manager._sio.emit.assert_not_awaited()

    # Valid event_id emits only to authorized session (sid-a).
    await manager._dispatch(
        channel,
        json.dumps(
            {
                "message_type": "event_created",
                "event_id": valid_evt_a,
                "payload": {"event_id": valid_evt_a},
            }
        ).encode(),
    )
    manager._sio.emit.assert_awaited_once()
    assert manager._sio.emit.call_args.kwargs["room"] == ["sid-a"]
