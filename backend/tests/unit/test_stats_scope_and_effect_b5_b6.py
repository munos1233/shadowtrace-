"""Batch 1 B5（按授权范围统计）与 B6（readback_verified 计入效果验证率）专项测试。"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from fastapi import Depends, FastAPI
from pydantic import ValidationError

from app.api.v1 import access, probe_scope, stats
from app.core.auth import Principal, get_principal
from app.core.config import Settings, configured_grants, get_settings
from app.db import models as m
from app.services import business_scope
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db


def _event(
    event_id: str,
    tenant: str,
    connector: str,
    *,
    extra_refs=(),
    status="new",
    severity="high",
):
    now = datetime.now(UTC)
    ref = {
        "source_product": "ohos_probe",
        "source_tenant_id": tenant,
        "connector_id": connector,
        "source_kind": "alert",
        "source_object_id": f"src-{event_id}",
    }
    return m.SecurityEvent(
        event_id=event_id,
        event_type="A1_PROCESS",
        title=f"evt-{event_id}",
        status=status,
        severity=severity,
        creation_source_ref=ref,
        source_reference_snapshots=[ref, *extra_refs],
        created_at=now - timedelta(hours=1),
        updated_at=now - timedelta(hours=1),
        closed_at=now if status == "closed" else None,
    )


def _action(action_id: str, event_id: str, *, effect: str | None, tenant: str, connector: str):
    return m.Action(
        action_id=action_id,
        event_id=event_id,
        plan_revision=1,
        action_fingerprint=f"fp-{action_id}",
        action_category="response",
        action_name="isolate_host",
        tool_name="isolate_host",
        action_level="l3",
        execution_phase="immediate",
        status="success",
        effect_verification_status=effect,
        writeback_required=True,
        writeback_applicable=True,
        writeback_status="confirmed" if effect in ("verified", "readback_verified") else "pending",
        disposition_source_ref={
            "source_product": "ohos_probe",
            "source_tenant_id": tenant,
            "connector_id": connector,
            "source_kind": "alert",
            "source_object_id": f"src-{event_id}",
        },
    )


def _build_app(factory, principal_getter, *, settings: Settings | None = None):
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    app.include_router(stats.router, prefix="/api/v1")
    app.include_router(access.router, prefix="/api/v1")
    app.dependency_overrides[get_principal] = principal_getter
    if settings is not None:
        app.dependency_overrides[get_settings] = lambda: settings
    return app


def test_configured_grants_rejects_duplicates_and_wildcard():
    with pytest.raises(ValueError):
        configured_grants('{"t":{"u":["a"],"u":["b"]}}')
    with pytest.raises(ValueError):
        configured_grants('{"t":{"u":["*"]}}')
    with pytest.raises(ValidationError):
        Settings(SOC_DEVICE_GRANTS='{"t":{"*":["d1"]}}')
    parsed = configured_grants('{"t":{"alice":["d1","d2"],"empty":[]}}')
    assert parsed[("t", "alice")] == frozenset({"d1", "d2"})
    assert parsed[("t", "empty")] == frozenset()


@pytest.mark.asyncio
async def test_b6_effect_verification_counts_readback_verified(incident_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.setattr(stats, "_try_get_session_factory", lambda: incident_db)
    async with incident_db() as db, db.begin():
        db.add(_event("evt-b6", "ohos", "board-a", status="closed"))
        await db.flush()
        for idx, effect in enumerate(
            ("verified", "readback_verified", "readback_failed", "unknown", None)
        ):
            db.add(
                _action(f"act-{idx}", "evt-b6", effect=effect, tenant="ohos", connector="board-a")
            )

    admin = Principal(tenant_id="ohos", subject="admin-1", roles=["admin"])
    monkeypatch.setattr(probe_scope, "get_principal", lambda _req=None: _async(admin))
    app = _build_app(incident_db, lambda: admin)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.get("/api/v1/stats")
    assert resp.status_code == 200
    body = resp.json()
    assert body["effect_verification_rate"]["numerator"] == 2
    assert body["effect_verification_rate"]["denominator"] == 5
    assert body["effect_verification_rate"]["rate"] == pytest.approx(0.4)
    assert resp.headers["cache-control"] == "private, no-store"
    assert resp.headers["x-soc-scope"].startswith("v1.")


async def _async(val):
    return val


@pytest.mark.asyncio
async def test_b5_probe_access_policy_scopes_stats_and_excludes_merged_hidden(
    incident_db, tmp_path, monkeypatch
):
    policy_path = tmp_path / "access.json"
    policy_path.write_text(
        json.dumps(
            {
                "tenant_id": "ohos",
                "devices": ["board-a", "board-b"],
                "subjects": {
                    "reader-a": {"read": ["board-a"]},
                    "reader-none": {"read": []},
                },
            }
        )
    )
    monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(policy_path))
    monkeypatch.setattr(stats, "_try_get_session_factory", lambda: incident_db)

    async with incident_db() as db, db.begin():
        # Visible event on board-a with 1 readback_verified action
        db.add(_event("evt-a", "ohos", "board-a"))
        # Hidden event on board-b
        db.add(_event("evt-b", "ohos", "board-b"))
        # Hidden event in other tenant
        db.add(_event("evt-t2", "other", "board-a"))
        # Cross-device merged event (board-a + board-b in snapshots) -> excluded for reader-a
        db.add(
            _event(
                "evt-merged",
                "ohos",
                "board-a",
                extra_refs=(
                    {
                        "source_product": "ohos_probe",
                        "source_tenant_id": "ohos",
                        "connector_id": "board-b",
                        "source_kind": "alert",
                        "source_object_id": "src-hidden-b",
                    },
                ),
            )
        )
        # Event on board-a whose action has an outbox bound to a board-b source -> action excluded
        db.add(_event("evt-a-cross", "ohos", "board-a"))
        db.add(
            m.SourceConnector(
                connector_id="board-b", source_product="ohos_probe", display_name="board-b"
            )
        )
        await db.flush()
        db.add(
            m.SourceObject(
                source_record_id="srec-hidden-b",
                connector_id="board-b",
                source_kind="alert",
                source_product="ohos_probe",
                source_tenant_id="ohos",
                source_object_id="sobj-hidden-b",
                raw_payload={},
                normalized={},
            )
        )
        db.add(
            _action(
                "act-a", "evt-a", effect="readback_verified", tenant="ohos", connector="board-a"
            )
        )
        db.add(_action("act-b", "evt-b", effect="verified", tenant="ohos", connector="board-b"))
        db.add(
            _action(
                "act-misbound",
                "evt-a-cross",
                effect="readback_verified",
                tenant="ohos",
                connector="board-a",
            )
        )
        await db.flush()
        db.add(
            m.DispositionOutbox(
                outbox_id="obx-misbound",
                event_id="evt-a-cross",
                action_id="act-misbound",
                disposition_id="disp-misbound",
                writeback_id="wbk-misbound",
                source_record_id="srec-hidden-b",
                closure_cycle=1,
                source_locator_hash="loc-hidden-b",
                source_sequence=1,
                logical_slot="default",
                idempotency_key="idem-misbound",
                intent_kind="entity_action_submit",
                delivery_status="delivered",
                command_payload={},
                command_payload_sha256="a" * 64,
            )
        )

    reader_a = Principal(tenant_id="ohos", subject="reader-a", roles=["analyst"])
    reader_none = Principal(tenant_id="ohos", subject="reader-none", roles=["analyst"])
    active = {"p": reader_a}

    async def get_p(_req=None):
        return active["p"]

    monkeypatch.setattr(probe_scope, "get_principal", get_p)
    app = _build_app(incident_db, lambda: active["p"])
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp_a = await client.get("/api/v1/stats")
        access_a = await client.get("/api/v1/access")
        active["p"] = reader_none
        resp_none = await client.get("/api/v1/stats")
        access_none = await client.get("/api/v1/access")

    assert resp_a.status_code == 200
    body_a = resp_a.json()
    assert body_a["total_events"] == 2  # evt-a and evt-a-cross
    assert body_a["effect_verification_rate"] == {
        "rate": 1.0,
        "numerator": 1,
        "denominator": 1,
    }
    assert access_a.json()["pages"]["dashboard"] is True
    assert resp_a.headers["x-soc-scope"] != resp_none.headers["x-soc-scope"]

    assert resp_none.status_code == 200
    assert resp_none.json()["total_events"] == 0
    assert resp_none.json()["effect_verification_rate"]["denominator"] == 0
    assert access_none.json()["pages"]["dashboard"] is False


@pytest.mark.asyncio
async def test_b5_soc_device_grants_scopes_stats_without_probe_policy(incident_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.setattr(stats, "_try_get_session_factory", lambda: incident_db)
    settings = Settings(SOC_DEVICE_GRANTS='{"t1":{"alice":["d1"],"bob":[]}}')
    monkeypatch.setattr(business_scope, "get_settings", lambda: settings)

    async with incident_db() as db, db.begin():
        db.add(_event("evt-d1", "t1", "d1"))
        db.add(_event("evt-d2", "t1", "d2"))
        await db.flush()
        db.add(_action("act-d1", "evt-d1", effect="readback_verified", tenant="t1", connector="d1"))
        db.add(_action("act-d2", "evt-d2", effect="verified", tenant="t1", connector="d2"))

    alice = Principal(tenant_id="t1", subject="alice", roles=["analyst"])
    bob = Principal(tenant_id="t1", subject="bob", roles=["analyst"])
    active = {"p": alice}

    async def get_p(_req=None):
        return active["p"]

    monkeypatch.setattr(probe_scope, "get_principal", get_p)
    app = _build_app(incident_db, lambda: active["p"], settings=settings)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp_alice = await client.get("/api/v1/stats")
        active["p"] = bob
        resp_bob = await client.get("/api/v1/stats")

    assert resp_alice.status_code == 200
    assert resp_alice.json()["total_events"] == 1
    assert resp_alice.json()["effect_verification_rate"]["numerator"] == 1
    assert resp_alice.json()["effect_verification_rate"]["denominator"] == 1

    assert resp_bob.status_code == 200
    assert resp_bob.json()["total_events"] == 0
    assert resp_bob.json()["effect_verification_rate"]["denominator"] == 0
