"""B5。真实 ASGI、独立 PostgreSQL、签发受信审计与审批前的授权重验。"""

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy import select

from app.api.v1.deps import get_event_service, get_memory_governance, get_search_service
from app.core.auth import Principal
from app.core.config import Settings
from app.core.errors import ResourceNotFoundError
from app.core.socketio_events import SocketIOSessionRegistry, authorized_sessions
from app.db import models as m
from app.main import app
from app.services import business_scope as acl
from app.services.cross_context import fingerprint
from app.services.detection_governance_service import assert_governance_tenant_access
from app.services.event_service import EventService
from app.services.memory_governance import MemoryGovernance
from app.services.search_service import SearchService
from tests.unit.test_core_release import release_api as release_api
from tests.unit.test_incident_review import confirm
from tests.unit.test_incident_review import desk as desk


def test_configured_acl_never_expands_the_trusted_identity():
    principal = Principal(subject="reviewer", roles=["admin"], tenant_id="lab")
    settings = Settings(_env_file=None, SOC_DEVICE_GRANTS='{"lab":{"reviewer":["station","edge"]}}')
    assert acl.scope_for(principal, settings) == ("lab", frozenset({"station", "edge"}))
    assert_governance_tenant_access(principal, "lab")
    with pytest.raises(ResourceNotFoundError):
        assert_governance_tenant_access(principal, "other")
    principal.device_ids = frozenset({"edge", "other"})
    assert acl.scope_for(principal, settings) == ("lab", frozenset({"edge"}))
    with pytest.raises(ResourceNotFoundError):
        assert_governance_tenant_access(principal, "lab")
    principal.subject = "missing"
    assert acl.scope_for(principal, settings) == ("lab", frozenset())
    principal.tenant_id = None
    with pytest.raises(HTTPException) as exc:
        acl.scope_for(principal, settings)
    assert exc.value.status_code == 403
    for raw in (
        "",
        "null",
        "[]",
        '{"lab":{"a":"*"}}',
        '{"lab":{"a":["*"]}}',
        '{"lab":{},"lab":{}}',
        '{"lab":{"user":[],"user":["foreign"]}}',
    ):
        with pytest.raises(ValidationError):
            Settings(_env_file=None, SOC_DEVICE_GRANTS=raw)


@pytest.mark.asyncio
async def test_event_scope_checks_all_frozen_references(audit_db, release_api, monkeypatch):
    actor, settings = release_api
    one = dict(
        source_product="site",
        source_tenant_id="lab",
        source_kind="alert",
        connector_id="a",
        source_object_id="1",
    )
    two = one | dict(connector_id="b")
    foreign = one | dict(source_tenant_id="other")
    rows = []
    for key, ref, snapshots, disposition in (
        ("one", one, [one], None),
        ("two", two, [two], None),
        ("merged", one, [one, two], None),
        ("foreign-snapshot", one, [one, foreign], None),
        ("foreign-action", one, [one], foreign),
        ("foreign", foreign, [], None),
    ):
        rows.append(
            m.SecurityEvent(
                event_id=key,
                creation_source_ref=ref,
                source_reference_snapshots=snapshots,
                disposition_source_ref=disposition,
                event_type="other",
                title=key,
                severity="high",
            )
        )
    async with audit_db() as db, db.begin():
        db.add_all(rows)
        await db.flush()
        for record in rows:
            db.add(m.EventAuditLog(event_id=record.event_id, reason="search-proof"))
            db.add(
                m.ToolCallLog(
                    event_id=record.event_id,
                    call_id="call-" + record.event_id,
                    tool_name="search-proof",
                    tool_category="test",
                    status="success",
                )
            )
    monkeypatch.setitem(
        app.dependency_overrides, get_search_service, lambda: SearchService(audit_db)
    )
    store = AsyncMock()
    store.get.return_value = None
    store.get_full_context.return_value = {}
    service = EventService(audit_db, store, degraded_flags=MagicMock())
    governance = MemoryGovernance(
        audit_db, case_kb_service=AsyncMock(), profile_service=AsyncMock()
    )
    monkeypatch.setitem(app.dependency_overrides, get_memory_governance, lambda: governance)
    async with audit_db() as db, db.begin():
        for kind, origin in (
            ("profile", "one"),
            ("history_case", "two"),
            ("fp_rule", "foreign"),
            ("profile", "orphan"),
        ):
            db.add(
                m.MemoryReviewORM(
                    review_id="review-" + origin,
                    kb_name="lab",
                    candidate_type=kind,
                    confidence=0.8,
                    payload={"source_event_id" if kind == "fp_rule" else "event_id": origin},
                )
            )
    monkeypatch.setitem(app.dependency_overrides, get_event_service, lambda: service)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://local.test"
    ) as local:
        for devices, expected in (
            (None, {"one", "two", "merged"}),
            (frozenset({"a"}), {"one"}),
            (frozenset({"a", "b"}), {"one", "two", "merged"}),
            (frozenset(), set()),
        ):
            actor.device_ids = devices
            scope = acl.scope_for(actor, settings)
            async with audit_db() as db:
                records = (await db.scalars(select(m.SecurityEvent))).all()
                assert {r.event_id for r in records if acl.can_read_event(scope, r)} == expected
            response = await local.get("/api/v1/events")
            assert response.status_code == 200, response.text
            assert response.json()["total"] == len(expected)
            assert {r["event_id"] for r in response.json()["items"]} == expected
        actor.device_ids = frozenset({"a"})
        actor.roles = ["admin"]
        reviews = "/api/v1/knowledge/reviews"
        visible = await local.get(reviews)
        assert visible.status_code == 200, visible.text
        assert [item["review_id"] for item in visible.json()["items"]] == ["review-one"]
        for key in ("two", "foreign", "orphan"):
            assert (await local.post(f"{reviews}/review-{key}/promote")).status_code == 404
            assert (
                await local.post(f"{reviews}/review-{key}/reject", json={"reason": "reject"})
            ).status_code == 404
        assert (
            await local.post(f"{reviews}/review-one/reject", json={"reason": "review"})
        ).status_code == 200
        logs = await local.get("/api/v1/tool-calls")
        assert logs.status_code == 200 and logs.json()["total"] == 1, logs.text
        for page in range(1, 4):
            found = await local.get(
                "/api/v1/search", params={"q": "search-proof", "page": page, "page_size": 1}
            )
            assert found.status_code == 200, found.text
            assert found.json()["total"] == 2, found.text
            assert [r["event_id"] for r in found.json()["items"]] == (["one"] if page < 3 else [])
        sessions = SocketIOSessionRegistry()
        for sid, tenant, devices in (
            ("lab", "lab", None),
            ("a", "lab", {"a"}),
            ("both", "lab", {"a", "b"}),
            ("foreign", "other", {"a"}),
            ("empty", "lab", set()),
        ):
            user = Principal(subject=sid, tenant_id=tenant, device_ids=devices, roles=["analyst"])
            sessions.register(sid, user, None)
        assert await authorized_sessions("merged", list(sessions.items())) == {"lab", "both"}
        assert await authorized_sessions("one", list(sessions.items())) == {"lab", "a", "both"}
        assert not await authorized_sessions("foreign-snapshot", list(sessions.items()))
        for key in ("two", "merged", "foreign", "foreign-snapshot", "foreign-action"):
            assert (await local.get(f"/api/v1/events/{key}/actions")).status_code == 404
            assert (await local.get(f"/api/v1/events/{key}/audit-logs")).status_code == 404
            assert (await local.get(f"/api/v1/events/{key}")).status_code == 404


@pytest.mark.asyncio
async def test_revision_history_coverage_work_and_confirmation_share_all_devices(desk):
    ctx = desk
    ctx.actor.device_ids = frozenset({"station"})
    await ctx.high()
    case = f"/api/v1/incidents/{ctx.case_id}"
    full = f"/api/v1/cross-domain-incidents/{ctx.case_id}"
    queue = "/api/v1/incidents"
    history = case + "/work-history?version=1"
    coverage = full + "/coverage?device=station&publication_version=1"
    claim = dict(operation="claim", revision=0, publication_version=1)
    granted = await ctx.http.get(queue, params={"priority": "true"})
    assert granted.status_code == 200, granted.text
    assert granted.json()["cross_domain_total"] == 1
    item = granted.json()["cross_domain"][0]
    assert item["identity_scope"]["device_ids"] == ["station"]
    for path in (case, full, history, coverage):
        resp = await ctx.http.get(path)
        assert resp.status_code == 200, resp.text
    body = confirm(await ctx.preview())
    for devices in (frozenset(), frozenset({"other"})):
        ctx.actor.device_ids = devices
        assert (await ctx.http.get(queue)).json()["cross_domain_total"] == 0
        for path in (
            case,
            full,
            history,
            coverage,
            ctx.path,
            queue + "/audit-health?device=station",
            queue + "/behavior-coverage?device=station",
        ):
            resp = await ctx.http.get(path)
            assert resp.status_code == 404, (path, resp.text)
        assert (await ctx.http.post(case + "/work", json=claim)).status_code == 404
        assert (await ctx.http.post(ctx.path, json=body)).status_code == 404
    async with ctx.db() as db:
        for table in (m.IncidentWorkLog, m.LLMCallLog, m.IncidentModelReview):
            assert not await db.scalar(select(table))
    ctx.actor.device_ids = frozenset({"station"})
    async with ctx.db() as db, db.begin():
        row = await db.scalar(select(m.CrossDomainIncident))
        previous = row.identity_scope
        row.identity_scope = previous | {
            "device_fingerprints": [fingerprint("station"), fingerprint("second")]
        }
    assert (await ctx.http.get(queue)).json()["cross_domain_total"] == 0
    assert (await ctx.http.post(case + "/work", json=claim)).status_code == 404
    assert (await ctx.http.post(ctx.path, json=body)).status_code == 404
    async with ctx.db() as db, db.begin():
        row = await db.scalar(select(m.CrossDomainIncident))
        row.identity_scope = previous
    assert (await ctx.http.post(case + "/work", json=claim)).status_code == 200
    assert (await ctx.http.post(ctx.path, json=body)).status_code == 200
    await ctx.send(ctx.withdrawal)
    await ctx.checkpoint(59)
    revisions = case + "/revisions"
    assert len((await ctx.http.get(revisions)).json()["history"]) == 1
    assert len((await ctx.http.get(history)).json()["history"]) == 1
    async with ctx.db() as db, db.begin():
        rec = await db.scalar(select(m.IncidentRevision))
        frozen = rec.snapshot["identity_scope"] | {
            "device_fingerprints": [fingerprint("station"), fingerprint("other")]
        }
        rec.snapshot = rec.snapshot | {"identity_scope": frozen}
    assert (await ctx.http.get(case)).status_code == 200
    assert (await ctx.http.get(revisions)).json()["history"] == []
    assert (await ctx.http.get(history)).status_code == 404
    ctx.actor.device_ids = frozenset({"station", "other"})
    assert len((await ctx.http.get(revisions)).json()["history"]) == 1
    async with ctx.db() as db, db.begin():
        rec = await db.scalar(select(m.IncidentRevision))
        rec.snapshot = rec.snapshot | {
            "observation_ids": [*rec.snapshot["observation_ids"], "removed"]
        }
    assert (await ctx.http.get(revisions)).json()["history"] == []
    assert (await ctx.http.get(history)).status_code == 404
