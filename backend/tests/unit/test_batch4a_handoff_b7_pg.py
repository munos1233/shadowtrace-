"""Batch 4A regression tests: B7 incident handoff recovery, roster checks,
nomination verification, withdraw/reassign/takeover, explicit review outcome,
follow-up accountability, and concurrent claim CAS on isolated PostgreSQL.
"""

from __future__ import annotations

import asyncio
import json
import os
import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
import pytest_asyncio
from fastapi import FastAPI, HTTPException
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1 import incidents as incidents_api
from app.api.v1.deps import _get_session_factory
from app.api.v1.errors import register_exception_handlers
from app.core.auth import Principal, get_principal
from app.core.config import Settings, configured_investigators
from app.db import models as m
from app.services import business_scope, cross_context
from app.services import incident_work as work

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def b7_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("DATABASE_URL")
    if not url:
        pytest.skip("set DATABASE_URL for Batch 4A PG tests")
    admin = create_async_engine(url)
    schema = f"b7_{uuid.uuid4().hex}"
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


@pytest_asyncio.fixture
async def b7_ctx(b7_db, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    now = datetime.now(UTC)
    case_id = "cdinc-b7-case-1"
    names = ["bob", "alice", "tom", "other"]
    acl = {"bob": ["station"], "alice": ["station"], "tom": ["station"], "other": ["elsewhere"]}
    settings = Settings(
        APP_ENV="test",
        SOC_INVESTIGATORS=json.dumps({"lab": names, "other": ["alcie"]}),
        SOC_DEVICE_GRANTS=json.dumps({"lab": acl}),
    )
    actor = Principal(subject="bob", tenant_id="lab", roles=["analyst"])

    import app.core.config as cfg_mod

    for mod in (work, business_scope, cfg_mod):
        monkeypatch.setattr(mod, "get_settings", lambda: settings)

    def sync():
        settings.soc_investigators = json.dumps({"lab": names, "other": ["alcie"]})
        settings.soc_device_grants = json.dumps({"lab": acl})

    async with b7_db() as db, db.begin():
        db.add(
            m.SourceConnector(
                connector_id="station", source_product="account_audit", display_name="station"
            )
        )
        await db.flush()
        db.add(
            m.SourceObject(
                source_record_id="src-b7-1",
                source_product="account_audit",
                source_tenant_id="lab",
                connector_id="station",
                source_kind="log",
                source_object_type="login-v1",
                source_object_id="login-1",
                source_updated_at=now,
                ingested_at=now,
                current_state_version=1,
                current_concurrency_token="tok-1",
                current_source_disposition="pending",
                normalized={},
                raw_payload={},
            )
        )
        await db.flush()
        db.add(
            m.BehaviorObservation(
                observation_id="obs-b7-1",
                source_tenant_id="lab",
                detection_scope_id="scope-1",
                source_product="account_audit",
                connector_id="station",
                source_kind="log",
                source_object_id="login-1",
                source_revision=1,
                source_ref={
                    "source_product": "account_audit",
                    "connector_id": "station",
                    "source_kind": "log",
                    "source_object_id": "login-1",
                    "source_object_type": "login-v1",
                    "source_revision": 1,
                },
                observed_at=now,
                ingested_at=now,
                entity_refs=[],
                action="login",
                category="identity",
                normalized_attributes={
                    "account": "u1",
                    "trusted_device_fingerprint": cross_context.fingerprint("station"),
                },
                schema_version="1.0",
                projection_schema_version="1.0",
                content_hash="c" * 64,
                observation_hash="o" * 64,
                idempotency_key="obs-b7-1",
                provenance={"source_record_id": "src-b7-1"},
            )
        )
        await db.flush()
        db.add(
            m.CrossDomainIncident(
                incident_id=case_id,
                source_tenant_id="lab",
                account_id="u1",
                session_id="sess-1",
                identity_key="id-b7-1",
                identity_scope={
                    "authority": "probe",
                    "device_fingerprints": [cross_context.fingerprint("station")],
                    "probe_device_fingerprints": [cross_context.fingerprint("station")],
                },
                risk_score=59,
                risk_level="medium",
                risk_reasons=["anomalous_login"],
                baseline_state={},
                title="B7 test case",
                timeline=[
                    {
                        "relation": "同一会话",
                        "source_class": "account_audit",
                        "source_id": "obs-b7-1",
                        "observed_at": now.isoformat(),
                    }
                ],
                weak_context=[],
                sequence_ids=["seq-1"],
                sequence_hashes=["h" * 64],
                observation_ids=["obs-b7-1"],
                source_object_ids=["login-1"],
                candidate_ids=[],
                first_seen=now,
                last_seen=now,
                publication_version=1,
                work_due_at=now + timedelta(hours=4),
                work_floor=0,
            )
        )

    app = FastAPI()
    register_exception_handlers(app)
    app.include_router(incidents_api.router, prefix="/api/v1")
    app.dependency_overrides[get_principal] = lambda: actor
    app.dependency_overrides[_get_session_factory] = lambda: b7_db

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        class Ctx:
            def __init__(self):
                self.db = b7_db
                self.http = client
                self.actor = actor
                self.settings = settings
                self.names = names
                self.acl = acl
                self.sync = sync
                self.case_id = case_id
                self.version = 1
                self.work_path = f"/api/v1/incidents/{case_id}"

            async def post(self, operation, revision, *, status=200, **extra):
                url = self.work_path + ("/work-assignee" if operation == "check" else "/work")
                body = dict(publication_version=self.version, revision=revision)
                if operation != "check":
                    body.update(operation=operation, reason="已核对登录与上传记录")
                res = await self.http.post(url, json=body | extra)
                assert res.status_code == status, res.text
                return res.json()

            async def task(self):
                res = await self.http.get(f"/api/v1/cross-domain-incidents/{self.case_id}")
                assert res.status_code == 200, res.text
                return res.json()["work"]

            async def bump_version(self):
                old_ver = self.version
                self.version += 1
                async with self.db() as db, db.begin():
                    row = await db.get(m.CrossDomainIncident, self.case_id)
                    db.add(
                        m.IncidentRevision(
                            source_tenant_id="lab",
                            incident_id=self.case_id,
                            revision=old_ver,
                            family="cross",
                            scope_key="station",
                            retired_by=self.version,
                            reason="updated",
                            case_version=f"v{old_ver}",
                            snapshot={"observation_ids": list(row.observation_ids)},
                            retired_at=datetime.now(UTC),
                        )
                    )
                    row.publication_version = self.version
                    row.risk_score = 92
                    row.risk_level = "critical"

        yield Ctx()


async def test_unverified_or_revoked_nomination_never_binds(b7_ctx):
    ctx = b7_ctx
    await ctx.post("claim", 0)
    assert (await ctx.task())["can_nominate"]
    for invalid in ("alcie", "bob", "other", "missing"):
        for op in ("check", "escalate"):
            await ctx.post(op, 1, status=422, assignee=invalid)
    assert await ctx.post("check", 1, assignee="alice") == {"assignee": "alice"}
    ctx.acl["alice"] = []
    ctx.sync()
    await ctx.post("escalate", 1, assignee="alice", status=422)
    ctx.settings.soc_investigators = None
    assert not (await ctx.task())["can_nominate"]
    await ctx.post("escalate", 1, assignee="tom", status=422)
    await ctx.post("escalate", 1)
    await ctx.post("claim", 2, status=409)
    ctx.actor.subject = "tom"
    await ctx.post("claim", 2)
    assert (await ctx.task())["owner"] == "tom"


async def test_transfer_revocation_routing_and_new_publication(b7_ctx):
    ctx = b7_ctx
    await ctx.post("claim", 0)
    await ctx.post("escalate", 1, assignee="alice")
    query = await ctx.http.get("/api/v1/incidents", params={"investigator": "alice"})
    assert query.status_code == 200 and query.json()["cross_domain_total"] == 1
    await ctx.post("withdraw", 2, reason=".", status=422)
    await ctx.post("reassign", 2, assignee="alice", status=422)
    await ctx.post("reassign", 2, assignee="tom", reason="", status=422)
    ctx.actor.subject = "tom"
    for op in ("claim", "takeover", "withdraw"):
        await ctx.post(op, 2, status=409)
    ctx.actor.subject = "bob"
    await ctx.bump_version()
    task = await ctx.task()
    assert task["sender"] == "bob" and task["assignee"] == "alice"
    assert task["revision"] == 0 and set(task["operations"]) == {"withdraw", "reassign"}
    await ctx.post("reassign", 0, assignee="tom")
    ctx.actor.subject = "alice"
    await ctx.post("claim", 1, status=409)
    await ctx.post("withdraw", 1, status=409)
    ctx.actor.subject = "bob"
    await ctx.post("withdraw", 1)
    assert (await ctx.task())["mine"]
    await ctx.post("escalate", 2, assignee="tom")
    ctx.actor.subject = "tom"
    await ctx.post("claim", 3)
    task = await ctx.task()
    assert task["owner"] == "tom" and task["assignee"] is None
    log = list(reversed(task["history"]))
    assert [e["operation"] for e in log] == ["reassign", "withdraw", "escalate", "claim"]
    assert all(e["reason"] for e in log)
    assert log[0]["details"]["prior_version"] == 1
    assert log[0]["details"]["previous_assignee"] == "alice"
    assert log[0]["details"]["assignee"] == log[1]["details"]["previous_assignee"] == "tom"
    prior = await ctx.http.get(ctx.work_path + "/work-history", params={"version": 1})
    assert prior.status_code == 200


@pytest.mark.parametrize("cause", ["expired", "disabled", "devices", "legacy"])
async def test_takeover_needs_a_reason_and_checks_current_authority(b7_ctx, cause):
    ctx = b7_ctx
    await ctx.post("claim", 0)
    await ctx.post("escalate", 1, assignee="alice")
    ctx.actor.subject = "tom"
    await ctx.post("takeover", 2, status=409)
    if cause == "expired":
        async with ctx.db() as db, db.begin():
            row = await db.get(m.CrossDomainIncident, ctx.case_id)
            row.work_due_at = datetime.now(UTC) - timedelta(minutes=1)
    elif cause == "legacy":
        async with ctx.db() as db, db.begin():
            record = await db.get(m.IncidentWorkLog, ("lab", ctx.case_id, 1, 2))
            record.details = {"from_owner": None, "assignee": "alcie"}
        task = await ctx.task()
        assert task["sender"] == "bob"
    elif cause == "disabled":
        ctx.names.remove("alice")
        ctx.sync()
        ctx.actor.subject = "alice"
        assert not (await ctx.task())["can_work"]
        await ctx.post("claim", 2, status=403)
        ctx.actor.subject = "tom"
    else:
        ctx.acl["alice"] = ["other"]
        ctx.sync()
        ctx.actor.subject = "alice"
        await ctx.post("claim", 2, status=404)
        ctx.actor.subject = "tom"
    task = await ctx.task()
    revision = task["revision"]
    assert "takeover" in task["operations"]
    await ctx.post("takeover", revision, reason=".", status=422)
    await ctx.post("takeover", revision)
    task = await ctx.task()
    assert task["owner"] == "tom" and task["state"] == "investigating"
    reason = "overdue" if cause == "expired" else "assignment_unavailable"
    assert task["history"][0]["details"]["takeover_basis"] == reason
    assert task["history"][0]["details"]["previous_assignee"] == (
        "alcie" if cause == "legacy" else "alice"
    )
    ctx.names.remove("tom")
    ctx.sync()
    ctx.actor.subject = "bob"
    await ctx.post("takeover", revision + 1)
    assert (await ctx.task())["mine"]


async def test_legacy_review_is_read_only_and_new_calls_need_an_outcome(b7_ctx):
    ctx = b7_ctx
    await ctx.post("claim", 0)
    await ctx.post("review", 1, status=422)
    async with ctx.db() as db, db.begin():
        with pytest.raises(HTTPException) as error:
            await work.transition(
                db,
                ctx.actor,
                ctx.case_id,
                work.Decision(
                    publication_version=1, revision=1, operation="review", reason="核对证据摘要"
                ),
            )
        assert error.value.status_code == 422
        db.add(
            m.IncidentWorkLog(
                source_tenant_id="lab",
                incident_id=ctx.case_id,
                publication_version=1,
                revision=2,
                actor="bob",
                owner="bob",
                state="reviewed",
                operation="review",
                reason="历史导入记录",
                details={"outcome": "legacy"},
                created_at=datetime.now(UTC),
            )
        )
    assert "resolve" not in (await ctx.task())["operations"]
    await ctx.post("resolve", 2, status=409)
    await ctx.post("review", 2, outcome="no_action")
    assert (await ctx.post("resolve", 3))["state"] == "resolved"
    assert (await ctx.task())["history"][2]["details"]["outcome"] == "legacy"


@pytest.mark.parametrize("extra", [{"follow_up_self": True}, {"follow_up_ticket": "SOC-121"}])
async def test_resolution_requires_explicit_accountability(b7_ctx, extra):
    ctx = b7_ctx
    await ctx.post("claim", 0)
    await ctx.post("review", 1, outcome="response_required")
    await ctx.post("resolve", 2, status=422)
    await ctx.post("resolve", 2, follow_up_ticket="TBD", status=422)
    await ctx.post("resolve", 2, follow_up_owner="other", status=422)
    await ctx.post("resolve", 2, **extra)
    task = await ctx.task()
    assert task["state"] == "resolved"
    info = task["history"][0]["details"]
    assert info["outcome"] == "response_required" and info["reviewer"] == "bob"
    if "follow_up_ticket" in extra:
        assert info["follow_up_ticket"] == "SOC-121"
    else:
        assert info["follow_up_owner"] == "bob"


async def test_one_winner_on_concurrent_claim(b7_ctx):
    ctx = b7_ctx
    await ctx.post("escalate", 0)

    async def claim(name):
        try:
            async with ctx.db() as db, db.begin():
                await work.transition(
                    db,
                    ctx.actor.model_copy(update={"subject": name}),
                    ctx.case_id,
                    work.Decision(operation="claim", revision=1, publication_version=1),
                )
                return 200
        except HTTPException as exc:
            return exc.status_code

    assert sorted(await asyncio.gather(claim("tom"), claim("alice"))) == [200, 409]
    async with ctx.db() as db:
        entries = (await db.scalars(select(m.IncidentWorkLog))).all()
        assert len(entries) == 2 and {e.revision for e in entries} == {1, 2}


def test_invalid_roster_raises():
    for value in (
        '{"lab":["alice","alice"]}',
        '{"lab":["*"]}',
        '{"lab":[],"lab":[]}',
        '{"lab":[" "]}',
    ):
        with pytest.raises(ValueError):
            configured_investigators(value)
