"""真实签发、入库、跨域关联、调查 API 和行锁。只在独立库回放。"""

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from fastapi import HTTPException
from sqlalchemy import select

from app.core.config import configured_investigators
from app.db import models as m
from app.services import business_scope
from app.services import incident_work as work
from tests.unit.test_incident_review import desk as desk

pytestmark = pytest.mark.asyncio


@pytest_asyncio.fixture
async def case(desk, monkeypatch):
    ctx = desk
    ctx.actor.subject = "bob"
    for module in (work, business_scope):
        monkeypatch.setattr(module, "get_settings", lambda: ctx.settings)
    ctx.names = ["bob", "alice", "tom", "other"]
    ctx.acl = {name: ["station"] for name in ctx.names}
    ctx.acl["other"] = ["elsewhere"]

    def sync():
        ctx.settings.soc_investigators = json.dumps({"lab": ctx.names, "other": ["alcie"]})
        ctx.settings.soc_device_grants = json.dumps({"lab": ctx.acl})

    ctx.sync = sync
    sync()
    ctx.login["task_id"] = ctx.read["task_id"] = ctx.upload["task_id"] = "a"
    ctx.read.update(classification="restricted", bulk=False, returned_rows=1500)
    await ctx.send(ctx.login, ctx.read)
    await ctx.checkpoint(59)
    ctx.work_path = f"/api/v1/incidents/{ctx.case_id}"
    assert ctx.version == 1

    async def post(operation, revision, *, status=200, **extra):
        url = ctx.work_path + ("/work-assignee" if operation == "check" else "/work")
        body = dict(publication_version=ctx.version, revision=revision)
        if operation != "check":
            body.update(operation=operation, reason="已核对登录与上传记录")
        result = await ctx.http.post(url, json=body | extra)
        assert result.status_code == status, result.text
        return result.json()

    async def task():
        result = await ctx.http.get(ctx.work_path)
        assert result.status_code == 200, result.text
        return result.json()["work"]

    ctx.post = post
    ctx.task = task
    return ctx


async def test_unverified_or_revoked_nomination_never_binds(case):
    ctx = case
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


async def test_transfer_revocation_routing_and_new_publication(case):
    ctx = case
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
    await ctx.send(ctx.upload)
    await ctx.checkpoint(92)
    assert ctx.version == 2
    task = await ctx.task()
    assert task["sender"] == "bob" and task["assignee"] == "alice"
    assert task["revision"] == 0 and set(task["operations"]) == {"withdraw", "reassign"}
    assert not (await ctx.preview())["can_confirm"]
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
    assert prior.json()["history"][0]["details"]["assignee"] == "alice"


@pytest.mark.parametrize("cause", ["expired", "disabled", "devices", "legacy"])
async def test_takeover_needs_a_reason_and_checks_current_authority(case, cause):
    ctx = case
    await ctx.post("claim", 0)
    await ctx.post("escalate", 1, assignee="alice")
    ctx.actor.subject = "tom"
    await ctx.post("takeover", 2, status=409)
    if cause == "expired":
        async with ctx.db.begin() as db:
            row = await db.get(m.CrossDomainIncident, ctx.case_id)
            row.work_due_at = datetime.now(UTC) - timedelta(minutes=1)
    elif cause == "legacy":
        async with ctx.db.begin() as db:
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
        await ctx.send(ctx.upload)
        await ctx.checkpoint(92)
        assert not (await ctx.preview())["can_confirm"]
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


async def test_legacy_review_is_read_only_and_new_calls_need_an_outcome(case):
    ctx = case
    await ctx.post("claim", 0)
    await ctx.post("review", 1, status=422)
    async with ctx.db.begin() as db:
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
            )
        )
    assert "resolve" not in (await ctx.task())["operations"]
    await ctx.post("resolve", 2, status=409)
    await ctx.post("review", 2, outcome="no_action")
    assert (await ctx.post("resolve", 3))["state"] == "resolved"
    assert (await ctx.task())["history"][2]["details"]["outcome"] == "legacy"


@pytest.mark.parametrize("extra", [{"follow_up_self": True}, {"follow_up_ticket": "SOC-121"}])
async def test_resolution_requires_explicit_accountability(case, extra):
    ctx = case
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


async def test_one_winner_on_concurrent_claim(case):
    ctx = case
    await ctx.post("escalate", 0)

    async def claim(name):
        try:
            async with ctx.db.begin() as db:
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


async def test_invalid_roster_raises():
    for value in (
        '{"lab":["alice","alice"]}',
        '{"lab":["*"]}',
        '{"lab":[],"lab":[]}',
        '{"lab":[" "]}',
    ):
        with pytest.raises(ValueError):
            configured_investigators(value)
