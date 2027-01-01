"""B4 在隔离库安装独立 wheel，逐项核对承诺、计划、执行、归档与授权。"""

from dataclasses import replace
from datetime import timedelta
from functools import cache

import pytest
from sqlalchemy import select

from app.adapters import extension, factory
from app.agents.evidence_agent import EvidenceAgent
from app.agents.rules.response_plan_quality_gate import evidence_blocks_high_impact_actions
from app.core.auth import Principal
from app.db import models as m
from app.ingestion.source_ingester import SourceIngester
from app.models.agent_io import EvidenceAgentInput, TriageResult
from app.services.evidence_query_plan_service import (
    resolve_evidence_query_plan,
    sanitize_planned_tools,
)
from app.services.investigation_capability import capability
from app.services.tool_call_grant_service import ToolCallGrantService
from app.tools.executor import ToolExecutor
from app.tools.fixed_evidence import LiveEvidenceQueries
from app.tools.registry import ToolRegistry
from tests.unit.test_adapter_sdk import install, site
from tests.unit.test_adapter_sdk import package as package
from tests.unit.test_auto_admission import _services

ACCOUNT = "query_account_login"
FILE = "query_file_access"
TOOLS = [ACCOUNT, FILE]
ACTOR = Principal(subject="analyst", tenant_id="lab", roles=["analyst"])
TRIAGE = TriageResult(
    event_type="account_anomaly",
    severity="high",
    need_investigation=True,
    entities={"accounts": [{"entity_id": "acct", "username": "acct"}]},
)


def test_empty_is_explicit():
    assert sanitize_planned_tools(TOOLS, allowlisted=frozenset()) == ([], TOOLS)
    for names in [TOOLS, [], ["disable_account"], [FILE]]:
        p = resolve_evidence_query_plan(TRIAGE, planned_tools=names, allowlisted=frozenset())
        assert not p.tools and set(p.missing_mandatory_tools) == set(TOOLS)
        assert "manifest_disabled_tools" in p.degraded_reasons
    p = resolve_evidence_query_plan(
        TRIAGE, planned_tools=[FILE], allowlisted=frozenset({ACCOUNT, "query_dns"})
    )
    assert (
        p.tools == [ACCOUNT] and p.missing_mandatory_tools == [FILE] and not p.used_safety_baseline
    )


async def setup_site(package, db, monkeypatch, *, old=False):
    if not old:
        install(package, version="1.1.0", entry="register_evidence")
    cfg = site(
        SOC_ADAPTER_VERSION="1.0.0" if old else "1.1.0",
        TASK_MODE="celery",
        LLM_MODE="openai_compatible",
        LLM_PRIMARY_MODEL="local-replay",
        LLM_API_KEY="fixture",
        LLM_API_BASE_URL="https://fixture.invalid",
        LLM_FALLBACK_MODELS="",
        LLM_MODEL_PRICES={
            "local-replay": {"price_version": "v1", "prompt_per_1k": 0.1, "completion_per_1k": 0.1}
        },
        AUTO_INVESTIGATE_ENABLED=False,
        ORCHESTRATION_MODE="graph",
        TOOL_CALL_COMPATIBILITY_PATH_ENABLED=False,
    )
    ctx = _services(db, cfg, monkeypatch)
    ctx.plugin = extension.installed(cfg)
    result = await SourceIngester(ctx.events, db, source_mode="adapter").poll(
        factory.build_source_adapter(cfg), ctx.plugin.object_kinds, batch_size=50
    )
    assert result.accepted == 1 and not result.errors
    async with db() as session:
        ctx.row = (await session.scalars(select(m.SecurityEvent))).one()
    return ctx


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "scenario", ["both", "legacy", "one", "timeout", "stale", "partial", "empty", "revision"]
)
async def test_live_evidence(package, audit_db, monkeypatch, scenario):
    ctx = await setup_site(package, audit_db, monkeypatch, old=scenario == "legacy")
    original = ctx.plugin
    ready = capability(ctx.row, ACTOR, ctx.settings)
    if scenario == "one":
        ctx.plugin = replace(original, evidence_queries=original.evidence_queries[:1])
    if scenario in {"timeout", "partial", "stale", "empty", "revision"}:
        q = original.evidence_queries[0]

        async def altered(request):
            if scenario == "timeout":
                raise TimeoutError()
            page = await q.query(request)
            if scenario == "revision":
                async with audit_db.begin() as db:
                    row = await db.get(m.SecurityEvent, ctx.row.event_id)
                    row.primary_conflict = True
                return page
            if scenario == "stale":
                return replace(page, synced_at=page.synced_at - timedelta(hours=3))
            if scenario == "empty":
                return replace(page, records=())
            return replace(page, complete=False)

        ctx.plugin = replace(
            original, evidence_queries=(replace(q, query=altered), *original.evidence_queries[1:])
        )
    if original is not ctx.plugin:
        monkeypatch.setattr(extension, "_load", cache(lambda *_: ctx.plugin))
    view = capability(ctx.row, ACTOR, ctx.settings)
    assert view.configured and view.online and view.can_analyze and view.response_operations, view
    expected = [] if scenario == "legacy" else [ACCOUNT] if scenario == "one" else TOOLS
    assert view.available_queries == expected and view.required_queries == TOOLS, view
    assert view.can_propose_response == (expected == TOOLS)
    from app.api.v1.health import _tool_health
    from app.services.business_scope import scope_for

    admin = ACTOR.model_copy(update={"roles": ["admin"]})
    for actor in (admin, admin.model_copy(update={"device_ids": frozenset()})):
        provider, loop = _tool_health(
            actor, ctx.settings, factory.adapter_view(ctx.settings), scope_for(actor, ctx.settings)
        )
        visible = expected if actor is admin else []
        assert provider["available_queries"] == visible
        assert provider["requires_event_check"]
        assert provider["capability"]["query"] == ("SUPPORTED" if visible else "UNSUPPORTED")
        assert ("account_anomaly" in provider["covered_event_types"]) == (visible == TOOLS)
        assert loop == (visible == TOOLS)
    if scenario == "one":
        assert ready.policy_version != view.policy_version
    executor = LiveEvidenceQueries(
        ToolExecutor(registry=ToolRegistry()),
        ctx.events,
        ToolCallGrantService(audit_db),
        ctx.settings,
    )
    agent = EvidenceAgent(
        tool_executor=executor,
        event_service=ctx.events,
        session_factory=audit_db,
        default_time_range={"start": "2025-12-31T23:00:00Z", "end": "2026-01-01T01:00:00Z"},
    )
    result = await agent._run(
        EvidenceAgentInput(
            event_id=ctx.row.event_id, alert_text="acct", triage_result=TRIAGE, required_tools=TOOLS
        )
    )
    assert agent.last_query_plan.tools == expected, (agent.last_query_plan, result.gaps)
    assert len(agent.last_query_timings) == len(expected)
    assert evidence_blocks_high_impact_actions(evidence_output=result) == (scenario != "both"), (
        result.gaps
    )
    assert not agent.last_persist_error
    async with audit_db() as session:
        rows = list(await session.scalars(select(m.Evidence)))
        attempts = list(await session.scalars(select(m.ToolCallAttemptORM)))
        assert len(rows) == len(result.evidence_list)
        assert len(attempts) == len(expected) and all(t.projection_hash for t in attempts)
        assert not await session.scalar(select(m.Action))
        if scenario == "both":
            assert {r.source_ref["source_object_id"] for r in rows} == {"login-1", "file-1"}
            assert not result.gaps and result.overall_confidence > 0
        elif scenario in {"partial", "stale"}:
            assert len(rows) == 2 and result.gaps[0].reason == "query_incomplete", result.gaps
        elif scenario == "timeout":
            assert len(rows) == 1 and result.gaps[0].reason == "query_timeout", result.gaps
            assert sorted(t.status for t in attempts) == ["success", "timeout"]
        elif scenario == "revision":
            assert not any(r.source == "identity" for r in rows)
        else:
            assert len(rows) == (0 if scenario == "legacy" else 1), result.gaps


@pytest.mark.asyncio
async def test_archive_failure_does_not_borrow_another_runs_success(package, audit_db, monkeypatch):
    import asyncio

    ctx = await setup_site(package, audit_db, monkeypatch)
    executor = LiveEvidenceQueries(
        ToolExecutor(registry=ToolRegistry()),
        ctx.events,
        ToolCallGrantService(audit_db),
        ctx.settings,
    )
    agent = EvidenceAgent(
        tool_executor=executor,
        event_service=ctx.events,
        session_factory=audit_db,
        default_time_range={"start": "2025-12-31T23:00:00Z", "end": "2026-01-01T01:00:00Z"},
    )
    params = EvidenceAgentInput(
        event_id=ctx.row.event_id, alert_text="acct", triage_result=TRIAGE, required_tools=TOOLS
    )
    failed = asyncio.Event()
    resume = asyncio.Event()
    saved = agent.evidence_repository.upsert_batch

    async def archive(rows):
        if not failed.is_set():
            raise RuntimeError("archive unavailable")
        await saved(rows)

    async def pause(event_id, tool_name, **kwargs):
        if tool_name == "evidence_upsert":
            failed.set()
            await resume.wait()

    monkeypatch.setattr(agent.evidence_repository, "upsert_batch", archive)
    monkeypatch.setattr(agent, "_note_timing", pause)

    async def first():
        result = await agent._run(params)
        assert (
            agent.last_persist_error and agent.last_query_timings[-1]["status"] == "persist_failed"
        )
        assert {gap.reason for gap in result.gaps} == {"archive_failed"}
        assert not result.evidence_list and evidence_blocks_high_impact_actions(
            evidence_output=result
        )

    a = asyncio.create_task(first())
    try:
        await asyncio.wait_for(failed.wait(), 30)
        second = await agent._run(params)
        assert len(second.evidence_list) == 2 and not agent.last_persist_error
        assert not evidence_blocks_high_impact_actions(evidence_output=second)
    finally:
        resume.set()
        await a
    assert len(agent.last_query_timings) == 2

    # 同一秒的不同记录不能因域和类型相同而被折叠。
    item = second.evidence_list[0]
    other = item.model_copy(deep=True)
    other.source_ref.source_object_id = "another-record"
    assert len(agent._dedup_and_sort([item, other, item], keep_records=True)) == 2
    more = params.model_copy(deep=True)
    more.alert_text = "acct other"
    more.triage_result.entities.accounts.append(
        TRIAGE.entities.accounts[0].model_copy(update={"entity_id": "other", "username": "other"})
    )
    result = await agent._run(more)
    assert len(result.evidence_list) == 2
    assert any(g.reason == "entity_coverage_incomplete" for g in result.gaps)
    assert evidence_blocks_high_impact_actions(evidence_output=result)


@pytest.mark.asyncio
async def test_scoped_site_catalog(package, monkeypatch):
    import httpx

    from app.core.auth import get_principal
    from app.core.config import get_settings
    from app.main import app

    actor = ACTOR
    cfg = site()
    monkeypatch.setitem(app.dependency_overrides, get_principal, lambda: actor)
    monkeypatch.setitem(app.dependency_overrides, get_settings, lambda: cfg)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://local.test"
    ) as client:

        async def names():
            response = await client.get("/api/v1/tools")
            assert response.status_code == 200 and response.headers["X-SOC-Scope"]
            items = response.json()["items"]
            assert all(not item["rollback_supported"] for item in items)
            return {item["tool_name"] for item in items}

        assert await names() == {"disable_account"}
        install(package, version="1.1.0", entry="register_evidence")
        cfg = site(SOC_ADAPTER_VERSION="1.1.0")
        assert await names() == {ACCOUNT, FILE, "disable_account"}
        actor = ACTOR.model_copy(update={"tenant_id": "another"})
        assert not await names()
        actor = ACTOR.model_copy(update={"device_ids": frozenset({"different"})})
        assert not await names()
