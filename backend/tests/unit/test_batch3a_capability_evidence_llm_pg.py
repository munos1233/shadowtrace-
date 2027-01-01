"""Batch 3A regression tests: LLM timeout/usage accounting, B4 query planning/envelope/concurrency,
capability honesty, real tool catalog, and scoped operational diagnostics.
"""

from __future__ import annotations

import asyncio
import os
import uuid
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import httpx
import pytest
import pytest_asyncio
from fastapi import Depends, FastAPI
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.agents.base import BaseAgent
from app.agents.evidence_agent import EvidenceAgent, _network_filters, _uncovered_entities
from app.api.v1 import health as health_api
from app.api.v1 import probe_scope
from app.api.v1 import tools as tools_api
from app.core.auth import Principal, get_principal
from app.core.config import Settings, get_settings
from app.core.llm.base import InMemoryLLMCallAuditRecorder, LLMMessage, LLMProviderError
from app.core.llm.factory import get_llm_client
from app.db import models as m
from app.models.agent_io import CollectionStatus, EvidenceAgentInput, TriageResult
from app.models.entities import AccountEntity, EntitySet, HostEntity, IPEntity
from app.models.enums import (
    EventType,
    Severity,
    SourceObjectKind,
    ToolCategory,
)
from app.models.source import SourceReference
from app.models.tool_meta import (
    RoutingKind,
    SideEffectLevel,
    ToolMeta,
    ToolResult,
    ToolResultStatus,
)
from app.providers.llm.openai_compatible import OpenAICompatibleLLMClient
from app.services import incident_model_review, probe_review
from app.services.evidence_projection import EvidenceQueryScope
from app.services.evidence_query_plan_service import resolve_evidence_query_plan
from app.services.investigation_capability import investigation_capability
from app.services.investigation_intent_service import InvestigationIntentService
from app.services.safe_tool_projection import SafeToolProjectionService
from app.tools.bound_tool_executor import BoundToolExecutor
from app.tools.registry import ToolRegistry


@pytest_asyncio.fixture
async def b3a_db():
    url = os.environ.get("EDR_PROBE_TIMELINE_PG_URL") or os.environ.get("DATABASE_URL")
    if not url:
        pytest.skip("set EDR_PROBE_TIMELINE_PG_URL for Batch 3A PG tests")
    admin = create_async_engine(url)
    schema = f"b3a_{uuid.uuid4().hex}"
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


# --------------------------------------------------------------------------- #
# 1. LLM timeout & usage accounting
# --------------------------------------------------------------------------- #


@pytest.mark.asyncio
async def test_openai_require_usage_and_factory_forwarding():
    def _make_client(usage_payload):
        def handler(_req: httpx.Request) -> httpx.Response:
            body = {
                "model": "gpt-test",
                "choices": [
                    {
                        "message": {"role": "assistant", "content": '{"ok": true}'},
                        "finish_reason": "stop",
                    }
                ],
            }
            if usage_payload is not None:
                body["usage"] = usage_payload
            return httpx.Response(200, json=body)

        return OpenAICompatibleLLMClient(
            base_url="http://llm.test/v1",
            api_key="sk-test",
            primary_model="gpt-test",
            require_usage=True,
            audit_recorder=InMemoryLLMCallAuditRecorder(),
            client=httpx.AsyncClient(transport=httpx.MockTransport(handler)),
        )

    msgs = [LLMMessage(role="user", content="hi")]
    for bad in (
        None,
        {},
        {"prompt_tokens": 0, "completion_tokens": 5},
        {"prompt_tokens": True, "completion_tokens": 1},
        {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 99},
    ):
        client = _make_client(bad)
        with pytest.raises(LLMProviderError) as exc_info:
            await client._request(
                msgs, model_name="gpt-test", temperature=0.0, max_tokens=10, json_mode=True
            )
        assert exc_info.value.error_code == "llm_usage_unconfirmed"
        assert exc_info.value.retryable is False

    # Omitted total_tokens is accepted when prompt_tokens > 0 and completion_tokens >= 0.
    ok_client = _make_client({"prompt_tokens": 12, "completion_tokens": 3})
    resp = await ok_client._request(
        msgs, model_name="gpt-test", temperature=0.0, max_tokens=10, json_mode=True
    )
    assert resp.prompt_tokens == 12
    assert resp.completion_tokens == 3
    assert resp.total_tokens == 15

    # Factory forwards require_usage=True.
    settings = Settings(
        LLM_MODE="openai_compatible",
        LLM_API_BASE_URL="http://llm.test/v1",
        LLM_API_KEY="sk-test",
        LLM_PRIMARY_MODEL="gpt-test",
    )
    built = get_llm_client(settings=settings, require_usage=True, audit_recorder=AsyncMock())
    assert getattr(built, "_require_usage", False) is True


@pytest.mark.asyncio
async def test_review_timeout_respects_shorter_client_timeout(monkeypatch):
    seen_timeouts: list[float] = []

    class _FakeClient:
        def __init__(self, timeout_seconds: float):
            self.timeout_seconds = timeout_seconds

        async def chat(self, *args, **kwargs):
            seen_timeouts.append(kwargs["timeout"])
            return SimpleNamespace(
                model_name="fixture-model",
                parsed=probe_review.Assessment(
                    conclusion="insufficient",
                    explanation="证据有限",
                    alternative="可能是正常操作",
                    next_check="核查进程来源",
                    references=[1],
                ),
            )

    class _FakeGuard:
        async def validate(self, _agent, parsed, _ctx):
            return SimpleNamespace(sanitized_output=parsed)

    import app.core.guardrails as guardrails

    monkeypatch.setattr(guardrails, "OutputGuard", _FakeGuard)
    proj = {"steps": [{"index": 1, "category": "execute"}], "network": "connect_unverified"}
    await incident_model_review._assess("inc-1", proj, _FakeClient(12))
    await incident_model_review._assess("inc-1", proj, _FakeClient(90))
    assert seen_timeouts == [12, 55]

    seen_timeouts.clear()
    current = {
        "facts": [
            {
                "index": 1,
                "relation": "trigger",
                "name": "PROC_EXEC",
                "category": "process",
                "dimensions": {},
                "time": "2027-01-01T00:00:00+00:00",
            }
        ],
        "collections": [],
        "gaps": [],
    }
    monkeypatch.setattr(probe_review, "assert_minimized_outbound", lambda _p: None)
    await probe_review.assess("evt-1", current, None, _FakeClient(15))
    await probe_review.assess("evt-1", current, None, _FakeClient(120))
    assert seen_timeouts == [15, 55]


# --------------------------------------------------------------------------- #
# 2. B4 query planning, envelope validation & concurrency isolation
# --------------------------------------------------------------------------- #


def test_query_plan_empty_allowlist_and_published_required():
    triage = TriageResult(
        event_type=EventType.A1_PROCESS,
        severity=Severity.HIGH,
        need_investigation=True,
        entities=EntitySet(
            accounts=[AccountEntity(entity_id="a1", username="alice")],
            hosts=[HostEntity(entity_id="h1", hostname="host-1")],
        ),
    )
    # Empty allowlist must NOT fall back to all 7 tools.
    plan = resolve_evidence_query_plan(
        triage,
        planned_tools=["query_dns"],
        allowlisted=frozenset(),
        published_required=frozenset({"query_network_flow"}),
    )
    assert plan.tools == []
    assert "query_account_login" in plan.missing_mandatory_tools
    assert "query_network_flow" in plan.missing_mandatory_tools
    assert "query_dns" in plan.unavailable_tools
    assert "query_dns" not in plan.rejected_tools or "manifest_disabled_tools" in plan.degraded_reasons


def test_safe_tool_projection_envelope_and_bound_executor_confidence():
    async def _dummy_tool(params, **kwargs):
        return {}

    registry = ToolRegistry()
    envelope_schema = ToolResult.model_json_schema()
    meta = ToolMeta(
        tool_name="query_asset_info",
        description="asset",
        tool_category=ToolCategory.QUERY,
        routing_kind=RoutingKind.TOOL_PROVIDER_ONLY,
        side_effect_level=SideEffectLevel.NONE,
        input_schema={"type": "object"},
        output_schema=envelope_schema,
    )
    registry.register(meta, _dummy_tool)
    svc = SafeToolProjectionService(registry)

    res = ToolResult(
        call_id="c1",
        tool_name="query_asset_info",
        provider_name="mock",
        status=ToolResultStatus.SUCCESS,
        data={"records": [{"host": "h1"}]},
        confidence=0.9,
    )
    proj_ok = svc.project("query_asset_info", res, grant_id="g1", attempt_id="a1")
    assert proj_ok.trust_level == "verified"

    bad_res = res.model_copy(update={"status": ToolResultStatus.FAILED})
    proj_bad = svc.project("query_asset_info", bad_res, grant_id="g1", attempt_id="a1")
    assert proj_bad.trust_level == "untrusted"

    @pytest.mark.asyncio
    async def _check_bound():
        from app.models.tool_call_grant import ToolCallMode

        grant = SimpleNamespace(
            grant_id="g1",
            event_id="evt-1",
            tenant_id="t1",
            mode=ToolCallMode.PRODUCTION,
            execution_principal=SimpleNamespace(agent_name="evidence_agent"),
            expires_at=None,
            allowed_tools=["query_asset_info"],
            max_calls=5,
            is_expired=lambda: False,
        )
        grant_svc = AsyncMock()
        grant_svc.reserve_attempt.return_value = (SimpleNamespace(attempt_id="a1"), grant)
        inner = AsyncMock()
        inner.call.return_value = bad_res
        executor = BoundToolExecutor(
            inner=inner,
            grant=grant,
            grant_service=grant_svc,
            registry=registry,
            projection_service=svc,
        )
        executor._precheck = lambda *a, **kw: None  # type: ignore[method-assign]
        out = await executor.call("query_asset_info", {}, "evt-1")
        assert out.result.confidence is None

    asyncio.run(_check_bound())


def test_network_filters_and_uncovered_entities():
    ref = SourceReference(
        source_product="mock_xdr",
        source_tenant_id="t1",
        connector_id="conn-a",
        source_kind=SourceObjectKind.ALERT,
        source_object_type="alert-v1",
        source_object_id="al-1",
    )
    entities = EntitySet(
        accounts=[
            AccountEntity(entity_id="a1", username="alice"),
            AccountEntity(entity_id="a2", username="bob"),
        ],
        ips=[
            IPEntity(
                entity_id="i1",
                address="10.0.0.1",
                scope="internal",
                source_refs=[ref],
                attributes={"normalized_field": "src_ip"},
            ),
            IPEntity(
                entity_id="i2",
                address="198.51.100.1",
                scope="external",
                source_refs=[ref],
                attributes={"normalized_field": "dst_ip"},
            ),
            IPEntity(
                entity_id="i3",
                address="198.51.100.2",
                scope="external",
                source_refs=[ref],
                attributes={"normalized_field": "dst_ip"},
            ),
        ],
    )
    filters, incomplete = _network_filters(entities)
    assert filters == {"src_ip": "10.0.0.1", "dst_ip": "198.51.100.1"}
    assert incomplete is True

    triage = TriageResult(
        event_type=EventType.A3_NETWORK,
        severity=Severity.HIGH,
        need_investigation=True,
        entities=entities,
    )
    uncovered = _uncovered_entities(triage, ["query_account_login", "query_network_flow"])
    assert set(uncovered) == {"query_account_login", "query_network_flow"}


@pytest.mark.asyncio
async def test_evidence_agent_contextvar_isolation_and_unavailable_gaps():
    class _EmptyToolExec:
        registry = ToolRegistry()

    scope = EvidenceQueryScope(
        source_tenant_id="t1",
        connector_ids=frozenset({"conn-a"}),
        source_product="mock_xdr",
        event_id="evt-1",
    )
    event_svc = AsyncMock()
    event_svc.get_evidence_query_scope.return_value = scope
    event_svc.get_event.return_value = None

    agent = EvidenceAgent(tool_executor=_EmptyToolExec(), event_service=event_svc)
    barrier = asyncio.Event()

    async def _run_one(event_id: str, host: str, wait: bool):
        triage = TriageResult(
            event_type=EventType.A1_PROCESS,
            severity=Severity.MEDIUM,
            need_investigation=True,
            entities=EntitySet(hosts=[HostEntity(entity_id=host, hostname=host)]),
        )
        orig_read = agent._read_execution_plan

        async def _delayed(eid: str):
            if wait:
                await barrier.wait()
            else:
                barrier.set()
            return await orig_read(eid)

        agent._read_execution_plan = _delayed  # type: ignore[method-assign]
        out = await agent._run(EvidenceAgentInput(event_id=event_id, triage_result=triage))
        return out, agent.last_query_plan

    res1, res2 = await asyncio.gather(
        _run_one("evt-1", "host-1", True),
        _run_one("evt-2", "host-2", False),
    )
    out1, plan1 = res1
    out2, plan2 = res2
    assert out1.collection_status is CollectionStatus.FAILED
    assert out2.collection_status is CollectionStatus.FAILED
    assert plan1 is not None and plan2 is not None
    assert "query_edr_process" in plan1.missing_mandatory_tools
    assert any(g.reason == "query_unavailable" for g in out1.gaps)
    assert any(g.reason == "query_unavailable" for g in out2.gaps)


@pytest.mark.asyncio
async def test_base_agent_guardrails_without_shared_current_input():
    seen_ids: list[str] = []

    class _DummyAgent(BaseAgent[SimpleNamespace, dict]):
        agent_name = "dummy"

        async def _run(self, input):
            await asyncio.sleep(0.01)
            return {"event_id": input.event_id}

        async def _build_guard_context(self, current):
            seen_ids.append(current.event_id)
            return {}

    guard = AsyncMock()
    guard.validate.side_effect = lambda _n, out, _ctx: SimpleNamespace(sanitized_output=out)
    agent = _DummyAgent(output_guard=guard)
    await asyncio.gather(
        agent._apply_guardrails({"event_id": "e1"}, SimpleNamespace(event_id="e1")),
        agent._apply_guardrails({"event_id": "e2"}, SimpleNamespace(event_id="e2")),
    )
    assert set(seen_ids) == {"e1", "e2"}
    assert not hasattr(agent, "_current_input")


# --------------------------------------------------------------------------- #
# 3. B4 capability honesty, real tool catalog & scoped operational diagnostics
# --------------------------------------------------------------------------- #


def test_investigation_capability_honesty():
    analyst = Principal(subject="alice", roles=["analyst"], tenant_id="t1")
    event = SimpleNamespace(
        event_id="evt-cap",
        status="new",
        event_type="A1_PROCESS",
        entities={"accounts": [{"entity_id": "a1", "username": "alice"}]},
        creation_source_ref={"connector_id": "conn-a", "source_product": "mock_xdr"},
        investigation_version=1,
    )
    settings_mock = Settings(LLM_MODE="mock", SIMULATION_ENABLED=True, APP_ENV="test")

    cap_empty = investigation_capability(
        principal=analyst, event=event, settings=settings_mock, policy=None, available_queries=set()
    )
    assert cap_empty["evidence_mode"] == "existing_only"
    assert cap_empty["can_propose_response"] is False
    assert set(cap_empty["missing_queries"]) == {"query_account_login", "query_file_access"}

    cap_partial = investigation_capability(
        principal=analyst,
        event=event,
        settings=settings_mock,
        policy=None,
        available_queries={"query_account_login"},
    )
    assert cap_partial["evidence_mode"] == "partial"
    assert cap_partial["can_propose_response"] is False
    assert cap_partial["missing_queries"] == ["query_file_access"]

    cap_active = investigation_capability(
        principal=analyst,
        event=event,
        settings=Settings(
            LLM_MODE="mock", SIMULATION_ENABLED=False, TOOL_MODE="live", APP_ENV="test"
        ),
        policy=None,
        available_queries={"query_account_login", "query_file_access"},
        source_confirmed=True,
    )
    assert cap_active["can_analyze"] is False
    assert cap_active["model_state"] == "model_unavailable"

    cap_stale = investigation_capability(
        principal=analyst,
        event=event,
        settings=settings_mock,
        policy=None,
        available_queries={"query_account_login", "query_file_access"},
        source_confirmed=False,
    )
    assert cap_stale["can_propose_response"] is False

    # Paid LLM with budget disabled or unpriced model blocks analyze.
    s_no_budget = Settings(
        LLM_MODE="openai_compatible",
        LLM_API_BASE_URL="http://llm.test/v1",
        LLM_API_KEY="k",
        LLM_PRIMARY_MODEL="vendor-unknown",
        BUDGET_ENABLED=False,
    )
    cap_nb = investigation_capability(
        principal=analyst, event=event, settings=s_no_budget, policy=None
    )
    assert cap_nb["can_analyze"] is False
    assert cap_nb["model_state"] == "budget_disabled"


@pytest.mark.asyncio
async def test_tools_endpoint_uses_real_registry_and_scope(monkeypatch):
    async def _dummy_tool(params, **kwargs):
        return {}

    registry = ToolRegistry()
    registry.register(
        ToolMeta(
            tool_name="query_dns",
            description="dns",
            tool_category=ToolCategory.QUERY,
            routing_kind=RoutingKind.TOOL_PROVIDER_ONLY,
            side_effect_level=SideEffectLevel.NONE,
            input_schema={"type": "object"},
            output_schema={"type": "object"},
        ),
        _dummy_tool,
    )
    monkeypatch.setattr(tools_api, "get_tool_executor", lambda: SimpleNamespace(registry=registry))
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)

    settings = Settings(
        APP_ENV="test", SOC_DEVICE_GRANTS='{"t1":{"alice":["d1"],"empty":[]}}'
    )
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    app.include_router(tools_api.router, prefix="/api/v1")
    app.dependency_overrides[get_settings] = lambda: settings

    for subject, expected in (("alice", ["query_dns"]), ("empty", [])):
        p = Principal(subject=subject, tenant_id="t1", roles=["analyst"])
        app.dependency_overrides[get_principal] = lambda p=p: p

        async def _get_p(_req=None, p=p):
            return p

        monkeypatch.setattr(probe_scope, "get_principal", _get_p)
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            resp = await client.get("/api/v1/tools")
            assert resp.status_code == 200
            assert resp.headers["cache-control"] == "private, no-store"
            assert [item["tool_name"] for item in resp.json()["items"]] == expected


@pytest.mark.asyncio
async def test_health_diagnostics_honest_and_tenant_scrubbed(monkeypatch):
    scrubbed = health_api._tenant_baseline(
        {
            "status": "degraded",
            "resolved_path": "/etc/secret/change-windows.json",
            "tenant_ids": ["t1", "t2"],
            "required_tenant_ids": ["t1", "t2"],
            "reasons": ["missing_required_tenants:t1,t2", "empty_change_windows:t2", "parse_error"],
        },
        "t1",
    )
    assert scrubbed["resolved_path"] == ""
    assert scrubbed["tenant_ids"] == ["t1"]
    assert scrubbed["reasons"] == ["missing_required_tenants:t1", "parse_error"]

    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.setattr(health_api, "check_postgres", AsyncMock(return_value="ok"))
    monkeypatch.setattr(health_api, "check_redis", AsyncMock(return_value="ok"))
    monkeypatch.setattr(health_api, "check_embedding_provider", AsyncMock(return_value={"status": "ok"}))
    monkeypatch.setattr(health_api, "check_llm_provider", AsyncMock(return_value={"status": "ok"}))
    monkeypatch.setattr(health_api, "_check_loaded_resources", AsyncMock(return_value={"status": "ready"}))
    monkeypatch.setattr(health_api, "_check_playbook_resources", AsyncMock(return_value={"status": "ready"}))
    monkeypatch.setattr(
        health_api,
        "_check_change_window_baseline",
        AsyncMock(return_value={"status": "ready", "resolved_path": "/secret", "tenant_ids": ["t1", "t2"]}),
    )
    import app.tools.executor as exec_mod

    monkeypatch.setattr(exec_mod, "get_tool_executor", lambda: SimpleNamespace(registry=ToolRegistry()))
    settings = Settings(APP_ENV="test", OHOS_PROBE_ENABLED=False, TASK_MODE="background")
    admin = Principal(subject="admin", tenant_id="t1", roles=["admin"])

    app = FastAPI()
    app.include_router(health_api.router, prefix="/api/v1")
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_principal] = lambda: admin

    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        resp = await client.get("/api/v1/ops/health")
        assert resp.status_code == 200
        data = resp.json()
        assert data["tool_provider"]["capability"]["query"] == "UNSUPPORTED"
        assert data["tool_provider"]["capability"]["available_queries"] == []
        assert data["tool_provider"]["capability"]["covered_event_types"] == []
        assert data["state_projection"]["counter_scope"] == "process"
        assert data["change_window_baseline"]["tenant_ids"] == ["t1"]
        assert data["change_window_baseline"]["resolved_path"] == ""


@pytest.mark.asyncio
async def test_pending_dispatch_stats_scoped_pg(b3a_db):
    now = datetime.now(UTC)
    async with b3a_db() as session, session.begin():
        for idx, (tenant, conn) in enumerate((("t1", "d1"), ("t1", "d2"), ("t2", "d3"))):
            ref = {
                "source_product": "ohos_probe",
                "source_tenant_id": tenant,
                "connector_id": conn,
                "source_kind": "alert",
                "source_object_id": f"src-{idx}",
            }
            session.add(
                m.SecurityEvent(
                    event_id=f"evt-{idx}",
                    event_type="A1_PROCESS",
                    title=f"e-{idx}",
                    status="new",
                    creation_source_ref=ref,
                    source_reference_snapshots=[ref],
                    created_at=now,
                    updated_at=now,
                )
            )
            await session.flush()
            session.add(
                m.InvestigationIntent(
                    intent_id=f"int-{idx}",
                    event_id=f"evt-{idx}",
                    intent_kind="auto_investigate",
                    intent_version="v1",
                    request_idempotency_key=f"ik-{idx}",
                    status="pending",
                    created_at=now,
                    updated_at=now,
                )
            )

    svc = InvestigationIntentService(b3a_db, settings=Settings(APP_ENV="test"))
    assert (await svc.pending_dispatch_stats())["pending_count"] == 3
    assert (await svc.pending_dispatch_stats(scope=("t1", None)))["pending_count"] == 2
    assert (await svc.pending_dispatch_stats(scope=("t1", frozenset({"d1"}))))["pending_count"] == 1
    assert (await svc.pending_dispatch_stats(scope=("t1", frozenset())))["pending_count"] == 0
