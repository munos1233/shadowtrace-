"""固定查询经隔离授权和安全投影生成证据，旧兼容通道保持到期。"""

from unittest.mock import AsyncMock

import pytest
from sqlalchemy import select

from app.core.config import Settings
from app.core.errors import ToolCallGrantDeniedError, ToolCallGrantUnavailableError
from app.db import models as orm
from app.services.evidence_projection import bind_evidence_projection, bind_evidence_query_scope
from app.services.safe_tool_projection import SafeToolProjectionService
from app.services.tool_call_grant_service import ToolCallGrantService
from app.tools.demo_evidence import DemoEvidenceQueries, use_demo_grants
from tests.test_tools.tool_system_fixtures import DEFAULT_SCOPE, WINDOW

QUERY = "query_account_login"
AGENT = "evidence_agent"
PARAMS = {"account": "zhangsan", "time_range": WINDOW}
SCOPE = DEFAULT_SCOPE.model_copy(update={"source_product": "mock_xdr", "source_object_id": "seed"})


def demo_settings():
    return Settings(
        APP_ENV="development",
        SIMULATION_ENABLED=True,
        SOURCE_MODE="mock_xdr",
        TOOL_MODE="mock",
        LLM_MODE="mock",
        DISPOSITION_MODE="mock_xdr",
        DISPOSITION_ADAPTER_KIND="mock",
        TOOL_CALL_COMPATIBILITY_PATH_ENABLED=True,
        TOOL_CALL_COMPATIBILITY_SUNSET="2020-01-01",
    )


@pytest.mark.parametrize(
    "override",
    [
        {"app_env": "production"},
        {"source_mode": "sdk"},
        {"simulation_enabled": False},
        {"tool_mode": "live"},
        {"disposition_mode": "live"},
        {"llm_mode": "live"},
        {"disposition_adapter_kind": "live"},
        {"tool_call_compatibility_path_enabled": False},
    ],
)
def test_demo_grants_require_isolated_runtime(override):
    settings = demo_settings()
    assert use_demo_grants(settings)
    assert not use_demo_grants(settings.model_copy(update=override))


@pytest.mark.asyncio
async def test_demo_evidence_bound_projection_and_limit(
    shadow_db, tool_executor, evidence_projection, audit
):
    events = AsyncMock()
    events.get_evidence_query_scope.return_value = SCOPE
    grants = ToolCallGrantService(shadow_db)
    path = DemoEvidenceQueries(tool_executor, events, grants, demo_settings())
    with bind_evidence_projection(evidence_projection), bind_evidence_query_scope(SCOPE):
        result = await path.call(QUERY, PARAMS, "evt-demo", agent_name=AGENT)
    events.get_evidence_query_scope.assert_awaited_once_with("evt-demo")
    assert audit.starts == audit.finishes == 1
    assert result.data["records"] and result.data["source_references"]
    assert result.confidence is not None
    async with shadow_db() as db:
        grant = (await db.scalars(select(orm.ToolCallGrantORM))).one()
        attempt = (await db.scalars(select(orm.ToolCallAttemptORM))).one()
    assert grant.tenant_id == SCOPE.source_tenant_id
    assert grant.scope["allowed_tools"] == [QUERY]
    assert grant.execution_principal["agent_name"] == AGENT
    assert grant.attempt_count == grant.max_calls == 1
    assert grant.grant_id == attempt.grant_id and attempt.projection_hash
    assert attempt.status == "success" and attempt.event_id == "evt-demo"
    with pytest.raises(ToolCallGrantDeniedError):
        await grants.reserve_attempt(
            grant.grant_id, tool_name=QUERY, params=PARAMS, event_id="evt-demo"
        )

    # 完整外层与数据字段都必须合规，不能因安全投影只返回 data 就略过任一层。
    for invalid in ({"confidence": None}, {"data": {"records": []}}):
        projection = SafeToolProjectionService(tool_executor.registry).project(
            QUERY, result.model_copy(update=invalid), grant_id="demo", attempt_id="attempt"
        )
        assert "schema_validation_failed" in projection.taint_flags and not projection.data


@pytest.mark.asyncio
async def test_no_fallback_on_wrong_scope_or_grant_failure(tool_executor, audit):
    events, grants = AsyncMock(), AsyncMock()
    events.get_evidence_query_scope.return_value = SCOPE
    grants.available = True
    path = DemoEvidenceQueries(tool_executor, events, grants, demo_settings())
    for changed in (
        {"connector_ids": frozenset({"other"})},
        {"source_tenant_id": "other"},
        {"source_product": "sdk"},
        {"source_object_id": "other"},
    ):
        with (
            bind_evidence_query_scope(SCOPE.model_copy(update=changed)),
            pytest.raises(ToolCallGrantUnavailableError),
        ):
            await path.call(QUERY, PARAMS, "evt-demo", agent_name=AGENT)
    with bind_evidence_query_scope(SCOPE):
        for name, params, agent in (
            (QUERY, {**PARAMS, "connector_id": "spoof"}, AGENT),
            (QUERY, {**PARAMS, "tenant_id": "other"}, AGENT),
            (QUERY, PARAMS, "react_engine"),
            ("isolate_host", PARAMS, AGENT),
        ):
            with pytest.raises(ToolCallGrantUnavailableError):
                await path.call(name, params, "evt-demo", agent_name=agent)
        grants.issue_grant.assert_not_awaited()
        grants.issue_grant.side_effect = ToolCallGrantUnavailableError("ledger offline")
        with pytest.raises(ToolCallGrantUnavailableError, match="ledger offline"):
            await path.call(QUERY, PARAMS, "evt-demo", agent_name=AGENT)
        grants.issue_grant.assert_awaited_once()
    assert audit.starts == audit.finishes == 0
