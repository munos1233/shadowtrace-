"""演示环境的固定查询使用正式授权账本，查询边界只取自事件。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from app.core.config import (
    Settings,
    is_mock_disposition_mode,
    is_mock_source_mode,
    is_mock_tool_mode,
)
from app.core.errors import ToolCallGrantUnavailableError
from app.models.enums import ToolCategory
from app.models.tool_call_grant import (
    EVIDENCE_COMPATIBILITY_QUERY_TOOLS,
    BoundExecutionPrincipal,
    ToolCallGrantCreateRequest,
    ToolCallGrantScope,
)
from app.models.tool_meta import ToolResult
from app.services.event_service import EventService
from app.services.evidence_projection import get_evidence_query_scope
from app.services.safe_tool_projection import SafeToolProjectionService
from app.services.tool_call_grant_resolver import build_principal_id, params_fingerprint
from app.services.tool_call_grant_service import ToolCallGrantService
from app.tools.bound_tool_executor import BoundToolExecutor
from app.tools.executor import ToolExecutor

_RESERVED = frozenset(
    {
        "tenant_id",
        "source_tenant_id",
        "connector_id",
        "connector_ids",
        "source_connector_id",
        "source_object_id",
        "source_product",
        "event_id",
        "agent_name",
        "scope",
    }
)


def use_demo_grants(settings: Settings) -> bool:
    return (
        settings.app_env.strip().lower() == "development"
        and settings.simulation_enabled
        and settings.tool_call_compatibility_path_enabled
        and settings.llm_mode.strip().lower() == "mock"
        and is_mock_source_mode(settings.source_mode)
        and is_mock_tool_mode(settings.tool_mode)
        and is_mock_disposition_mode(settings.disposition_mode)
        and settings.disposition_adapter_kind.strip().lower() == "mock"
    )


@dataclass(frozen=True)
class DemoEvidenceQueries:
    inner: ToolExecutor
    events: EventService
    grants: ToolCallGrantService
    settings: Settings

    async def call(
        self,
        tool_name: str,
        params: dict[str, Any],
        event_id: str,
        *,
        agent_name: str,
        timeout: float | None = None,
    ) -> ToolResult:
        if (
            not use_demo_grants(self.settings)
            or agent_name != "evidence_agent"
            or tool_name not in EVIDENCE_COMPATIBILITY_QUERY_TOOLS
            or _RESERVED.intersection(params)
            or not self.grants.available
            or tool_name
            not in {
                meta.tool_name
                for meta in self.inner.registry.list_available_tools(ToolCategory.QUERY)
            }
        ):
            raise ToolCallGrantUnavailableError("demo evidence query unavailable")

        params = dict(params)
        self.inner.registry.validate_input(tool_name, params)
        scope = get_evidence_query_scope()
        if not is_mock_source_mode(
            scope.source_product or ""
        ) or scope != await self.events.get_evidence_query_scope(event_id):
            raise ToolCallGrantUnavailableError("demo evidence scope mismatch")

        # 固定查询不接收连接器参数。执行上下文绑定完整范围，账本用稳定摘要标识本次查询。
        step = params_fingerprint(
            {
                "event_id": event_id,
                "tool": tool_name,
                "params": params,
                "scope": {
                    **scope.model_dump(mode="json"),
                    "connector_ids": sorted(scope.connector_ids),
                },
            }
        )
        principal = BoundExecutionPrincipal(
            principal_id=build_principal_id(),
            agent_name="evidence_agent",
            actor_type="demo_evidence",
        )
        request = ToolCallGrantCreateRequest(
            event_id=event_id,
            plan_step_id=step,
            tenant_id=scope.source_tenant_id,
            scope=ToolCallGrantScope(allowed_tools=[tool_name]),
            execution_principal=principal,
            max_calls=1,
            valid_for_seconds=60,
            policy_version=self.settings.tool_call_grant_policy_version,
            idempotency_key=f"demo-evidence:{principal.principal_id}:{step}",
        )
        issued = await self.grants.issue_grant(request)
        grant = issued.grant
        if (
            not issued.grant_token
            or grant.event_id != event_id
            or grant.plan_step_id != step
            or grant.tenant_id != scope.source_tenant_id
            or grant.execution_principal != principal
            or grant.scope != request.scope
            or grant.max_calls != 1
            or grant.mode != request.mode
        ):
            raise ToolCallGrantUnavailableError("demo evidence grant mismatch")

        bound = BoundToolExecutor(
            inner=self.inner,
            registry=self.inner.registry,
            grant=grant,
            grant_service=self.grants,
            grant_token=issued.grant_token,
            projection_service=SafeToolProjectionService(self.inner.registry),
        )
        attempt = await bound.call(tool_name, params, event_id, timeout=timeout)
        if attempt.projection.trust_level != "verified":
            raise ToolCallGrantUnavailableError("untrusted demo evidence projection")
        return attempt.result
