"""固定补证的一次性授权。生产、演示共用账本与投影，注册表完全分离。"""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any

from app.adapters.evidence import available_queries, execute_query
from app.adapters.extension import installed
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
from app.models.tool_meta import ToolResult, ToolResultStatus
from app.services.event_service import EventService
from app.services.evidence_projection import EvidenceQueryScope, get_evidence_query_scope
from app.services.safe_tool_projection import SafeToolProjectionService
from app.services.tool_call_grant_resolver import build_principal_id, params_fingerprint
from app.services.tool_call_grant_service import ToolCallGrantService
from app.tools.bound_tool_executor import BoundToolExecutor
from app.tools.executor import ToolExecutor
from app.tools.registry import ToolRegistry
from app.tools.retry import RetryPolicy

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
class FixedEvidenceQueries:
    inner: ToolExecutor
    events: EventService
    grants: ToolCallGrantService
    settings: Settings

    def _executor(self, scope: EvidenceQueryScope) -> ToolExecutor:
        raise NotImplementedError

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
            agent_name != "evidence_agent"
            or tool_name not in EVIDENCE_COMPATIBILITY_QUERY_TOOLS
            or _RESERVED.intersection(params)
            or not self.grants.available
        ):
            raise ToolCallGrantUnavailableError("fixed evidence query unavailable")

        scope = get_evidence_query_scope()
        inner = self._executor(scope)
        if tool_name not in {
            m.tool_name for m in inner.registry.list_available_tools(ToolCategory.QUERY)
        }:
            raise ToolCallGrantUnavailableError("fixed evidence tool unavailable")
        params = dict(params)
        inner.registry.validate_input(tool_name, params)
        if scope != await self.events.get_evidence_query_scope(event_id):
            raise ToolCallGrantUnavailableError("fixed evidence scope mismatch")
        live = isinstance(self, LiveEvidenceQueries)
        channel = "adapter" if live else "demo"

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
            actor_type=f"{channel}_evidence",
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
            idempotency_key=f"{channel}-evidence:{principal.principal_id}:{step}",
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
            raise ToolCallGrantUnavailableError("fixed evidence grant mismatch")

        bound = BoundToolExecutor(
            inner=inner,
            registry=inner.registry,
            grant=grant,
            grant_service=self.grants,
            grant_token=issued.grant_token,
            projection_service=SafeToolProjectionService(inner.registry),
        )
        # 每次外部读取独占一个授权，重试必须重新扣账。
        attempt = await bound.call(
            tool_name,
            params,
            event_id,
            timeout=timeout,
            retry_policy=RetryPolicy(max_retries=0) if live else None,
        )
        if live and attempt.result.status is ToolResultStatus.TIMEOUT:
            raise TimeoutError("adapter_query_timeout")
        if attempt.projection.trust_level != "verified":
            raise ToolCallGrantUnavailableError("untrusted fixed evidence projection")
        if live and scope != await self.events.get_evidence_query_scope(event_id):
            raise ToolCallGrantUnavailableError("evidence changed during query")
        return attempt.result


class DemoEvidenceQueries(FixedEvidenceQueries):
    def _executor(self, scope: EvidenceQueryScope) -> ToolExecutor:
        if not use_demo_grants(self.settings) or not is_mock_source_mode(
            scope.source_product or ""
        ):
            raise ToolCallGrantUnavailableError("demo evidence scope mismatch")
        return self.inner


def live_tools(settings: Settings, ref: Any) -> tuple[str, ...]:
    if (
        ref is None
        or settings.tool_mode.strip().lower() != "live"
        or settings.source_mode.strip().lower() != "adapter"
        or settings.simulation_enabled
    ):
        return ()
    return available_queries(installed(settings), ref)


class LiveEvidenceQueries(FixedEvidenceQueries):
    """只供固定证据节点调用，避免动态工具或全局注册表借用事件授权。"""

    def available_for(self, scope: EvidenceQueryScope | None) -> frozenset[str]:
        if (
            not self.grants.available
            or scope is None
            or not scope.publication
            or not scope.event_id
        ):
            return frozenset()
        return frozenset(
            live_tools(
                self.settings,
                {
                    "source_tenant_id": scope.source_tenant_id,
                    "source_product": scope.source_product,
                    "connector_id": scope.source_connector_id,
                    "source_object_id": scope.source_object_id,
                    "source_kind": scope.source_kind,
                },
            )
        )

    def _executor(self, scope: EvidenceQueryScope) -> ToolExecutor:
        from app.tools.query._common import query_tool_meta

        registry = ToolRegistry()

        def bind(tool: str) -> Any:
            async def invoke(params: dict[str, Any]) -> dict[str, Any]:
                if scope != get_evidence_query_scope() or tool not in self.available_for(scope):
                    raise ToolCallGrantUnavailableError("adapter evidence unavailable")
                return await execute_query(installed(self.settings), tool, params)

            return invoke

        for name in self.available_for(scope):
            registry.register(query_tool_meta(name), bind(name))
        return replace(self.inner, registry=registry, provider_context=None)
