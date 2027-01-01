"""当前身份可见的站点工具。逐事件能力和质量门禁仍在调查与审批时校验。"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Response

from app.adapters.evidence import available_queries
from app.adapters.extension import installed
from app.adapters.factory import adapter_view
from app.agents.evidence_tools import EVIDENCE_QUERY_ORDER
from app.api.v1 import schemas as s
from app.api.v1.dashboard_scope import mark_scope
from app.core.auth import ReadPrincipal
from app.core.config import Settings, get_settings
from app.models.enums import SourceObjectKind
from app.services.business_scope import scope_for
from app.tools.fixed_evidence import use_demo_grants
from app.tools.specs import baseline_tool_index

router = APIRouter(tags=["tools"])


@router.get("/tools", response_model=s.ToolsResponse)
async def list_tools(
    principal: ReadPrincipal,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
) -> s.ToolsResponse:
    scope = scope_for(principal, settings)
    mark_scope(response, principal, scope)
    devices = scope[1] if scope else None
    demo = use_demo_grants(settings)
    names: set[str] = set()
    if settings.source_mode.strip().lower() == "adapter":
        plugin = installed(settings)
        if principal.tenant_id != plugin.scope.source_tenant_id or (
            devices is not None and plugin.scope.connector_id not in devices
        ):
            return s.ToolsResponse()
        if (
            settings.tool_mode.strip().lower() == "live"
            and not settings.simulation_enabled
            and {SourceObjectKind.INCIDENT, SourceObjectKind.ALERT}.intersection(
                plugin.object_kinds
            )
        ):
            names.update(available_queries(plugin))
    elif demo and devices is None:
        names.update(EVIDENCE_QUERY_ORDER)
    else:
        return s.ToolsResponse()

    view = adapter_view(settings)
    if principal.has_any_role(["analyst", "approver", "disposition_operator", "admin"]):
        names.update(operation["operation_code"] for operation in view.operations())
    index = baseline_tool_index()
    items = []
    for name in sorted(names):
        meta = index[name]
        query = meta.tool_category.value == "query"
        items.append(
            s.ToolMetaItem(
                tool_name=name,
                tool_category=meta.tool_category.value,
                side_effect_level=meta.side_effect_level.value,
                idempotency=meta.idempotency
                if query or demo
                else view.manifest.supports_idempotency,
                async_mode=meta.async_mode,
                # 外部 SDK v1 没有按操作认证回滚的声明。
                rollback_supported=demo and meta.rollback_supported,
            )
        )
    return s.ToolsResponse(items=items)
