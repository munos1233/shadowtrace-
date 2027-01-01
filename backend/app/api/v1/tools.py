"""Tool catalog + platform-wide tool-call listing endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Response

from app.api.v1 import schemas as s
from app.core.auth import Principal, ReadPrincipal
from app.core.config import Settings, get_settings
from app.models.enums import ToolCategory
from app.models.tool_meta import ToolMeta
from app.services.business_scope import Scope, scope_for
from app.services.evidence_query_plan_service import allowlisted_query_tools_from_manifest
from app.tools.executor import get_tool_executor

router = APIRouter(tags=["tools"])

_RESPONDER_ROLES = ("analyst", "approver", "disposition_operator", "admin")


def registered_tool_catalog(
    principal: Principal,
    settings: Settings,
    scope: Scope,
) -> dict[str, ToolMeta]:
    """同一份已注册且已授权的真实工具目录供 /tools 与运行诊断共享。"""
    _ = settings
    if scope is not None and scope[1] == frozenset():
        return {}
    registry = get_tool_executor().registry
    available_query = registry.list_available_tools(ToolCategory.QUERY)
    allowed_query = allowlisted_query_tools_from_manifest(
        {meta.tool_name for meta in available_query}
    )
    catalog: dict[str, ToolMeta] = {
        meta.tool_name: meta for meta in available_query if meta.tool_name in allowed_query
    }
    if principal.has_any_role(list(_RESPONDER_ROLES)):
        for meta in registry.list_available_tools(ToolCategory.RESPONSE):
            catalog[meta.tool_name] = meta
    return catalog


@router.get("/tools", response_model=s.ToolsResponse)
async def list_tools(
    principal: ReadPrincipal,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
) -> s.ToolsResponse:
    response.headers["Cache-Control"] = "private, no-store"
    scope = scope_for(principal, settings)
    catalog = registered_tool_catalog(principal, settings, scope)
    return s.ToolsResponse(
        items=[
            s.ToolMetaItem(
                tool_name=meta.tool_name,
                tool_category=meta.tool_category.value,
                side_effect_level=meta.side_effect_level.value,
                idempotency=bool(meta.idempotency),
                async_mode=bool(meta.async_mode),
                rollback_supported=bool(meta.rollback_supported),
            )
            for _name, meta in sorted(catalog.items())
        ]
    )
