"""仅列出实际部署的连接器。连接状态和处置能力分别判定。"""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Response
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.extension import installed
from app.adapters.factory import adapter_view
from app.api.v1 import schemas as s
from app.api.v1.dashboard_scope import mark_scope
from app.api.v1.deps import _get_session_factory
from app.core.auth import ReadPrincipal
from app.core.config import Settings, get_settings, is_mock_source_mode
from app.ingestion.trusted_audit import source_health
from app.services.business_scope import scope_for

router = APIRouter(tags=["connectors"])


@router.get("/connectors", response_model=s.ConnectorsResponse)
async def list_connectors(
    principal: ReadPrincipal,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
    factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
) -> s.ConnectorsResponse:
    scope = scope_for(principal, settings)
    mark_scope(response, principal, scope)
    devices = scope[1] if scope else None
    if devices is not None and not devices:
        return s.ConnectorsResponse(items=[])
    items: list[s.ConnectorPublic] = []
    mode = settings.source_mode.strip().lower()
    if mode == "adapter":
        plugin = installed(settings)
        if principal.tenant_id == plugin.scope.source_tenant_id and (
            devices is None or plugin.scope.connector_id in devices
        ):
            view = adapter_view(settings)
            items.append(
                s.ConnectorPublic(
                    connector_id=plugin.scope.connector_id,
                    source_product=plugin.scope.source_product,
                    display_name=plugin.display_name,
                    status=view.source_status,
                    configured=view.configured,
                    online=view.online,
                    capabilities=view.capabilities,
                    disposition_policy_default=plugin.policy,
                    health=view.disposition_status,
                )
            )
    elif (is_mock_source_mode(mode) or mode == "file") and not settings.is_production():
        view = adapter_view(settings)
        connector_id = "conn-mock-1" if view.simulated else "file"
        if view.configured and (devices is None or connector_id in devices):
            items.append(
                s.ConnectorPublic(
                    connector_id=connector_id,
                    source_product="mock_xdr" if view.simulated else "file",
                    display_name="Mock XDR" if view.simulated else "文件导入",
                    device_type="xdr" if view.simulated else "file",
                    status=view.source_status,
                    configured=True,
                    simulated=view.simulated,
                    capabilities=view.capabilities,
                )
            )
    if mode in {"trusted_audit", "adapter"} and principal.tenant_id:
        async with factory() as db:
            health = await source_health(db, tenant_id=principal.tenant_id, devices=devices)
        for product, detail in health["sources"].items():
            state = detail["status"]
            if state == "unconfigured":
                continue
            items.append(
                s.ConnectorPublic(
                    connector_id=f"trusted-audit:{product}",
                    source_product=product,
                    display_name=product,
                    device_type="audit",
                    status=state,
                    configured=True,
                    online=False,
                    capabilities={
                        "LOG_INGESTION": "SUPPORTED" if state == "observed" else "UNKNOWN",
                        "QUERY": "UNSUPPORTED",
                        "EVENT_DISPOSITION": "UNSUPPORTED",
                        "ENTITY_RESPONSE": "UNSUPPORTED",
                    },
                )
            )
    return s.ConnectorsResponse(items=items)
