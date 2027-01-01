"""当前操作者可见入口。菜单按实际授权生成，后端授权仍独立生效。"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException

from app.core.auth import ROLE_ADMIN, ReadPrincipal
from app.core.probe_access import probe_access_policy

router = APIRouter(tags=["access"])


@router.get("/access")
async def get_access(principal: ReadPrincipal) -> dict[str, Any]:
    try:
        policy = probe_access_policy()
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "设备授权配置不可用") from exc
    scoped = policy is not None
    pages = {
        "events": True,
        "incidents": True,
        "approvals": True,
        "fleet": True,
        "commands": True,
        "tools_audit": not scoped,
        "knowledge": not scoped,
        "governance": not scoped,
        "dashboard": not scoped,
        "ops": False,
    }
    if policy is not None:
        if principal.tenant_id != policy.tenant_id:
            raise HTTPException(403, "组织未授权")
        grants = policy.grants_for(principal)
        pages["ops"] = bool(grants.ops) and principal.has_any_role([ROLE_ADMIN])
        pages["events"] = bool(grants.read)
        pages["incidents"] = bool(grants.read)
        pages["fleet"] = bool(grants.read)
        pages["commands"] = bool(grants.read)
        pages["dashboard"] = bool(grants.read)
    return {
        "subject": principal.subject,
        "tenant_id": principal.tenant_id,
        "scoped": scoped,
        "pages": pages,
    }
