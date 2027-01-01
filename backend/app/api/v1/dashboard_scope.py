"""给同一大屏的独立响应标记授权范围。请求端没有指定范围的入口。"""

from __future__ import annotations

import hashlib
import json

from fastapi import Response

from app.core.auth import Principal
from app.services.business_scope import Scope


def mark_scope(response: Response, principal: Principal, scope: Scope) -> None:
    """只用于响应一致性检查。标记不含明文身份，不作为凭据或授权判断依据。"""
    tenant, devices = scope or (None, None)
    data: list[object] = [principal.subject, sorted(set(principal.roles)), tenant]
    data.append(sorted(devices) if devices is not None else None)
    digest = hashlib.sha256(json.dumps(data, separators=(",", ":")).encode()).hexdigest()
    response.headers["Cache-Control"] = "private, no-store"
    response.headers["X-SOC-Scope"] = f"v1.{digest}"
