"""Manual confirmation before a strong case is read by the model."""

from __future__ import annotations

import asyncio
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from redis.exceptions import LockError, RedisError

from app.api.v1.deps import _get_redis, _get_session_factory, _get_wm
from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal, require_roles
from app.core.config import get_settings
from app.core.errors import ShadowTraceError
from app.core.llm.factory import get_llm_client
from app.core.probe_access import probe_access_policy
from app.db.session import get_session_factory
from app.orchestration.convergence_guard import ConvergenceGuard
from app.services.budget_service import BudgetService
from app.services.incident_model_review import (
    IncidentReviewConflict,
    describe_incident,
    review_incident,
)
from app.services.probe_review import digest as review_digest

router = APIRouter()
_PATH = "/incidents/{incident_id}/model-review"


class ConfirmModelReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: Literal[True]
    fingerprint: str = Field(pattern="^[a-f0-9]{64}$")
    case_version: str | None = Field(default=None, max_length=128)


def _visible(principal: Principal, incident_tenant: str, device_id: str) -> bool:
    policy = probe_access_policy()
    if policy is None:
        return principal.tenant_id == incident_tenant
    if principal.tenant_id != policy.tenant_id or incident_tenant != policy.tenant_id:
        return False
    return device_id in policy.grants_for(principal).read


async def _guard_visible(incident_id: str, principal: Principal) -> None:
    from app.db import models as orm

    async with get_session_factory()() as session:
        row = await session.get(orm.ProbeIncident, incident_id)
    if row is None or not _visible(principal, row.source_tenant_id, row.device_id):
        raise HTTPException(404, "案件不存在")


async def _client():
    settings = get_settings()
    wm = await _get_wm()
    return get_llm_client(
        settings=settings,
        require_usage=settings.llm_mode.strip().lower() != "mock",
        budget_service=BudgetService(redis=_get_redis(), settings=settings),
        convergence_guard=ConvergenceGuard(working_memory=wm.for_writer("ConvergenceGuard")),
    )


@router.get(_PATH)
async def read_model_review(
    incident_id: str,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
) -> dict[str, Any]:
    await _guard_visible(incident_id, principal)
    return await describe_incident(_get_session_factory(), incident_id, principal)


@router.post(_PATH)
async def confirm_model_review(
    incident_id: str,
    body: ConfirmModelReview,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST)],
) -> dict[str, Any]:
    await _guard_visible(incident_id, principal)
    if body.confirm is not True:
        raise HTTPException(422, "需要人工确认后才调用模型")
    preview = await describe_incident(get_session_factory(), incident_id, principal)
    if not preview["eligible"]:
        raise HTTPException(409, preview["reason"] or "not_strong_case")
    if (
        not body.case_version
        or body.case_version != preview.get("case_version")
        or body.fingerprint != preview.get("fingerprint")
    ):
        raise HTTPException(409, "复核期间证据或权限发生变化，未保存结论")
    if preview.get("review"):
        return {**preview, "called": False, "reused": True}
    if not preview["can_confirm"]:
        raise HTTPException(403, "没有本案研判权限")
    lock = (
        _get_redis()
        .get_client()
        .lock("incident:model-review:" + review_digest(incident_id), timeout=140, blocking=False)
    )
    try:
        async with lock:
            current = await describe_incident(get_session_factory(), incident_id, principal)
            if (
                body.case_version != current.get("case_version")
                or body.fingerprint != current.get("fingerprint")
            ):
                raise HTTPException(409, "复核期间证据或权限发生变化，未保存结论")
            if current.get("review"):
                return {**current, "called": False, "reused": True}
            client = await _client()
            try:
                async with asyncio.timeout(100):
                    result = await review_incident(
                        get_session_factory(),
                        incident_id,
                        principal,
                        client,
                        fingerprint=body.fingerprint,
                        expected_version=body.case_version,
                    )
            finally:
                await client.aclose()
    except IncidentReviewConflict as exc:
        raise HTTPException(409, "复核期间证据或权限发生变化，未保存结论") from exc
    except (ValueError, TimeoutError, ShadowTraceError) as exc:
        raise HTTPException(502, "研判未完成，未保存结论") from exc
    except LockError as exc:
        raise HTTPException(409, "此案件正在研判，请稍后刷新") from exc
    except RedisError as exc:
        raise HTTPException(503, "研判互斥服务暂不可用") from exc
    if not result["eligible"]:
        raise HTTPException(409, result["reason"] or "not_strong_case")
    return result
