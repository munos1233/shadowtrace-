"""当前发布版案件的人工只读研判。"""

from __future__ import annotations

from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from redis.exceptions import LockError, RedisError
from sqlalchemy.exc import SQLAlchemyError

from app.api.v1.deps import _get_redis, _get_session_factory
from app.api.v1.incidents import _private_response
from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal, require_roles
from app.core.config import Settings, get_settings
from app.services import incident_model_review as review

router = APIRouter(dependencies=[Depends(_private_response)])
_PATH = "/incidents/{incident_id}/model-review"
Database = Annotated[review.Factory, Depends(_get_session_factory)]
Config = Annotated[Settings, Depends(get_settings)]


class ConfirmModelReview(BaseModel):
    model_config = ConfigDict(extra="forbid")
    confirm: bool = Field(strict=True)
    fingerprint: str = Field(pattern="^[a-f0-9]{64}$")
    case_version: str = Field(pattern="^[1-9][0-9]{0,18}$")
    reason: str = Field(min_length=1, max_length=500)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        return review.valid_reason(value)


class EvidenceStep(BaseModel):
    index: int
    category: str
    seconds: float


class Projection(BaseModel):
    steps: list[EvidenceStep]
    gaps: list[str]


class AssessmentView(BaseModel):
    model_name: str
    simulated: bool
    actor: str
    reason: str
    created_at: str
    conclusion: Literal["insufficient", "suspicious", "likely_benign"]
    explanation: str
    alternative: str
    next_check: str
    references: list[int]
    evidence_fingerprint: str
    case_version: str


class ReviewView(BaseModel):
    eligible: bool
    can_confirm: bool
    called: bool
    reused: bool
    in_progress: bool
    simulated: bool
    case_version: str
    publication_version: int
    reason: str | None
    fingerprint: str | None
    projection: Projection | None
    review: AssessmentView | None


def _conflict(exc: review.IncidentReviewConflict) -> HTTPException:
    if exc.reason == "not_found":
        return HTTPException(404, "案件不存在")
    if exc.reason == "forbidden":
        return HTTPException(403, "无权发起本案研判")
    if exc.reason == "running":
        return HTTPException(409, "此案件正在研判，请稍后刷新")
    return HTTPException(409, "案件、证据或调查权限已变化，请重新查看依据")


@router.get(_PATH, response_model=ReviewView)
async def read_model_review(
    incident_id: str,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST, ROLE_APPROVER)],
    factory: Database,
    settings: Config,
) -> dict[str, Any]:
    try:
        return await review.describe_incident(factory, incident_id, principal, settings)
    except review.IncidentReviewConflict as exc:
        raise _conflict(exc) from exc


@router.post(_PATH, response_model=ReviewView)
async def confirm_model_review(
    incident_id: str,
    body: ConfirmModelReview,
    principal: Annotated[Principal, require_roles(ROLE_ANALYST)],
    factory: Database,
    settings: Config,
) -> dict[str, Any]:
    if not body.confirm:
        raise HTTPException(422, "需要人工确认后才调用模型")
    try:
        preview = await review.describe_incident(factory, incident_id, principal, settings)
        review.check_preview(preview, body.case_version, body.fingerprint)
        if preview["review"]:
            return {**preview, "reused": True}
        lock = (
            _get_redis()
            .get_client()
            .lock(
                "incident:model-review:" + review.digest([principal.tenant_id, incident_id]),
                timeout=review.LEASE_SECONDS,
                blocking=False,
            )
        )
        async with lock:
            return await review.review_incident(
                factory,
                incident_id,
                principal,
                settings,
                fingerprint=body.fingerprint,
                expected_version=body.case_version,
                reason=body.reason,
            )
    except review.IncidentReviewConflict as exc:
        raise _conflict(exc) from exc
    except LockError as exc:
        raise HTTPException(409, "此案件正在研判，请稍后刷新") from exc
    except (RedisError, SQLAlchemyError) as exc:
        raise HTTPException(503, "研判依赖暂不可用，请先查询当前记录") from exc
    except Exception as exc:
        raise HTTPException(502, "研判未完成，请先查询当前记录") from exc
