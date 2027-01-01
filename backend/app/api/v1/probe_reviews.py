"""Manual evidence checkpoints and reassessment, independent of automatic disposition."""

import asyncio
from typing import Annotated, Literal

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from redis.exceptions import LockError, RedisError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from app.adapters.ohos_probe.timeline import read_probe_timeline
from app.api.v1.connectors import _probe_receipt_views
from app.api.v1.deps import _get_redis, _get_wm
from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal, ReadPrincipal, require_roles
from app.core.config import get_settings
from app.core.errors import ShadowTraceError
from app.core.llm.factory import get_llm_client
from app.core.probe_access import PROBE_PRODUCTS, probe_access_policy
from app.db.models import ProbeEvidenceReview as Review
from app.db.session import get_session_factory
from app.orchestration.convergence_guard import ConvergenceGuard
from app.services.budget_service import BudgetService, lookup_model_price
from app.services.probe_review import GAP_LABELS, assess, compare, digest, snapshot

router = APIRouter()
_PATH = "/events/{event_id}/evidence-reviews"


class ReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    revision: int = Field(ge=0)
    fingerprint: str = Field(pattern="^[a-f0-9]{64}$")
    mode: Literal["checkpoint", "analyse"]
    findings: dict[
        Annotated[str, Field(pattern="^[a-f0-9]{64}$")],
        Literal["supports", "contradicts", "inconclusive"],
    ] = Field(default_factory=dict, max_length=16)


async def _current(event_id: str, principal: Principal, previous: dict | None):
    try:
        timeline = await read_probe_timeline(event_id)
    except (TimeoutError, OSError, SQLAlchemyError) as exc:
        raise HTTPException(503, "证据时间线暂不可用") from exc
    if not timeline or not timeline.entries:
        raise HTTPException(404, "缺少探针来源锚点")
    ref = timeline.entries[0][1]
    device = ref.connector_id
    policy = probe_access_policy()
    if (
        ref.source_product not in PROBE_PRODUCTS
        or not device
        or (
            policy
            and (
                ref.source_tenant_id != policy.tenant_id
                or not policy.can(principal, "read", device)
            )
        )
    ):
        raise HTTPException(404, "目标不可访问")
    grants = policy.grants_for(principal) if policy else None
    allowed = principal.has_any_role([ROLE_ANALYST]) and (
        grants is None or device in grants.respond or device in grants.investigate
    )
    receipts = await _probe_receipt_views(
        device, event_id=event_id, principal=principal, for_review=True
    )
    current, attestable = snapshot(timeline, receipts, device, event_id, prior=previous)
    return {
        "current": current,
        "fingerprint": digest(current),
        "can_review": allowed,
        "can_request": bool(
            grants
            and device in grants.respond
            and device in grants.evidence
            and principal.has_any_role([ROLE_ANALYST, ROLE_APPROVER])
        ),
        "attestable": sorted(attestable),
        "model": get_settings().llm_primary_model,
        "model_state": "mock" if get_settings().llm_mode == "mock" else "configured",
        "price_status": (
            "模拟不计费"
            if get_settings().llm_mode == "mock"
            else lookup_model_price(get_settings().llm_primary_model)["status"]
        ),
    }


async def _history(event_id: str) -> list[Review]:
    async with get_session_factory()() as db:
        return list(
            await db.scalars(
                select(Review)
                .where(Review.event_id == event_id)
                .order_by(Review.revision.desc())
                .limit(6)
            )
        )


@router.get("/events/{event_id}/readonly-reviews")
async def read_readonly_reviews(event_id: str, principal: ReadPrincipal) -> dict:
    await _current(event_id, principal, None)
    async with get_session_factory()() as db:
        from sqlalchemy import or_

        from app.db.models import ProbeReadonlyReview
        from app.services.investigation_group import group_object_keys_for_many
        from app.services.readonly_review import review_view

        group_keys = await group_object_keys_for_many(db, [event_id])
        gkey = group_keys.get(event_id)
        predicate = ProbeReadonlyReview.event_id == event_id
        if gkey:
            predicate = or_(predicate, ProbeReadonlyReview.object_key == gkey)
        plans = list(
            await db.scalars(
                select(ProbeReadonlyReview)
                .where(predicate)
                .order_by(
                    (ProbeReadonlyReview.status == "superseded").asc(),
                    ProbeReadonlyReview.version.desc(),
                )
            )
        )
    return {
        "event_id": event_id,
        "items": [review_view(row) for row in plans],
    }


@router.get(_PATH)
async def read_reviews(event_id: str, principal: ReadPrincipal) -> dict:
    rows = await _history(event_id)
    previous = rows[0].snapshot if rows else None
    state = await _current(event_id, principal, previous)
    return {
        **state,
        "revision": rows[0].revision if rows else 0,
        "gap_labels": GAP_LABELS,
        "delta": compare(state["current"], previous),
        "history": [
            {
                "revision": row.revision,
                "created_at": row.created_at,
                "principal": row.principal,
                "fingerprint": row.fingerprint,
                "assessment": row.assessment,
                "snapshot": row.snapshot,
                "delta": compare(row.snapshot, rows[i + 1].snapshot) if i + 1 < len(rows) else None,
            }
            for i, row in enumerate(rows[:5])
        ],
    }


async def _analyse(event_id: str, current: dict, previous: dict | None):
    settings = get_settings()
    wm = await _get_wm()
    client = get_llm_client(
        settings=settings,
        require_usage=settings.llm_mode.strip().lower() != "mock",
        budget_service=BudgetService(redis=_get_redis(), settings=settings),
        convergence_guard=ConvergenceGuard(working_memory=wm.for_writer("ConvergenceGuard")),
    )
    try:
        async with asyncio.timeout(100):
            return await assess(event_id, current, previous, client)
    except (ValueError, TimeoutError, ShadowTraceError) as exc:
        raise HTTPException(
            502, "复核未完成，模型不可用、预算受限或引用未通过校验；保留原记录"
        ) from exc
    finally:
        await client.aclose()


async def _save(event_id: str, principal: Principal, body: ReviewRequest) -> dict:
    rows = await _history(event_id)
    revision = rows[0].revision if rows else 0
    previous = rows[0].snapshot if rows else None
    state = await _current(event_id, principal, previous)
    if not state["can_review"]:
        raise HTTPException(403, "没有本设备研判权限")
    if revision != body.revision or body.fingerprint != state["fingerprint"]:
        raise HTTPException(409, "证据或复核版本已更新，请先刷新")
    if not body.findings.keys() <= set(state["attestable"]):
        raise HTTPException(403, "仅可标注本事件已核验且有权访问的制品")
    current = state["current"]
    for item in current["collections"]:
        if finding := body.findings.get(item["id"]):
            item.update(finding=finding, reviewer=principal.subject)
    if any(
        item["status"] == "reported" and item.get("finding") not in ("supports", "contradicts")
        for item in current["collections"]
    ):
        current["gaps"] = sorted(set(current["gaps"]) | {"content"})
    elif "content" in current["gaps"]:
        current["gaps"].remove("content")
    fingerprint = digest(current)
    if (
        rows
        and fingerprint == rows[0].fingerprint
        and (body.mode == "checkpoint" or rows[0].assessment is not None)
    ):
        return {"revision": revision, "reused": True}
    assessment = None
    if body.mode == "analyse":
        latest = await _current(event_id, principal, previous)
        if not latest["can_review"]:
            raise HTTPException(403, "没有本设备研判权限")
        # Compare against the last distinct version, not an identical saved checkpoint.
        baseline = next((row.snapshot for row in rows if row.fingerprint != fingerprint), None)
        assessment = await _analyse(event_id, current, baseline)
        refreshed = await _current(event_id, principal, previous)
        if (
            not refreshed["can_review"]
            or refreshed["fingerprint"] != body.fingerprint
            or not body.findings.keys() <= set(refreshed["attestable"])
        ):
            raise HTTPException(409, "复核期间证据或权限发生变化，未写入旧结论")
    try:
        async with get_session_factory()() as db, db.begin():
            db.add(
                Review(
                    event_id=event_id,
                    revision=revision + 1,
                    fingerprint=fingerprint,
                    principal=principal.subject,
                    snapshot=current,
                    assessment=assessment,
                )
            )
    except IntegrityError as exc:
        raise HTTPException(409, "复核记录已更新，请刷新") from exc
    return {"revision": revision + 1, "reused": False}


@router.post(_PATH)
async def create_review(
    event_id: str, body: ReviewRequest, principal: Annotated[Principal, require_roles(ROLE_ANALYST)]
) -> dict:
    # Don't hold a database transaction across an external model call. The
    # event/revision primary key is also a final compare-and-set if a lease expires.
    lock = (
        _get_redis()
        .get_client()
        .lock("probe:review:" + digest(event_id), timeout=140, blocking=False)
    )
    try:
        async with lock:
            return await _save(event_id, principal, body)
    except LockError as exc:
        raise HTTPException(409, "此事件正在复核，请稍后刷新") from exc
    except RedisError as exc:
        raise HTTPException(503, "复核互斥服务暂不可用") from exc
