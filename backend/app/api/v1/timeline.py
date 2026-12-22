"""Attack-storyline timeline endpoint (ISSUE-070)."""

from __future__ import annotations

from typing import Annotated, Protocol

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError

from app.adapters.ohos_probe.timeline import (
    TimelineEntry,
    read_probe_timeline,
    read_source_timeline,
)
from app.adapters.ohos_probe.translator import SAME_DEVICE_CORRELATION_WINDOW
from app.api.v1.deps import _get_context_store, get_event_service
from app.api.v1.errors import EventNotFoundError, ResourceNotFoundError
from app.core.auth import ReadPrincipal
from app.models.agent_io import AttackStoryline
from app.models.context import EventContext

router = APIRouter()


class ProbeTimelineResponse(BaseModel):
    entries: list[TimelineEntry]
    limited: bool
    window_seconds: int
    limit_reasons: list[str] = Field(default_factory=list)


@router.get("/events/{event_id}/probe-timeline", response_model=ProbeTimelineResponse)
async def get_probe_timeline(event_id: str, principal: ReadPrincipal) -> ProbeTimelineResponse:
    return await _timeline_response(read_probe_timeline, event_id)


@router.get("/source-records/{source_record_id}/probe-timeline", response_model=ProbeTimelineResponse)
async def get_source_timeline(source_record_id: str, principal: ReadPrincipal) -> ProbeTimelineResponse:
    return await _timeline_response(read_source_timeline, source_record_id)


async def _timeline_response(reader, key: str) -> ProbeTimelineResponse:
    try:
        timeline = await reader(key)
    except (TimeoutError, OSError, SQLAlchemyError) as exc:
        raise HTTPException(503, "探针时间线暂不可用") from exc
    if timeline is None:
        raise HTTPException(404, "探针事件不存在")
    return ProbeTimelineResponse(
        entries=sorted(
            (entry for entry, _ in timeline.entries),
            key=lambda entry: (entry.occurred_at, entry.source_event_id),
        ),
        limited=timeline.limited,
        limit_reasons=list(timeline.limit_reasons),
        window_seconds=int(SAME_DEVICE_CORRELATION_WINDOW.total_seconds()),
    )


class _EventReader(Protocol):
    async def get_event(self, event_id: str) -> object | None: ...


class _ContextReader(Protocol):
    async def get_full_context(self, event_id: str) -> EventContext: ...


@router.get("/events/{event_id}/timeline", response_model=AttackStoryline)
async def get_timeline(
    event_id: str,
    principal: ReadPrincipal,
    event_service: Annotated[_EventReader, Depends(get_event_service)],
    context_store: Annotated[_ContextReader, Depends(_get_context_store)],
) -> AttackStoryline:
    """Return the generated attack storyline stored in ``EventContext``."""

    event = await event_service.get_event(event_id)
    if event is None:
        raise EventNotFoundError(
            f"event {event_id} not found",
            details={"event_id": event_id},
        )

    try:
        context = await context_store.get_full_context(event_id)
    except KeyError as exc:
        # The event may have been deleted between the existence check and the
        # context read, or its context may not have been initialized yet.
        # Both cases mean that no storyline is currently available to clients.
        raise ResourceNotFoundError(
            f"storyline for event {event_id} is not ready",
            error_code="storyline_not_ready",
            details={"event_id": event_id},
        ) from exc
    storyline = context.storyline
    if storyline is None:
        raise ResourceNotFoundError(
            f"storyline for event {event_id} is not ready",
            error_code="storyline_not_ready",
            details={"event_id": event_id},
        )

    return AttackStoryline.model_validate(storyline)
