"""按业务对象定位所属事件。子资源和写入操作不得仅依赖不可猜的 ID。"""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, HTTPException, Request
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1.deps import _get_session_factory
from app.core.auth import ReadPrincipal
from app.core.config import Settings, get_settings
from app.db import models as orm
from app.services.business_scope import action_filter, event_filter, outbox_filter, scope_for


async def require_object_access(
    request: Request,
    principal: ReadPrincipal,
    settings: Annotated[Settings, Depends(get_settings)],
    factory: Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)],
) -> None:
    params = request.path_params
    if not {"action_id", "event_id", "disposition_id", "writeback_id"}.intersection(params):
        return
    scope = scope_for(principal, settings)
    if scope is None:
        return
    event, action, box = orm.SecurityEvent, orm.Action, orm.DispositionOutbox
    query = select(event.event_id).where(event_filter(scope))
    if "event_id" in params:
        query = query.where(event.event_id == params["event_id"])
    elif "action_id" in params:
        query = query.join(action, action.event_id == event.event_id).where(
            action.action_id == params["action_id"], action_filter(scope)
        )
    else:
        key = "writeback_id" if "writeback_id" in params else "disposition_id"
        query = query.join(box, box.event_id == event.event_id).where(
            getattr(box, key) == params[key], outbox_filter(scope)
        )
    async with factory() as db:
        if await db.scalar(query.limit(1)) is None:
            raise HTTPException(404, "业务对象不可访问")
