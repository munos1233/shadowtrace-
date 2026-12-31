"""Execution job + async task status endpoints."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Response
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.api.v1 import schemas as s
from app.api.v1.deps import ExecutionJobQueryDep, _get_session_factory
from app.api.v1.errors import ResourceNotFoundError
from app.core.auth import ReadPrincipal
from app.core.config import Settings, get_settings
from app.services.investigation_progress import read_progress

router = APIRouter(tags=["platform"])


@router.get("/execution-jobs/{job_id}", response_model=s.ExecutionJobResponse)
async def get_execution_job(
    job_id: str,
    principal: ReadPrincipal,
    query: ExecutionJobQueryDep,
) -> s.ExecutionJobResponse:
    return await query.get_execution_job(job_id, principal=principal)


Database = Annotated[async_sessionmaker[AsyncSession], Depends(_get_session_factory)]
Config = Annotated[Settings, Depends(get_settings)]


async def _progress(
    response: Response, principal: ReadPrincipal, factory: Database, settings: Config, **lookup: str
) -> s.TaskResponse:
    async with factory() as db:
        status = await read_progress(db, principal, settings, **lookup)
    if status is None:
        raise ResourceNotFoundError("调查任务不存在")
    response.headers["Cache-Control"] = "private, no-store"
    return status


@router.get("/tasks/{task_id}", response_model=s.TaskResponse)
async def get_task(
    task_id: str, principal: ReadPrincipal, response: Response, factory: Database, settings: Config
) -> s.TaskResponse:
    """按任务号核对当前轮次。过期任务号和越权请求均返回 404。"""
    return await _progress(response, principal, factory, settings, task_id=task_id)


@router.get("/investigation-intents/{intent_id}", response_model=s.TaskResponse)
async def get_investigation_progress(
    intent_id: str,
    principal: ReadPrincipal,
    response: Response,
    factory: Database,
    settings: Config,
) -> s.TaskResponse:
    """跟踪同一意图的当前轮次。只返回进度与业务状态。"""
    return await _progress(response, principal, factory, settings, intent_id=intent_id)
