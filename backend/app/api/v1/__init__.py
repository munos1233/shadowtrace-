"""API v1 router package."""

from fastapi import APIRouter, Depends

from app.api.v1 import (
    access,
    actions,
    behavior_observations,
    chat,
    connectors,
    detection_governance,
    detection_promotion,
    dispositions,
    events,
    execution_jobs,
    graph,
    health,
    incident_reviews,
    incidents,
    investigation_intents,
    knowledge,
    probe_reviews,
    search,
    source_records,
    stats,
    timeline,
    tools,
    trajectory,
)
from app.api.v1.business_access import require_object_access
from app.api.v1.probe_scope import enforce_probe_scope
from app.core.config import get_settings


def create_api_router(*, include_chat: bool = True) -> APIRouter:
    """Build the v1 router; chat can be disabled without touching core routes."""

    router = APIRouter(dependencies=[Depends(enforce_probe_scope)])
    guarded = [Depends(require_object_access)]
    router.include_router(health.router)
    router.include_router(access.router)
    router.include_router(events.router, dependencies=guarded)
    router.include_router(incidents.router)
    router.include_router(incident_reviews.router)
    router.include_router(investigation_intents.router)
    router.include_router(actions.router, dependencies=guarded)
    router.include_router(source_records.router)
    router.include_router(behavior_observations.router)
    router.include_router(detection_governance.router)
    router.include_router(detection_promotion.router)
    router.include_router(connectors.router)
    router.include_router(dispositions.router, dependencies=guarded)
    router.include_router(execution_jobs.router)
    router.include_router(tools.router)
    router.include_router(knowledge.router)
    router.include_router(stats.router)
    router.include_router(trajectory.router, dependencies=guarded)
    router.include_router(timeline.router, dependencies=guarded)
    router.include_router(probe_reviews.router)
    router.include_router(graph.router, dependencies=guarded)
    router.include_router(search.router)
    if include_chat:
        router.include_router(chat.router, dependencies=guarded)
    # 服务签名入口只挂这一条路由，所有操作员入口仍经过原来的设备范围检查。
    root = APIRouter()
    root.include_router(router)
    root.include_router(source_records.service_router)
    return root


api_router = create_api_router(include_chat=get_settings().event_chat_enabled)
