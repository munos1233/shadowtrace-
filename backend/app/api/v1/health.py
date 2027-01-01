"""Health check API: GET /api/v1/health."""

from __future__ import annotations

import logging
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from redis.asyncio import Redis

from app.adapters.catalog import AdapterView
from app.core.auth import ROLE_ADMIN, Principal, require_roles
from app.core.celery_health import build_celery_health
from app.core.config import Settings, get_settings
from app.db.session_provider import peek_session_provider, ping_postgres_url
from app.models.knowledge_release import KNOWLEDGE_QUERY_PLAN_SCHEMA_VERSION
from app.services.action_approval_policy import APPROVAL_POLICY_VERSION
from app.services.business_scope import Scope
from app.services.detection_governance_policy import DETECTION_GOVERNANCE_POLICY_VERSION

router = APIRouter(tags=["health"])

logger = logging.getLogger(__name__)

# Process-wide Redis cache so health probes reuse one client per URL.
_REDIS_CLIENTS: dict[str, Redis] = {}


def _get_redis(redis_url: str) -> Redis:
    client = _REDIS_CLIENTS.get(redis_url)
    if client is None:
        client = Redis.from_url(redis_url, decode_responses=True)
        _REDIS_CLIENTS[redis_url] = client
    return client


async def shutdown_health_clients() -> None:
    """Close cached Redis clients on application shutdown (DB via SessionProvider)."""
    for client in _REDIS_CLIENTS.values():
        await client.aclose()
    _REDIS_CLIENTS.clear()


async def check_embedding_provider() -> dict[str, object]:
    """Return sanitized embedding provider readiness (ISSUE-140)."""
    try:
        from app.core.embedding.factory import get_embedding_client

        health = await get_embedding_client().health_probe()
        return health.model_dump(mode="json")
    except Exception:  # noqa: BLE001 — health must never raise
        return {
            "status": "error",
            "mode": "unknown",
            "release_id": "",
            "model_id": "",
            "dimension": 0,
            "store_vector_dimension": 0,
            "index_schema_ok": False,
            "distance_metric": "cosine",
            "normalization": "unit_l2",
            "config_hash": "",
            "error_code": "embedding_provider_error",
            "latency_ms": None,
        }


async def check_llm_provider(settings: Settings | None = None) -> dict[str, object]:
    """Return sanitized LLM provider readiness (ISSUE-106)."""
    from app.core.llm.diagnostics import check_llm_provider as _check_llm

    return await _check_llm(settings)


async def _check_playbook_resources(settings: Settings | None = None) -> dict[str, object]:
    """Return sanitized PlaybookKB resource readiness (ISSUE-139 / #645)."""
    from app.playbook.resources import check_playbook_resources

    return await check_playbook_resources(settings)


async def _check_change_window_baseline(settings: Settings | None = None) -> dict[str, object]:
    """Return sanitized org change-window baseline readiness (ISSUE-313)."""
    try:
        from app.services.change_window_baseline_loader import probe_change_window_baseline

        return probe_change_window_baseline(settings)
    except Exception as exc:  # noqa: BLE001 — health must never raise
        return {
            "status": "unavailable",
            "resolved_path": "",
            "tenant_ids": [],
            "required_tenant_ids": [],
            "reasons": [f"probe_error:{type(exc).__name__}"],
        }


async def _check_loaded_resources(settings: Settings | None = None) -> dict[str, object]:
    """Return sanitized retrieval resource readiness (ISSUE-138)."""
    from app.rag.resources import check_loaded_resources

    return await check_loaded_resources(settings)


async def check_postgres(database_url: str) -> str:
    """Return 'ok' if SELECT 1 succeeds, else 'error'."""
    try:
        provider = peek_session_provider()
        if provider is not None and provider.database_url == database_url:
            ok = await provider.ping_postgres()
        else:
            # Ephemeral NullPool probe when settings URL differs from the process provider.
            ok = await ping_postgres_url(database_url, pool="nullpool")
        return "ok" if ok else "error"
    except Exception:  # noqa: BLE001 — health must never raise
        return "error"


async def check_redis(redis_url: str) -> str:
    """Return 'ok' if PING succeeds, else 'error'."""
    try:
        client = _get_redis(redis_url)
        pong = await client.ping()
        return "ok" if pong else "error"
    except Exception:  # noqa: BLE001 — health must never raise
        return "error"


def _tool_health(
    principal: Principal, settings: Settings, view: AdapterView, scope: Scope
) -> tuple[dict[str, Any], bool]:
    from app.api.v1.tools import scoped_catalog
    from app.services.analysis_admission import model_issue
    from app.services.evidence_query_plan_service import covered_event_types
    from app.services.investigation_guidance import full_loop_available

    queries, operations = scoped_catalog(principal, settings, view, scope)
    covered = covered_event_types(queries)
    demo = view.simulated and bool(queries)
    provider = {
        "status": "simulated" if demo else "ok" if queries else "degraded",
        "mode": settings.tool_mode,
        "capability": {
            "query": "SUPPORTED" if queries else "UNSUPPORTED",
            "response": "SUPPORTED" if operations else "UNSUPPORTED",
            "verification": "SUPPORTED" if demo and operations else "UNKNOWN",
            "rollback": "SUPPORTED" if demo and operations else "UNKNOWN",
        },
        "available_queries": sorted(queries),
        "covered_event_types": covered,
        "requires_event_check": True,
    }
    available = (
        bool(covered)
        and bool(operations)
        and full_loop_available(settings.orchestration_mode)
        and not model_issue(settings)
    )
    return provider, available


@router.get("/live")
async def live() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/ready")
@router.get("/health")
async def ready(
    settings: Annotated[Settings, Depends(get_settings)], response: Response
) -> dict[str, str]:
    ok = (
        await check_postgres(settings.database_url) == "ok"
        and await check_redis(settings.redis_url) == "ok"
    )
    response.status_code = 200 if ok else 503
    return {"status": "ok" if ok else "unavailable"}


@router.get("/ops/correlation")
async def correlation(
    response: Response, principal: Annotated[Principal, require_roles(ROLE_ADMIN)]
) -> dict[str, Any]:
    """按需读取关联积压，不等待模型或其他健康探测。"""
    from app.db.session import get_session_factory
    from app.services.correlation_health import snapshot

    response.headers["Cache-Control"] = "private, no-store"
    from app.services.business_scope import grants

    if not principal.tenant_id or grants(principal) is not None:
        raise HTTPException(403, "需要组织级关联运维授权")
    async with get_session_factory()() as db:
        return await snapshot(db, principal.tenant_id)


@router.get("/ops/correlation/weak/{note_id}")
async def weak_references(
    note_id: str,
    response: Response,
    principal: Annotated[Principal, require_roles(ROLE_ADMIN)],
    after: Annotated[str | None, Query(max_length=256)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> dict[str, Any]:
    from app.db.session import get_session_factory
    from app.services.shadow_governance import weak_page

    response.headers["Cache-Control"] = "private, no-store"
    from app.services.business_scope import grants

    if not principal.tenant_id or grants(principal) is not None:
        raise HTTPException(403, "需要组织级关联运维授权")
    async with get_session_factory()() as db:
        page = await weak_page(db, principal.tenant_id, note_id, after, limit)
    if page is None:
        raise HTTPException(404, "窗口或引用已失效")
    return page


def _tenant_baseline(probe: dict[str, object], tenant: str) -> dict[str, object]:
    """保留部署级就绪判断，不向租户管理员返回其他组织名或本地文件路径。"""
    result: dict[str, object] = {"status": probe.get("status"), "resolved_path": ""}
    for field in ("tenant_ids", "required_tenant_ids"):
        ids = probe.get(field)
        result[field] = [tenant] if isinstance(ids, list) and tenant in ids else []
    reasons = probe.get("reasons")
    visible: list[str] = []
    for item in reasons if isinstance(reasons, list) else []:
        code, _, details = str(item).partition(":")
        if code in {"missing_required_tenants", "empty_change_windows"}:
            if tenant in details.split(","):
                visible.append(f"{code}:{tenant}")
        else:
            visible.append(code)
    result["reasons"] = visible
    return result


@router.get("/ops/health")
async def health(
    principal: Annotated[Principal, require_roles(ROLE_ADMIN)],
    settings: Annotated[Settings, Depends(get_settings)],
    response: Response,
) -> dict[str, Any]:
    """Report dependency and adapter placeholder health.

    Returns 200 when every hard dependency is reachable, otherwise 503 so that
    HTTP-only probes (compose `curl -f`, load balancers) detect degradation.
    """
    from app.services.business_scope import scope_for

    response.headers["Cache-Control"] = "private, no-store"
    scope = scope_for(principal, settings)
    postgres = await check_postgres(settings.database_url)
    redis_status = await check_redis(settings.redis_url)
    embedding_provider = await check_embedding_provider()
    llm_provider = await check_llm_provider(settings)
    loaded_resources = await _check_loaded_resources(settings)
    playbook_resources = await _check_playbook_resources(settings)
    change_window_baseline = await _check_change_window_baseline(settings)
    if scope is not None:
        change_window_baseline = _tenant_baseline(change_window_baseline, scope[0])

    from app.adapters.factory import (
        adapter_view,
        disposition_adapter_component,
        source_adapter_component,
    )

    view = adapter_view(settings)
    source_adapter = source_adapter_component(settings, view)
    disposition_adapter = disposition_adapter_component(settings, view)
    tool_provider, full_loop = _tool_health(principal, settings, view, scope)

    broker_url = (settings.celery_broker_url or settings.redis_url).strip()
    celery_health = await build_celery_health(
        task_mode=settings.task_mode,
        broker_url=broker_url,
    )
    from app.orchestration.checkpointer import get_checkpoint_health

    checkpoint_health = get_checkpoint_health()
    from app.core.metrics import (
        get_budget_redis_health,
        get_investigation_intent_enqueue_health,
        get_state_projection_health,
    )

    budget_redis_health = get_budget_redis_health()
    state_projection_health = get_state_projection_health()
    from app.core.socketio_manager import get_socketio_health

    socketio_health = get_socketio_health()
    investigation_intent_enqueue_health = get_investigation_intent_enqueue_health()
    pending_dispatch_stats: dict[str, int | float | None] = {
        "pending_count": 0,
        "oldest_pending_age_s": None,
    }
    if settings.task_mode.strip().lower() == "celery":
        try:
            from app.api.v1.deps import get_investigation_intent_service

            intent_service = await get_investigation_intent_service()
            pending_dispatch_stats = await intent_service.pending_dispatch_stats(scope=scope)
        except Exception:  # noqa: BLE001 — health must never raise
            pending_dispatch_stats["pending_count"] = None
            logger.debug("investigation intent pending stats probe failed", exc_info=True)

    hard_deps_ok = postgres == "ok" and redis_status == "ok"
    embedding_ok = embedding_provider.get("status") == "ok"
    llm_ok = llm_provider.get("status") == "ok"
    loaded_ok = loaded_resources.get("status") == "ready"
    playbook_ok = playbook_resources.get("status") == "ready"
    baseline_ok = change_window_baseline.get("status") == "ready"
    baseline_required = bool(settings.change_window_baseline_required)
    # Production / PLAYBOOK_RELEASE_REQUIRE_ACTIVE / demo PLAYBOOK_REQUIRED gate
    # health only — investigation stack remains fail-soft (ISSUE-245 / #820).
    playbook_required = settings.app_env.strip().lower() == "production" or (
        settings.playbook_release_require_active or settings.playbook_required
    )
    llm_required = bool(settings.llm_required)
    celery_task_mode = str(celery_health.get("task_mode", "background"))
    celery_broker_status = str(celery_health.get("broker", "error"))
    celery_worker_status = str(celery_health.get("worker", {}).get("status", "not_applicable"))
    intent_beat_status = str(
        celery_health.get("investigation_intent_beat", {}).get("status", "not_applicable")
    )

    overall = "ok"
    if not hard_deps_ok or not embedding_ok:
        overall = "degraded"
    elif not loaded_ok:
        overall = "degraded"
    elif playbook_required and not playbook_ok:
        overall = "degraded"
    elif baseline_required and not baseline_ok:
        overall = "degraded"
    elif llm_required and not llm_ok:
        overall = "degraded"
    elif celery_worker_status in {"degraded", "error"}:
        overall = "degraded"
    elif celery_task_mode == "celery" and celery_broker_status == "error":
        overall = "degraded"
    elif celery_task_mode == "celery" and intent_beat_status == "degraded":
        overall = "degraded"
    elif checkpoint_health.get("status") == "degraded":
        overall = "degraded"
    elif budget_redis_health.get("status") == "degraded":
        overall = "degraded"
    elif socketio_health.get("status") == "degraded":
        overall = "degraded"
    # state_projection counters are process-local observability only (ISSUE-285);
    # they must not sticky-degrade the live probe.

    # 503 only for hard dependency / embedding failures — not missing workers alone (#622).
    # LLM affects HTTP status only when explicitly required (#609).
    # Playbook readiness affects HTTP status when production or require_active (#645).
    if (
        not hard_deps_ok
        or not embedding_ok
        or (llm_required and not llm_ok)
        or (playbook_required and not playbook_ok)
        or (baseline_required and not baseline_ok)
    ):
        response.status_code = 503

    return {
        "status": overall,
        "postgres": postgres,
        "redis": redis_status,
        "checkpoint": checkpoint_health,
        "budget_redis": budget_redis_health,
        "state_projection": {**state_projection_health, "counter_scope": "process"},
        "socketio": socketio_health,
        "embedding_provider": embedding_provider,
        "loaded_resources": loaded_resources,
        "playbook_resources": playbook_resources,
        "change_window_baseline": change_window_baseline,
        "llm": llm_provider,
        "celery": celery_health,
        "source_adapter": source_adapter,
        "disposition_adapter": disposition_adapter,
        "tool_provider": tool_provider,
        "simulation_enabled": settings.simulation_enabled,
        "version": settings.app_version,
        "investigation": {
            "orchestration_mode": settings.orchestration_mode,
            "full_loop_available": full_loop,
            "task_mode": (settings.task_mode or "background").strip().lower(),
            "auto_investigate_enabled": settings.auto_investigate_enabled,
            "auto_response_enabled": settings.auto_response_enabled,
            "approval_policy_version": APPROVAL_POLICY_VERSION,
            "detection_governance_policy_version": DETECTION_GOVERNANCE_POLICY_VERSION,
            "knowledge_query_plan_schema_version": KNOWLEDGE_QUERY_PLAN_SCHEMA_VERSION,
            "intent_dispatch": {
                **investigation_intent_enqueue_health,
                "enqueue_counter_scope": "process",
                "pending_scope": "authorized_events",
                **pending_dispatch_stats,
            },
        },
    }
