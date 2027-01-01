"""API 入口设备授权。未实现按设备过滤的全局视图在生产探针配置下关闭。"""

from fastapi import HTTPException, Request
from sqlalchemy import select

from app.core.auth import ROLE_ADMIN, get_principal
from app.core.config import get_settings
from app.core.probe_access import PROBE_PRODUCTS, event_is_in_scope, probe_access_policy
from app.db import models as orm
from app.db.session import get_session_factory


async def enforce_probe_scope(request: Request) -> None:
    route = request.scope.get("route")
    path = getattr(route, "path", "").removeprefix("/api/v1")
    if path in ("/live", "/ready", "/health"):
        return
    try:
        policy = probe_access_policy()
    except (OSError, ValueError) as exc:
        raise HTTPException(503, "设备授权配置不可用") from exc
    if policy is None:
        if get_settings().is_production():
            raise HTTPException(503, "设备授权配置缺失")
        return
    principal = await get_principal(request)
    grants = policy.grants_for(principal)
    if (
        not principal.has_read_access()
        or principal.tenant_id != policy.tenant_id
        or principal.subject not in policy.subjects
    ):
        raise HTTPException(403, "组织或操作者未授权")
    if path in ("/ops/health", "/ops/correlation", "/ops/correlation/weak/{note_id}"):
        if (
            not grants.ops
            or grants.read != policy.devices
            or not principal.has_any_role([ROLE_ADMIN])
        ):
            raise HTTPException(403, "需要运维授权")
        return
    method, params = request.method, request.path_params
    if method not in ("GET", "HEAD", "OPTIONS"):
        origin = request.headers.get("origin")
        if (
            origin or request.headers.get("cookie")
        ) and origin not in get_settings().configured_socketio_cors_origins():
            raise HTTPException(403, "请求来源未授权")
    if path in ("/fleet/circuit-breaker", "/fleet/circuit-breaker/reset"):
        if (grants.ops and grants.read == policy.devices and
                principal.has_any_role([ROLE_ADMIN])):
            return
        raise HTTPException(403, "需要全车队运维授权")
    if method == "GET" and path in (
        "/events",
        "/connectors",
        "/approvals/pending",
        "/actions/effect-review",
        "/access",
        "/stats",
        "/tools",
    ):
        return
    if method == "GET" and path in (
        "/events/alert-groups",
        "/events/alert-groups/total",
        "/events/alert-groups/{group_id}/members",
        "/events/raw-sources",
        "/events/raw-sources/total",
        "/incidents",
        "/incidents/counts",
        "/incidents/pending",
        "/incidents/pending/{batch_id}",
        "/incidents/behavior-coverage",
        "/events/telemetry-status",
        "/incidents/file-activity",
        "/incidents/file-activity/{activity_id}",
        "/incidents/file-activity/{activity_id}/evidence",
        "/incidents/{incident_id}",
        "/incidents/{incident_id}/revisions",
        "/incidents/{incident_id}/work-history",
        "/incidents/{incident_id}/model-review",
        "/cross-domain-incidents/{incident_id}",
        "/cross-domain-incidents/{incident_id}/coverage",
    ):
        # 列表、明细和案件研判预览均在查询内按 tenant + grants.read 限定范围。
        return
    if method == "POST" and path in (
        "/incidents/{incident_id}/work",
        "/incidents/{incident_id}/split",
    ):
        # 案件工作日志在行锁内逐条校验主证据的调查权限。此路由不授予任何下发能力。
        if not grants.investigate:
            raise HTTPException(403, "缺少调查授权")
        return
    if method == "POST" and path == "/incidents/{incident_id}/model-review":
        # 确认后的模型调用仍由案件接口按 investigate 授权拒绝，不生成处置。
        return
    if method == "GET" and path == "/connectors/evidence-manifest":
        # F1：跨设备制品清单须有设备读授权；端点再按 grants.read 过滤签名清单。
        if not grants.read:
            raise HTTPException(403, "设备不可访问")
        return
    if path.startswith("/connectors/{device_id}/"):
        capability = (
            "evidence" if path.endswith(("/download", "/legal-hold", "/handoff")) else "read"
        )
        if policy.can(principal, capability, params["device_id"]):
            return
        raise HTTPException(404, "设备不可访问")

    event_id = params.get("event_id")
    scope = grants.read if method in ("GET", "HEAD") else grants.respond
    if method == "POST" and path == "/events/{event_id}/evidence-reviews":
        scope = grants.respond | grants.investigate
    if method == "POST" and path == "/events/{event_id}/investigate" and grants.investigate:
        # 仅授权手动分析；完整响应和强制重规划仍需 respond。与路由共用请求模型。
        from app.api.v1.schemas import InvestigateRequest

        try:
            payload = await request.json() if await request.body() else None
            options = (
                InvestigateRequest()
                if payload is None
                else InvestigateRequest.model_validate(payload)
            )
        except ValueError as exc:
            raise HTTPException(422, "研判参数无效") from exc
        if not options.include_response_execution and not options.force_replan:
            scope = grants.respond | grants.investigate
    async with get_session_factory()() as db:
        if not path.startswith("/events/{event_id}"):
            if path.startswith("/actions/{action_id}/"):
                event_id = await db.scalar(
                    select(orm.Action.event_id).where(orm.Action.action_id == params["action_id"])
                )
            elif path.startswith("/writebacks/{writeback_id}"):
                event_id = await db.scalar(
                    select(orm.DispositionOutbox.event_id).where(
                        orm.DispositionOutbox.writeback_id == params["writeback_id"]
                    )
                )
            elif path == "/dispositions/{disposition_id}":
                event_id = await db.scalar(
                    select(orm.DispositionOutbox.event_id).where(
                        orm.DispositionOutbox.disposition_id == params["disposition_id"]
                    )
                )
            elif path == "/execution-jobs/{job_id}":
                event_id = await db.scalar(
                    select(orm.ActionExecutionJob.event_id).where(
                        orm.ActionExecutionJob.job_id == params["job_id"]
                    )
                )
            elif path == "/tasks/{task_id}" and method == "GET":
                event_id = await db.scalar(
                    select(orm.InvestigationIntent.event_id).where(
                        orm.InvestigationIntent.broker_task_id == params["task_id"]
                    )
                )
            elif path in (
                "/source-records/{source_record_id}",
                "/source-records/{source_record_id}/probe-timeline",
            ) and method == "GET":
                source = await db.get(orm.SourceObject, params["source_record_id"])
                if (
                    source
                    and source.source_product in PROBE_PRODUCTS
                    and source.source_tenant_id == policy.tenant_id
                    and source.connector_id in scope
                ):
                    return
                raise HTTPException(404, "来源记录不可访问")
            else:
                raise HTTPException(403, "此接口未启用设备范围访问")
        ref = await db.scalar(
            select(orm.SecurityEvent.creation_source_ref).where(
                orm.SecurityEvent.event_id == event_id
            )
        )
        if not event_is_in_scope(ref, policy, scope):
            raise HTTPException(404, "目标不可访问")
