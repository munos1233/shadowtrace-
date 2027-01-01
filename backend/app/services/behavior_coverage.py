"""首页可见行为覆盖。缺签发源时不能把跨域零案写成零风险。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import literal, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.core.probe_access import PROBE_PRODUCTS
from app.db import models as orm
from app.ingestion.trusted_audit import source_health
from app.services import shadow_governance

LABELS = {
    "unconfigured": "未接入",
    "not_observed": "从未收到",
    "missing": "从未收到",
    "delayed": "延迟",
    "stale": "部分覆盖",
    "incomplete": "部分覆盖",
    "observed": "正常",
    "access_policy_missing": "无权限",
    "invalid_registry": "未接入",
    "unavailable": "部分覆盖",
    "ready": "正常",
    "backfill": "补算中",
    "rebuilding": "重建中",
    "initializing": "初始化",
}


def _label(status: str | None) -> str:
    return LABELS.get(status or "", "部分覆盖")


async def snapshot(
    db: AsyncSession,
    policy,
    *,
    devices: frozenset[str] | None,
    device_id: str | None = None,
) -> dict[str, Any]:
    visible = devices if devices is not None else (policy.devices if policy else None)
    if device_id is not None:
        requested = frozenset({device_id})
        visible = requested if visible is None else visible & requested
    health = await source_health(db, policy, device_id=device_id, devices=visible)
    sources = health.get("sources") or {}
    object_status = "access_policy_missing" if not visible else "not_observed"
    if visible and policy is not None:
        since = datetime.now(UTC) - timedelta(hours=24)
        seen = await db.scalar(
            select(literal(1))
            .select_from(orm.BehaviorObservation)
            .where(
                orm.BehaviorObservation.source_tenant_id == policy.tenant_id,
                orm.BehaviorObservation.connector_id.in_(visible),
                orm.BehaviorObservation.source_product.in_(PROBE_PRODUCTS),
                orm.BehaviorObservation.observed_at >= since,
            )
            .limit(1)
        )
        object_status = "observed" if seen else "not_observed"
    settings = get_settings()
    if settings.llm_mode == "mock":
        model_status = "observed"
        model_detail = "替身运行"
    elif settings.llm_api_base_url and settings.llm_api_key:
        model_status = "observed"
        model_detail = "已配置"
    else:
        model_status = "unconfigured"
        model_detail = "未接入"
    if devices is not None:
        shadow: dict[str, Any] = {"status": "access_policy_missing"}
    else:
        shadow = (
            await shadow_governance.snapshot(db, policy.tenant_id)
            if policy is not None
            else {"status": "unconfigured"}
        )
    shadow_status = shadow.get("status") or "unconfigured"
    from app.services.telemetry_board import maintenance_status

    telemetry = await maintenance_status(
        db,
        (policy.tenant_id if policy else None, visible) if visible is not None else None,
    )
    upload = (sources.get("upload_audit") or {}).get("status")
    transfer = "当前无法判断成功外传"
    proven_exfil = False
    items = {
        "account_audit": sources.get("account_audit") or {"status": health.get("status")},
        "business_audit": sources.get("business_audit") or {"status": health.get("status")},
        "upload_audit": sources.get("upload_audit") or {"status": health.get("status")},
        "endpoint_object_chain": {"status": object_status},
        "model": {"status": model_status, "detail": model_detail},
        "shadow_rules": {
            "status": "unconfigured" if shadow_status == "unconfigured" else shadow_status,
            "detail": "未运行" if shadow_status == "unconfigured" else shadow_status,
            "unresolved_error_count": shadow.get("unresolved_error_count", 0),
            "retryable_error_count": shadow.get("retryable_error_count", 0),
            "manual_review_error_count": shadow.get("manual_review_error_count", 0),
            "last_success_window": shadow.get("last_success_window"),
            "gaps": shadow.get("gaps") or [],
        },
        "telemetry": {
            "status": telemetry["status"],
            "detail": (
                "已完成分桶"
                if telemetry["exact"]
                else (
                    "分桶与实时数据合并读取 · 待补列 "
                    f"{telemetry['backfill']['unstamped_count']} 条 · 待重建脏桶 "
                    f"{telemetry['dirty']['bucket_count']} 个"
                )
            ),
            "exact": telemetry["exact"],
            "backfill": telemetry["backfill"],
            "dirty": telemetry["dirty"],
            "bucket_count": telemetry["bucket_count"],
        },
    }
    return {
        "status": health.get("status"),
        "sampled_at": health.get("sampled_at") or datetime.now(UTC).isoformat(),
        "transfer_judgment": transfer,
        "proven_exfil": proven_exfil,
        "items": {
            key: {**value, "label": _label(value.get("status"))}
            for key, value in items.items()
        },
        "device_id": device_id,
        "source_details": {
            key: value.get("devices", [])
            for key, value in sources.items()
            if isinstance(value, dict) and "devices" in value
        },
    }
