"""首页可见行为覆盖。缺签发源时不能把跨域零案写成零风险。"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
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
    policy: Any = None,
    *,
    tenant_id: str | None = None,
    devices: frozenset[str] | None = None,
    device_id: str | None = None,
) -> dict[str, Any]:
    tenant = tenant_id or getattr(policy, "tenant_id", None)
    health = await source_health(db, policy, device_id=device_id, tenant_id=tenant, devices=devices)
    sources = health.get("sources") or {}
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
    # 影子规则的作业及缺口只具备组织归属，不能作为设备级汇总返回。
    if devices is not None:
        shadow: dict[str, Any] = {"status": "access_policy_missing"}
    else:
        shadow = (
            await shadow_governance.snapshot(db, tenant) if tenant else {"status": "unconfigured"}
        )
    shadow_status = shadow.get("status") or "unconfigured"
    items: dict[str, dict[str, Any]] = {
        "account_audit": sources.get("account_audit") or {"status": health.get("status")},
        "business_audit": sources.get("business_audit") or {"status": health.get("status")},
        "upload_audit": sources.get("upload_audit") or {"status": health.get("status")},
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
    }
    return {
        "status": health.get("status"),
        "sampled_at": health.get("sampled_at") or datetime.now(UTC).isoformat(),
        "transfer_judgment": "当前无法判断成功外传",
        "proven_exfil": False,
        "items": {
            key: {**value, "label": _label(value.get("status"))} for key, value in items.items()
        },
        "device_id": device_id,
        "source_details": {
            key: value.get("devices", [])
            for key, value in sources.items()
            if isinstance(value, dict) and "devices" in value
        },
    }
