"""两个研判入口共享的模型配置与弱证据判定，不调用外部服务。"""

from __future__ import annotations

from typing import Any

from app.core.config import Settings
from app.services.budget_service import paid_models_priced
from app.services.evidence_signals import (
    IDENTITY_CONFLICT_FLAGS,
    SOURCE_CLOSED_FLAGS,
    WEAK_VALUES,
)
from app.services.evidence_signals import (
    WEAK_REASONS as WEAK_REASONS,
)


def model_issue(settings: Settings) -> str | None:
    mode = settings.llm_mode.strip().lower()
    if mode == "mock":
        return (
            None
            if settings.simulation_enabled and not settings.is_production()
            else "model_unavailable"
        )
    if not settings.budget_enabled:
        return "budget_disabled"
    if not paid_models_priced(settings):
        return "price_unknown"
    if (
        mode != "openai_compatible"
        or not settings.llm_api_base_url.strip()
        or not settings.llm_api_key.strip()
        or not settings.llm_primary_model.strip()
        or any(
            name.strip().lower() in ("mock", "mock-model")
            or (settings.is_production() and name.strip().lower() == "fixture-model")
            for name in [settings.llm_primary_model, *settings.llm_fallback_models.split(",")]
        )
    ):
        return "model_unavailable"
    return None


def pipeline_issue(settings: Settings) -> str | None:
    """预览与执行共用只读模拟管线的运行门禁。真实站点由 graph 执行只读请求。"""
    if settings.orchestration_mode.strip().lower() != "analysis_only":
        return None
    from app.core.errors import ConfigurationError
    from app.services.analysis_only_pipeline import assert_analysis_only_mode

    try:
        assert_analysis_only_mode(settings)
    except ConfigurationError:
        return "pipeline_unavailable"
    return None


def price_binding(settings: Settings) -> dict[str, Any]:
    return {
        name.strip(): price.model_dump()
        for name in [settings.llm_primary_model, *settings.llm_fallback_models.split(",")]
        if (price := settings.llm_model_prices.get(name.strip())) is not None
    }


def evidence_issue(data: dict[str, Any]) -> str | None:
    """适配器可提供更严格的限制，不能用自报的肯定标志覆盖反证。"""
    if any(data.get(key) is not None and data[key] is not False for key in SOURCE_CLOSED_FLAGS):
        return "source_closed"
    if data.get("audit_only") not in (None, False) or any(
        key in data and data[key] is not True for key in ("explicit_alert", "auto_investigate")
    ):
        return "telemetry_only"
    if (
        any(data.get(key) in weak for key, weak in WEAK_VALUES.items())
        or data.get("evidence_complete", True) is not True
        or any(
            data.get(key) is not None and data[key] is not False for key in IDENTITY_CONFLICT_FLAGS
        )
    ):
        return "weak_attribution"
    return None
