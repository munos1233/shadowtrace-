"""用 Compose 站点变量、离线安装包和 PostgreSQL 验证生产研判开关。"""

import json

import pytest
from sqlalchemy import select

from app.adapters import extension, factory
from app.db import models as m
from app.ingestion.source_ingester import SourceIngester
from app.services.investigation_intent_service import (
    IntentDeliveryAdmission,
    InvestigationIntentService,
)
from tests.unit import test_adapter_sdk
from tests.unit.test_auto_admission import _enqueue, _logs, _pending, _services
from tests.unit.test_core_deployment import SERVICES, _defaults, _settings

sdk_package = test_adapter_sdk.package
SITE = {
    "SOC_SOURCE_MODE": "adapter",
    "SOC_ADAPTER_NAME": "portlab",
    "SOC_ADAPTER_VERSION": "1.0.0",
    "SOC_ADAPTER_TENANT": "lab",
    "SOC_ADAPTER_CONNECTOR": "lab-main",
    "SOC_INGESTION_SCHEDULER_ENABLED": "true",
}


def test_site_opt_in_is_shared_by_production_roles():
    for role in ("migrate", "backend", "worker", "beat"):
        env = SERVICES[role]["environment"]
        assert _defaults(env["AUTO_INVESTIGATE_ENABLED"]) == "false"
        site = {"SOC_AUTO_INVESTIGATE_ENABLED": "true", "SOC_AUTO_RESPONSE_ENABLED": "true"}
        assert _defaults(env["AUTO_INVESTIGATE_ENABLED"], site) == "true"
        assert _defaults(env["AUTO_RESPONSE_ENABLED"], site) == "false"


@pytest.mark.asyncio
@pytest.mark.parametrize("enabled,priced", [(False, True), (True, False), (True, True)])
async def test_site_sdk_investigation_with_writes_disabled(
    sdk_package, audit_db, monkeypatch, enabled, priced
):
    site = SITE | {"SOC_AUTO_INVESTIGATE_ENABLED": str(enabled).lower()}
    price = {"prompt_per_1k": 0.01, "completion_per_1k": 0.02, "price_version": "site-v1"}
    settings = _settings(
        site=site, LLM_MODEL_PRICES=json.dumps({"site-model": price} if priced else {})
    )
    assert settings.is_production() and settings.auto_investigate_enabled is enabled
    assert not settings.auto_response_enabled and not settings.allow_live_side_effects
    ctx = _services(audit_db, settings, monkeypatch)
    plugin = extension.installed(settings)
    assert not factory.adapter_view(settings, plugin.source.ref).operations()
    adapter = factory.build_source_adapter(settings)
    ingester = SourceIngester(ctx.events, audit_db, source_mode="adapter")
    for _ in range(2):
        summary = await ingester.poll(adapter, plugin.object_kinds, batch_size=50)
        assert not summary.errors and summary.accepted + summary.duplicate == 1
    async with audit_db() as db:
        event = (await db.scalars(select(m.SecurityEvent))).one()
        assert not await db.scalar(select(m.Action))
        if not (enabled and priced):
            assert not await db.scalar(select(m.InvestigationIntent))
            if enabled:
                assert any("price_unknown" in reason for reason in await _logs(db, event.event_id))
            return
    intent = await _pending(ctx)
    delivery = await _enqueue(ctx.intents, intent.intent_id)
    assert not delivery.include_response_execution
    worker = InvestigationIntentService(audit_db, settings=settings)
    assert (
        await worker.mark_started(intent.intent_id, broker_task_id=delivery.task_id)
        is IntentDeliveryAdmission.ACCEPTED
    )
    assert not plugin.disposition.calls
