"""审批、受理、超期和迟到效果回放。PortLab 只记录调用次数，不接真实站点。"""

import asyncio
from datetime import datetime, timedelta
from unittest.mock import AsyncMock, Mock

import httpx
import pytest
from sqlalchemy import func, select

from app.adapters import extension, factory
from app.api.v1 import stats
from app.core.auth import Principal, get_principal
from app.core.errors import ValidationError
from app.db import models as m
from app.main import app
from app.services import action_execution_service as execution
from app.services import disposition_sync_service as delivery
from tests.unit import test_adapter_sdk as sdk

pytestmark = pytest.mark.asyncio
sdk_package = sdk.package


def _actor(monkeypatch, tenant="lab"):
    monkeypatch.setitem(
        app.dependency_overrides,
        get_principal,
        lambda: Principal(subject="analyst1", roles=["analyst"], tenant_id=tenant),
    )


def _worker(db, settings):
    return delivery.DispositionSyncService(
        db,
        context_store=AsyncMock(),
        adapter_registry=factory.build_disposition_adapter_registry(settings),
    )


async def _facts(db, *, verified):
    async with db() as session:
        action = (await session.scalars(select(m.Action))).one()
        job = (await session.scalars(select(m.ActionExecutionJob))).one()
        assert action.execution_job_id == job.job_id and job.action_id == action.action_id
        assert action.status == job.status == ("success" if verified else "unknown")
        assert action.effect_verification_status == ("verified" if verified else "unverifiable")
        assert action.writeback_status == "accepted"
        assert await session.scalar(select(func.count()).select_from(m.DispositionReceipt)) == 1
        targets = (await session.scalars(select(m.ActionTargetResult))).all()
        assert len(targets) == int(verified)
        if verified:
            assert targets[0].artifact_id == "effect-1"
            assert targets[0].raw_result["observed_version"] == 1
        rates = await stats._aggregate_stats(session, scope=("lab", None))
        for rate in (rates.action_execution_success_rate, rates.effect_verification_rate):
            assert rate.numerator == rate.denominator == int(verified)
        wb = rates.writeback_confirmation_rate
        assert (wb.numerator, wb.denominator) == (0, 1)
        return action


async def test_readback_timeout_only_queries_and_late_success_counts_once(
    sdk_package,
    audit_db,
    monkeypatch,
):
    await sdk.test_sdk_through_db_api_approval_and_independent_readback(
        sdk_package, audit_db, monkeypatch, False, "restart"
    )
    settings = delivery.get_settings()
    monkeypatch.setattr(execution, "get_settings", lambda: settings)
    adapter = extension.installed(settings).disposition
    async with audit_db() as db:
        outbox = (await db.scalars(select(m.DispositionOutbox))).one()
    clock = outbox.delivered_at + timedelta(seconds=settings.entity_effect_timeout_seconds - 1)

    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return clock.astimezone(tz)

    monkeypatch.setattr(delivery, "datetime", Clock)
    monkeypatch.setattr(execution, "datetime", Clock)
    assert not await _worker(audit_db, settings).reconcile_pending_entity_effects()
    async with audit_db() as db:
        assert (await db.scalars(select(m.Action))).one().status == "executing"
    for advance in (timedelta(seconds=1), timedelta(days=1)):
        clock += advance
        assert not await execution.reconcile_stale_executions_for_event(audit_db, force=True)
        assert not await _worker(audit_db, settings).reconcile_pending_entity_effects()
        action = await _facts(audit_db, verified=False)
        assert adapter.calls == 1
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        queue = "/api/v1/actions/effect-review"
        _actor(monkeypatch, "other")
        assert (await client.get(queue)).json()["total"] == 0
        _actor(monkeypatch)
        review = (await client.get(queue)).json()
        assert review["total"] == 1 and review["items"][0]["job_id"] == action.execution_job_id
        current = (await client.get(f"/api/v1/events/{action.event_id}/actions")).json()
        pending = current["items"][0]
        assert pending["entity_accepted_at"] == review["items"][0]["accepted_at"]
        assert pending["effect_review_since"] == review["items"][0]["review_since"]
        assert (await client.get(queue, params={"page": 2})).json()["total"] == 1
        assert (await client.get(queue, params={"event_id": "other"})).json()["total"] == 0
        service = execution.ActionExecutionService(
            audit_db,
            disposition_sync=_worker(audit_db, settings),
            tool_executor=Mock(),
            state_machine=Mock(),
            context_store=AsyncMock(),
        )
        with pytest.raises(ValidationError, match="独立查单"):
            await service.resolve_unknown(
                action.action_id, "success", principal="op", comment="test"
            )
        adapter.applied = True
        counts = await asyncio.gather(
            *(_worker(audit_db, settings).reconcile_pending_entity_effects() for _ in range(2))
        )
        assert sum(counts) == 1
        assert not await _worker(audit_db, settings).reconcile_pending_entity_effects()
        assert (await client.get(queue)).json()["total"] == 0
        result = await client.get(f"/api/v1/events/{action.event_id}/actions")
        assert result.status_code == 200
        item = result.json()["items"][0]
        assert item["status"] == "success" and item["effect_verification_status"] == "verified"
        assert item["writeback_status"] == "accepted"
        assert item["entity_accepted_at"] == pending["entity_accepted_at"]
        assert item["effect_review_since"] is None
    await _facts(audit_db, verified=True)
    assert adapter.calls == 1
    async with audit_db() as db:
        reasons = list(await db.scalars(select(m.EventAuditLog.reason)))
        for name in ("effect_readback_timeout", "late_effect_verified"):
            assert sum((reason or "").startswith(name) for reason in reasons) == 1


async def test_legacy_backfill_only_uses_the_exact_effect_and_never_dispatches(
    sdk_package,
    audit_db,
    monkeypatch,
):
    from app.db.backfill_action_effects import repair_page

    await sdk.test_sdk_through_db_api_approval_and_independent_readback(
        sdk_package, audit_db, monkeypatch, True, "restart"
    )
    adapter = extension.installed(delivery.get_settings()).disposition
    reads = adapter.reads
    action = await _facts(audit_db, verified=True)
    async with audit_db.begin() as db:
        legacy = await db.get(m.Action, action.action_id)
        legacy.effect_verification_status = None
        job = await db.get(m.ActionExecutionJob, action.execution_job_id)
        proof = job.raw_result["effect_completion"]
        original = job.raw_result.copy()
    for bad in [
        {"observed_version": 2},
        {"provider_writeback_id": "other-provider-id"},
        {"provider_record_id": "other-observation"},
        {"target": "other"},
        {"action_id": "other-action"},
        {"verified": False},
    ]:
        async with audit_db.begin() as db:
            job = await db.get(m.ActionExecutionJob, action.execution_job_id)
            job.raw_result = {**original, "effect_completion": {**proof, **bad}}
        rejected = await repair_page(audit_db, apply=True, limit=1)
        assert rejected["items"][0]["decision"] == "insufficient_evidence"
    async with audit_db.begin() as db:
        job = await db.get(m.ActionExecutionJob, action.execution_job_id)
        job.raw_result = original
    preview = await repair_page(audit_db)
    assert preview["items"] == [{"action_id": action.action_id, "decision": "eligible"}]
    async with audit_db() as db:
        row = await db.get(m.Action, action.action_id)
        assert row.effect_verification_status is None
        rate = (await stats._aggregate_stats(db, scope=("lab", None))).effect_verification_rate
        assert (rate.numerator, rate.denominator) == (0, 1)
    assert (await repair_page(audit_db, apply=True))["items"][0]["decision"] == "repaired"
    assert not (await repair_page(audit_db, apply=True))["items"]
    await _facts(audit_db, verified=True)
    assert adapter.reads == reads and adapter.calls == 1
