"""调查入口、持久意图和两种执行模式。所有数据库场景使用专用临时 schema。"""

from __future__ import annotations

import asyncio
import threading
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.api.v1 import events
from app.core.auth import Principal
from app.core.config import Settings, TaskMode
from app.core.errors import (
    InvalidStateTransitionError,
    InvestigationInProgressError,
    ValidationError,
)
from app.db import models as orm
from app.models.investigation_intent import IntentDeliveryAdmission
from app.services.investigation_capability import capability
from app.services.investigation_intent_service import (
    InvestigationIntentService,
    http_investigation_payload_sha256,
)
from app.tasks import investigation_tasks as tasks


async def _fixture(factory, mode="celery", *, workflow="graph"):
    settings = Settings(
        _env_file=None,
        SOURCE_MODE="mock_xdr",
        SIMULATION_ENABLED=True,
        LLM_MODE="mock",
        TOOL_MODE="mock",
        TASK_MODE=mode,
        ORCHESTRATION_MODE=workflow,
        DISPOSITION_MODE="mock_xdr",
        DISPOSITION_ADAPTER_KIND="mock",
    )
    actor = Principal(subject="operator", roles=["analyst"], tenant_id="lab")
    service = InvestigationIntentService(factory, settings=settings)
    async with factory() as session, session.begin():
        event = orm.SecurityEvent(
            event_id="evt-" + mode,
            event_type="account_anomaly",
            title="Fixture",
            creation_source_ref={
                "source_tenant_id": "lab",
                "source_product": "mock_xdr",
                "source_kind": "incident",
                "source_object_id": "i1",
                "connector_id": "local",
            },
            source_type="mock_xdr",
        )
        session.add(event)
        await session.flush()
        preview = capability(event, actor, settings)
    body = dict(
        event_id=event.event_id,
        orchestration_mode=workflow,
        include_response_execution=False,
        generate_report=False,
    )
    payload = dict(
        **body,
        requested_by=actor.subject,
        principal=actor,
        preview=preview,
        request_idempotency_key="key-" + mode,
        request_payload_sha256=http_investigation_payload_sha256(force_replan=False, **body),
    )
    result = await service.create_or_replay_http_intent(**payload)
    return SimpleNamespace(
        service=service, result=result, settings=settings, actor=actor, payload=payload
    )


@pytest.mark.asyncio
async def test_frozen_mode_and_lease_generation_prevent_worker_takeover(audit_db):
    bg = await _fixture(audit_db, "background")
    job = await _fixture(audit_db)
    assert bg.result.task_mode == "background" and job.result.task_mode == "celery"
    first = job.service
    assert not await first._claim_intent(bg.result.intent_id)
    assert await first._claim_batch(limit=1, owner="old") == [job.result.intent_id]
    # 同一实例领取超时后也必须以新领取令牌发布。
    async with audit_db() as db, db.begin():
        row = await db.get(orm.InvestigationIntent, job.result.intent_id)
        row.claim_expires_at = datetime.now(UTC) - timedelta(seconds=1)
    assert await first._claim_intent(job.result.intent_id, owner="new") == job.result.intent_id
    assert await first._commit_enqueued_publish_target(job.result.intent_id, owner="old") is None
    target = await first._commit_enqueued_publish_target(job.result.intent_id, owner="new")
    assert target and target.task_id == job.result.task_id
    with pytest.raises(InvestigationInProgressError):
        await bg.service.mark_inline_started(job.result.intent_id, expected_task_id=target.task_id)
    with pytest.raises(InvestigationInProgressError):
        await bg.service.mark_inline_started(bg.result.intent_id, expected_task_id="old")
    assert (
        await bg.service.mark_inline_started(
            bg.result.intent_id, expected_task_id=bg.result.task_id
        )
        == bg.result.task_id
    )
    assert (
        await first.mark_started(
            bg.result.intent_id, broker_task_id=bg.result.task_id, allow_redelivery=True
        )
        is IntentDeliveryAdmission.STALE_SUPERSEDED
    )
    assert (
        await first.mark_started(target.intent_id, broker_task_id=target.task_id)
        is IntentDeliveryAdmission.ACCEPTED
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("state", ["dead", "skipped"])
async def test_rearm_requires_current_authority_new_event_and_live_preview(audit_db, state):
    ctx = await _fixture(audit_db)
    async with audit_db() as session, session.begin():
        row = await session.get(orm.InvestigationIntent, ctx.result.intent_id)
        row.status = state
        event = await session.get(orm.SecurityEvent, row.event_id)
        event.status = "triaging"
    with pytest.raises(InvalidStateTransitionError):
        await ctx.service.create_or_replay_http_intent(**ctx.payload)
    async with audit_db() as session, session.begin():
        event = await session.get(orm.SecurityEvent, ctx.result.event_id)
        event.status = "new"
        event.raw_alert_ids = ["late-evidence"]
    with pytest.raises(InvestigationInProgressError):
        await ctx.service.create_or_replay_http_intent(**ctx.payload)
    async with audit_db() as session:
        event = await session.get(orm.SecurityEvent, ctx.result.event_id)
        ctx.payload["preview"] = capability(event, ctx.actor, ctx.settings)
    ctx.actor.roles = ["approver"]
    with pytest.raises(ValidationError):
        await ctx.service.create_or_replay_http_intent(**ctx.payload)
    ctx.actor.roles = ["analyst"]
    async with audit_db() as session:
        row = await session.get(orm.InvestigationIntent, ctx.result.intent_id)
        assert row.status == state and row.revision == 1
    results = await asyncio.gather(
        *(ctx.service.create_or_replay_http_intent(**ctx.payload) for _ in range(2))
    )
    assert sum(result.created for result in results) == 1
    assert all(result.revision == 2 and result.task_id != ctx.result.task_id for result in results)


@pytest.mark.asyncio
@pytest.mark.parametrize("stage", ["publish", "worker", "inline"])
async def test_changed_evidence_cannot_claim_an_older_decision(audit_db, stage):
    ctx = await _fixture(audit_db, "background" if stage == "inline" else "celery")
    intent = ctx.result.intent_id
    if stage != "inline":
        assert await ctx.service._claim_intent(intent)
    if stage == "worker":
        assert await ctx.service._commit_enqueued_publish_target(intent)
    async with audit_db() as session, session.begin():
        event = await session.get(orm.SecurityEvent, ctx.result.event_id)
        event.raw_alert_ids = ["late-evidence"]
    if stage == "worker":
        assert (
            await ctx.service.mark_started(intent, broker_task_id=ctx.result.task_id)
            is IntentDeliveryAdmission.ALREADY_TERMINAL
        )
    elif stage == "inline":
        with pytest.raises(InvestigationInProgressError):
            await ctx.service.mark_inline_started(intent, expected_task_id=ctx.result.task_id)
    else:
        assert not await ctx.service._commit_enqueued_publish_target(intent)
    async with audit_db() as session:
        row = await session.get(orm.InvestigationIntent, intent)
        assert row.status == "skipped" and row.skip_reason == "investigation_preview_changed"


@pytest.mark.asyncio
@pytest.mark.parametrize("workflow", ["analysis_only", "graph"])
async def test_publication_releases_sql_locks_and_does_not_block_loop(
    audit_db, monkeypatch, workflow
):
    ctx = await _fixture(audit_db, workflow=workflow)
    started = asyncio.Event()
    release = threading.Event()
    loop = asyncio.get_running_loop()
    thread_ids = []

    def delayed(**payload):
        thread_ids.append(threading.get_ident())
        loop.call_soon_threadsafe(started.set)
        assert release.wait(10)

    method = (
        "publish_analysis_only_investigation_for_intent"
        if workflow == "analysis_only"
        else "publish_investigation_for_intent"
    )
    monkeypatch.setattr(tasks, method, delayed)
    monkeypatch.setattr(tasks, "register_task_metadata", AsyncMock())
    run = asyncio.create_task(ctx.service.claim_and_publish_batch())
    try:
        await asyncio.wait_for(started.wait(), 10)
        assert thread_ids[0] != threading.get_ident()
        async with audit_db() as session, session.begin():
            row = await session.get(
                orm.InvestigationIntent, ctx.result.intent_id, with_for_update={"nowait": True}
            )
            assert row.status == "enqueued"
    finally:
        release.set()
        published = await run
    assert published == 1


@pytest.mark.asyncio
async def test_dispatch_coalesces_slow_wake_and_retains_recovery_fallback(monkeypatch):
    settings = Settings(_env_file=None, TASK_MODE="celery")
    service = InvestigationIntentService(AsyncMock(), settings=settings)
    entered = asyncio.Event()
    followed = asyncio.Event()
    loop = asyncio.get_running_loop()
    release = threading.Event()
    ids = []

    def slow():
        ids.append(threading.get_ident())
        loop.call_soon_threadsafe(entered.set if len(ids) == 1 else followed.set)
        assert release.wait(10)

    monkeypatch.setattr(service, "_enqueue_celery_dispatch", slow)
    service.schedule_dispatch()
    try:
        await asyncio.wait_for(entered.wait(), 10)
        for _ in range(50):
            service.schedule_dispatch()
        assert len(ids) == 1 and ids[0] != threading.get_ident()
    finally:
        release.set()
    await asyncio.wait_for(followed.wait(), 10)
    assert len(ids) == 2

    def failed():
        ids.append(threading.get_ident())
        raise ConnectionError("unavailable")

    monkeypatch.setattr(service, "_enqueue_celery_dispatch", failed)
    recover = AsyncMock(return_value=1)
    monkeypatch.setattr(service, "_run_in_process_dispatch_fallback", recover)
    args = dict(event_id="e", intent_id="i", trigger="soft_time_limit_recovered")
    await service.schedule_dispatch_async(**args)
    recover.assert_awaited_once_with(**args)
    assert ids[-1] != threading.get_ident()


def _restart_inline_worker(factory, ctx, monkeypatch):
    service = InvestigationIntentService(factory, settings=ctx.settings)
    lease = AsyncMock()
    lease.acquire.return_value = True
    pipeline = AsyncMock()

    async def renewal(*_args, **_kwargs):
        return asyncio.create_task(asyncio.Event().wait())

    lease.start_renewal.side_effect = renewal
    monkeypatch.setattr(events, "get_settings", lambda: ctx.settings)
    monkeypatch.setattr(events, "_get_session_factory", lambda: factory)
    monkeypatch.setattr(events, "get_event_lease", lambda: lease)
    monkeypatch.setattr(events, "get_state_machine", AsyncMock(return_value=AsyncMock()))
    monkeypatch.setattr(events, "get_pipeline", AsyncMock(return_value=pipeline))
    monkeypatch.setattr(events, "get_investigation_intent_service", AsyncMock(return_value=service))
    monkeypatch.setattr(events, "record_investigation_workflow_path", AsyncMock())
    return service, lease, pipeline


@pytest.mark.asyncio
@pytest.mark.parametrize("status", ["pending", "retry"])
async def test_restart_recovers_undelivered_inline_once_after_lease_contention(
    audit_db, monkeypatch, status
):
    ctx = await _fixture(audit_db, "background", workflow="analysis_only")
    intent = ctx.result.intent_id
    if status == "retry":
        await ctx.service.mark_inline_started(intent)
        assert await ctx.service.mark_retry(
            intent, error="inline_execution_stale", broker_task_id=ctx.result.task_id
        )
    async with audit_db() as db, db.begin():
        row = await db.get(orm.InvestigationIntent, intent)
        row.updated_at = datetime.now(UTC) - timedelta(hours=1)
        expected_task_id = row.broker_task_id
    service, lease, pipeline = _restart_inline_worker(audit_db, ctx, monkeypatch)
    stale = (await service.inline_recovery_candidates())[0]
    lease.acquire.return_value = False
    await events.recover_background_once()
    pipeline.run.assert_not_awaited()
    lease.release.assert_not_awaited()
    lease.acquire.return_value = True
    await events.recover_background_once()
    await events.recover_background_once()
    pipeline.run.assert_awaited_once_with(ctx.result.event_id, generate_report=False)
    lease.release.assert_awaited_once()
    assert await service.mark_inline_started(intent, recovery=stale) is None
    async with audit_db() as db:
        row = await db.get(orm.InvestigationIntent, intent)
        assert row.status == "terminal" and row.broker_task_id == expected_task_id


@pytest.mark.asyncio
@pytest.mark.parametrize("reason", ["unknown", "evidence", "mode", "tenant"])
async def test_inline_recovery_fences_unknown_changed_and_out_of_scope(
    audit_db, monkeypatch, reason
):
    ctx = await _fixture(audit_db, "background", workflow="analysis_only")
    intent = ctx.result.intent_id
    if reason == "unknown":
        await ctx.service.mark_inline_started(intent, expected_task_id=ctx.result.task_id)
    elif reason == "mode":
        ctx.settings.task_mode = TaskMode.CELERY
    async with audit_db() as db, db.begin():
        row = await db.get(orm.InvestigationIntent, intent)
        row.updated_at = datetime.now(UTC) - timedelta(hours=1)
        if reason == "tenant":
            row.requested_tenant_id = "other"
        elif reason == "evidence":
            event = await db.get(orm.SecurityEvent, row.event_id)
            event.raw_alert_ids = ["added"]
    service, lease, pipeline = _restart_inline_worker(audit_db, ctx, monkeypatch)
    dispatch = AsyncMock()
    monkeypatch.setattr(service, "_claim_batch", dispatch)
    monkeypatch.setattr(service, "_enqueue_celery_dispatch", dispatch)
    await events.recover_background_once()
    await events.recover_background_once()
    pipeline.run.assert_not_awaited()
    dispatch.assert_not_called()
    lease.release.assert_awaited_once()
    async with audit_db() as db:
        row = await db.get(orm.InvestigationIntent, intent)
        assert row.task_mode == "background" and row.broker_task_id == ctx.result.task_id
        if reason == "unknown":
            assert row.status == "dead" and row.last_error == "inline_execution_outcome_unknown"
        else:
            assert row.status == "skipped"
            assert row.skip_reason == (
                "inline_mode_changed" if reason == "mode" else "investigation_preview_changed"
            )
