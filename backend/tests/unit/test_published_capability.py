"""仅修改外部来源、保持事件行不变，验证预览、受理和消费不会沿用旧授权。"""

import pytest
from sqlalchemy import select

from app.api.v1 import events
from app.core.config import TaskMode
from app.core.errors import InvestigationInProgressError
from app.db import models as m
from app.models.investigation_intent import IntentDeliveryAdmission
from app.services.investigation_capability import capability, published_capability
from app.services.investigation_intent_service import http_investigation_payload_sha256
from tests.unit.test_adapter_sdk import package as package
from tests.unit.test_investigation_progress import _setup as setup_demo
from tests.unit.test_live_evidence_b4 import ACTOR, TOOLS, setup_site


async def _site(package, db, monkeypatch):
    ctx = await setup_site(package, db, monkeypatch)
    monkeypatch.setattr(events, "get_settings", lambda: ctx.settings)
    monkeypatch.setattr(events, "_get_session_factory", lambda: db)
    return ctx


async def _view(ctx):
    return await events._investigation_capability(ctx.row.event_id, ACTOR)


async def _admit(ctx, preview, *, include=True):
    body = dict(
        event_id=ctx.row.event_id,
        orchestration_mode="graph",
        include_response_execution=include,
        generate_report=True,
    )
    return await ctx.intents.create_or_replay_http_intent(
        **body,
        preview=preview,
        principal=ACTOR,
        requested_by=ACTOR.subject,
        request_idempotency_key=f"publication-{include}",
        request_payload_sha256=http_investigation_payload_sha256(**body, force_replan=False),
    )


async def test_stale_source_changes_policy_before_event_republication(
    package, audit_db, monkeypatch
):
    ctx = await _site(package, audit_db, monkeypatch)
    initial = await _view(ctx)
    assert initial.can_propose_response and initial.available_queries == TOOLS
    async with audit_db.begin() as db:
        source = await db.get(m.SourceObject, ctx.row.current_primary_source_record_id)
        source.current_state_version += 1
    stale = await _view(ctx)
    assert stale.can_analyze and stale.can_review_evidence
    assert stale.evidence_version == initial.evidence_version
    assert stale.policy_version != initial.policy_version
    assert stale.analysis_mode == "analysis_only" and stale.evidence_mode == "existing_only"
    assert stale.missing_queries == TOOLS and not stale.available_queries
    assert not stale.can_propose_response and not stale.response_operations
    with pytest.raises(InvestigationInProgressError) as error:
        await _admit(ctx, initial)
    assert error.value.error_code == "investigation_preview_changed"

    # 纯传输水位补齐后，陈旧窗口内的只读预览不能自动升级成主动补证。
    async with audit_db.begin() as db:
        event = await db.get(m.SecurityEvent, ctx.row.event_id)
        event.published_source_version += 1
    with pytest.raises(InvestigationInProgressError):
        await _admit(ctx, stale, include=False)
    async with audit_db() as db:
        assert not await db.scalar(select(m.InvestigationIntent))
    assert await _view(ctx) == initial


@pytest.mark.parametrize("stage", ["publish", "worker", "inline", "legacy", "read_only"])
async def test_recheck_publication_on_delivery(package, audit_db, monkeypatch, stage):
    ctx = await _site(package, audit_db, monkeypatch)
    if stage == "inline":
        ctx.settings.task_mode = TaskMode.BACKGROUND
    preview = await _view(ctx)
    accepted = await _admit(ctx, preview, include=stage != "read_only")
    intent_id = accepted.intent_id
    if stage != "inline":
        assert await ctx.intents._claim_intent(intent_id)
    if stage not in ("inline", "publish"):
        assert await ctx.intents._commit_enqueued_publish_target(intent_id)
    async with audit_db.begin() as db:
        source = await db.get(m.SourceObject, ctx.row.current_primary_source_record_id)
        intent = await db.get(m.InvestigationIntent, intent_id)
        assert intent.admission_fingerprint
        if stage == "legacy":
            intent.admission_fingerprint = intent.task_mode = None
        elif stage == "publish":
            source.normalized = dict(source.normalized, withdrawn=True)
        elif stage == "inline":
            source.current_source_disposition = "completed"
        else:
            source.current_state_version += 1
    if stage == "inline":
        with pytest.raises(InvestigationInProgressError):
            await ctx.intents.mark_inline_started(intent_id, expected_task_id=accepted.task_id)
    elif stage == "publish":
        assert await ctx.intents._commit_enqueued_publish_target(intent_id) is None
    else:
        assert (
            await ctx.intents.mark_started(intent_id, broker_task_id=accepted.task_id)
            is IntentDeliveryAdmission.ALREADY_TERMINAL
        )
    async with audit_db() as db:
        intent = await db.get(m.InvestigationIntent, intent_id)
        assert intent.status == "skipped" and intent.skip_reason == "investigation_preview_changed"
        assert not await db.scalar(select(m.ToolCallAttemptORM))
        assert not await db.scalar(select(m.Action))


async def test_watermark_only_does_not_expire_current_business_facts(
    package, audit_db, monkeypatch
):
    ctx = await _site(package, audit_db, monkeypatch)
    preview = await _view(ctx)
    accepted = await _admit(ctx, preview)
    async with audit_db.begin() as db:
        source = await db.get(m.SourceObject, ctx.row.current_primary_source_record_id)
        event = await db.get(m.SecurityEvent, ctx.row.event_id)
        source.current_state_version += 1
        event.published_source_version = source.current_state_version
    assert await _view(ctx) == preview
    assert await ctx.intents._claim_intent(accepted.intent_id)
    assert await ctx.intents._commit_enqueued_publish_target(accepted.intent_id)
    assert (
        await ctx.intents.mark_started(accepted.intent_id, broker_task_id=accepted.task_id)
        is IntentDeliveryAdmission.ACCEPTED
    )


async def test_demo_without_database_confirmation_cannot_advertise_tools(audit_db, monkeypatch):
    event_id, actor, cfg, _ = await setup_demo(audit_db, monkeypatch, "celery")
    async with audit_db() as db:
        event = await db.get(m.SecurityEvent, event_id)
        unchecked = capability(event, actor, cfg)
        assert not unchecked.available_queries and not unchecked.response_operations
        published = await published_capability(db, event, actor, cfg)
        assert published.available_queries and published.response_operations
        assert published.policy_version != unchecked.policy_version
