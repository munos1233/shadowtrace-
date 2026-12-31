"""B1 原反例。真实 PortLab wheel、独立 PostgreSQL、审批事务和重启派送。"""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from sqlalchemy import func, select

from app.adapters import extension, factory
from app.core.auth import Principal
from app.core.errors import ApprovalDecisionConflictError
from app.db import models as m
from app.models.enums import EventType
from app.services import approval_engine, disposition_sync_service
from app.services.action_draft_service import (
    ActionDraftService,
    DraftRejectedError,
    DraftValidationError,
)
from app.services.context_service import EventContextStore
from tests.unit import test_auto_admission

sdk_package = test_auto_admission.sdk_package
desk = test_auto_admission.desk


@pytest.fixture
async def review(desk, monkeypatch):
    settings = desk.settings
    for module in (approval_engine, disposition_sync_service):
        monkeypatch.setattr(module, "get_settings", lambda: settings)
    await desk.poll()
    async with desk.db() as db:
        event = (await db.scalars(select(m.SecurityEvent))).one()
        source = await db.get(m.SourceObject, event.current_primary_source_record_id)
        assert event.event_type == "account_anomaly"
        assert event.investigation_version == source.current_state_version == 1
    redis = MagicMock()
    redis.ping = AsyncMock(return_value=True)
    redis.get_client.return_value = AsyncMock()

    def worker():
        return disposition_sync_service.DispositionSyncService(
            desk.db,
            context_store=EventContextStore(redis, desk.db),
            adapter_registry=factory.build_disposition_adapter_registry(settings),
        )

    engine = approval_engine.ApprovalEngine(desk.db, disposition_sync=worker())
    drafts = ActionDraftService(desk.db, engine)
    fields = dict(
        event_id=event.event_id,
        device_id="lab-main",
        operation_code="disable_account",
        target_type="account",
        target="acct",
        parameters={},
        request_id="manual-request-1",
        principal=Principal(subject="analyst1", roles=["analyst"], tenant_id="lab"),
        reason="confirmed by analyst",
    )

    async def confirm():
        result = await drafts.create_draft(**fields, preview_only=True)
        fields["preview_hash"] = result["preview"]["preview_hash"]
        return await drafts.create_draft(**fields)

    async def approve():
        async with desk.db() as db:
            record = (await db.scalars(select(m.ApprovalRecordORM))).one()
        return await engine.approve(
            record.action_id,
            Principal(subject="operator2", roles=["approver"], tenant_id="lab"),
            "verified",
            "vote-1",
            expected_approval_id=record.approval_id,
        )

    async def correct(expected=(2, 1)):
        await desk.events.update_classification(
            event.event_id,
            event_type=EventType.OTHER,
            reason="classification corrected",
            operator="reviewer",
            source_tenant_id="lab",
        )
        async with desk.db() as db:
            changed = await db.get(m.SecurityEvent, event.event_id)
            primary = await db.get(m.SourceObject, changed.current_primary_source_record_id)
            assert changed.event_type == "other"
            assert (changed.investigation_version, primary.current_state_version) == expected

    return SimpleNamespace(
        **vars(desk),
        fields=fields,
        drafts=drafts,
        confirm=confirm,
        approve=approve,
        correct=correct,
        worker=worker,
        event=event,
    )


async def test_confirmation_rechecks_evidence(review):
    preview = await review.drafts.create_draft(**review.fields, preview_only=True)
    await review.correct()
    with pytest.raises(DraftRejectedError, match="preview_changed"):
        await review.drafts.create_draft(
            **review.fields, preview_hash=preview["preview"]["preview_hash"]
        )
    async with review.db() as db:
        assert not await db.scalar(select(m.Action.action_id))


@pytest.mark.parametrize("when", ["before", "after"])
@pytest.mark.parametrize(
    "change", ["classification", "missing_snapshot", "target", "primary", "counterevidence"]
)
async def test_changed_evidence_never_dispatches(review, when, change):
    await review.confirm()
    if when == "after":
        await review.approve()
    if change == "classification":
        await review.correct()
        if when == "before":
            async with review.db() as db:
                pending = (await db.scalars(select(m.Action))).one()
                assert pending.status == "superseded"
                assert pending.writeback_block_reason == "approval_evidence_changed"
    else:
        async with review.db.begin() as db:
            event = await db.get(m.SecurityEvent, review.event.event_id)
            if change == "missing_snapshot":
                record = (await db.scalars(select(m.ApprovalRecordORM))).one()
                record.detail = {
                    key: value for key, value in record.detail.items() if key != "approval_evidence"
                }
            elif change == "target":
                action = (await db.scalars(select(m.Action))).one()
                action.target = "someone-else"
            elif change == "primary":
                event.current_primary_source_record_id = None
            else:
                event.raw_alert_snapshot = {**event.raw_alert_snapshot, "evidence_complete": False}
    if when == "before":
        with pytest.raises(ApprovalDecisionConflictError, match="重新预览"):
            await review.approve()
    extension._load.cache_clear()
    restarted = extension.installed(review.settings)
    assert restarted is not review.plugin
    await review.worker().process_ready_outboxes()
    await review.worker().process_ready_outboxes()
    assert review.plugin.disposition.calls == restarted.disposition.calls == 0
    async with review.db() as db:
        assert await db.scalar(select(func.count()).select_from(m.DispositionReceipt)) == 0
        record = (await db.scalars(select(m.ApprovalRecordORM))).one()
        assert record.detail["expired_at"]
        action = (await db.scalars(select(m.Action))).one()
        assert action.writeback_block_reason == record.detail["expiry_reason"]
        if when == "before":
            assert action.status == "superseded" and not action.execution_job_id
            assert not await db.scalar(select(m.DispositionOutbox.outbox_id))
        else:
            assert action.status == "failed" and record.operator == "operator2"
            assert record.detail["idempotency"]["operation"] == "approve"
            assert (
                await db.get(m.ActionExecutionJob, action.execution_job_id)
            ).status == "cancelled"
            outbox = (await db.scalars(select(m.DispositionOutbox))).one()
            assert outbox.delivery_status == "dead_letter"
            assert outbox.last_error_code == record.detail["expiry_reason"]
    if change == "classification":
        review.fields["request_id"] = "new-request-after-review"
        assert not (await review.confirm())["idempotent"]


async def test_corrected_after_acceptance_keeps_independent_readback(review):
    await review.confirm()
    await review.approve()
    adapter = review.plugin.disposition
    adapter.applied = False
    await review.worker().process_ready_outboxes()
    assert adapter.calls == 1 and adapter.reads >= 1
    await review.correct()
    adapter.applied = True
    async with review.db() as db:
        outbox = (await db.scalars(select(m.DispositionOutbox))).one()
    await review.worker()._reconcile_entity_effect_for_outbox(outbox.outbox_id)
    await review.worker().process_ready_outboxes()
    assert adapter.calls == 1
    async with review.db() as db:
        action = (await db.scalars(select(m.Action))).one()
        assert action.status == "success"
        assert (await db.get(m.SecurityEvent, action.event_id)).closed_at is None
        record = (await db.scalars(select(m.ApprovalRecordORM))).one()
        assert not record.detail.get("expired_at")


async def test_unlinked_manual_target_needs_bound_business_reason(review):
    fields = {**review.fields, "target": "not-observed", "reason": " "}
    preview = (await review.drafts.create_draft(**fields, preview_only=True))["preview"]
    assert preview["target_evidence"] == "manual_unlinked"
    assert preview["current_readback"] == {"status": "not_queried"}
    with pytest.raises(DraftValidationError, match="unlinked_target_reason_required"):
        await review.drafts.create_draft(**fields, preview_hash=preview["preview_hash"])
    fields["reason"] = "单独业务工单已核对"
    with pytest.raises(DraftRejectedError, match="preview_changed"):
        await review.drafts.create_draft(**fields, preview_hash=preview["preview_hash"])
    reviewed = (await review.drafts.create_draft(**fields, preview_only=True))["preview"]
    result = await review.drafts.create_draft(**fields, preview_hash=reviewed["preview_hash"])
    async with review.db() as db:
        action = await db.get(m.Action, result["action_id"])
        assert "手填目标" in action.reason and fields["reason"] in action.reason


@pytest.mark.parametrize("when", ["before", "after"])
async def test_real_linked_log_counterevidence_expires_review(review, when):
    from datetime import timedelta

    from app.ingestion.source_ingester import SourceIngester
    from tests.unit.test_event_publication import log_for

    ingest = SourceIngester(review.events, review.db, source_mode="adapter")
    log = log_for(review)
    await ingest._persist_supporting_object(log, source_type="portlab")
    review.fields["target"] = "alice"
    first = await review.confirm()
    # 仅出现在日志中的账号可以人工申请，不能自动声明命中。
    assert first["preview"]["target_evidence"] == "manual_unlinked"
    assert review.fields["reason"]
    if when == "after":
        await review.approve()
    log.reference.source_updated_at += timedelta(seconds=1)
    log.reference.source_concurrency_token = "new-counterevidence"
    log.normalized = {"account": "alice", "identity_conflict": True}
    await ingest._persist_supporting_object(log, source_type="portlab")
    if when == "before":
        with pytest.raises(ApprovalDecisionConflictError):
            await review.approve()
    await review.worker().process_ready_outboxes()
    assert review.plugin.disposition.calls == 0
    async with review.db() as db:
        record = (await db.scalars(select(m.ApprovalRecordORM))).one()
        assert record.detail["expiry_reason"] == "approval_evidence_changed"
    with pytest.raises(DraftRejectedError, match="no_evidence"):
        await review.drafts.create_draft(**review.fields, preview_only=True)


@pytest.mark.parametrize("attributed", [True, False])
async def test_model_proposal_rechecked_before_claim(review, monkeypatch, attributed):
    from datetime import timedelta

    from app.core.errors import ValidationError
    from app.services import action_execution_service
    from app.services.action_mapper import action_from_orm
    from app.services.event_evidence import IDENTITY

    monkeypatch.setattr(action_execution_service, "get_settings", lambda: review.settings)
    if attributed:
        review.item.normalized["account"] = "acct"
        review.item.reference.source_updated_at += timedelta(seconds=2)
        review.item.reference.source_concurrency_token = "direct-account"
        await review.poll()
    ref = review.event.creation_source_ref
    async with review.db.begin() as db:
        row = m.Action(
            action_id="approved-model-action",
            event_id=review.event.event_id,
            plan_revision=1,
            action_fingerprint="planned-1",
            action_category="response",
            action_name="account",
            tool_name="disable_account",
            action_level="l3",
            target_type="account",
            target="acct",
            execution_owner="xdr_managed",
            provider_name=factory.disposition_provider_name(review.settings),
            status="pending",
            writeback_applicable=True,
            writeback_required=True,
            writeback_readiness="ready",
            disposition_source_ref={k: ref.get(k) for k in (*IDENTITY, "source_object_type")},
        )
        db.add(row)
        await db.flush()
        action = action_from_orm(row)
    engine = approval_engine.ApprovalEngine(review.db, disposition_sync=review.worker())
    if not attributed:
        with pytest.raises(ApprovalDecisionConflictError, match="未与当前事件证据对齐"):
            await engine.evaluate(action, None, 1, advance_plan=False)
        async with review.db() as db:
            assert not await db.scalar(select(m.ApprovalRecordORM))
            assert not await db.scalar(select(m.DispositionOutbox))
        return
    await engine.evaluate(action, None, 1, advance_plan=False)
    await review.approve()
    await review.correct(expected=(3, 2))
    service = action_execution_service.ActionExecutionService(
        review.db,
        disposition_sync=review.worker(),
        tool_executor=MagicMock(),
        state_machine=MagicMock(),
        context_store=MagicMock(),
    )
    with pytest.raises(ValidationError, match="须重新预览"):
        await service._claim_action(action.action_id)
    async with review.db() as db:
        assert (await db.get(m.Action, action.action_id)).status == "superseded"
        assert not await db.scalar(select(m.DispositionOutbox.outbox_id))
    assert review.plugin.disposition.calls == 0
