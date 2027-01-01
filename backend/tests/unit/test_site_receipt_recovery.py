"""离线 PortLab 站点。已拒绝的申请禁止派发，已受理的作业跨版本只读恢复。"""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.adapters import extension
from app.core.auth import Principal
from app.core.errors import ApprovalDecisionConflictError
from app.db import models as m
from app.services import approval_engine
from tests.unit import test_action_outcomes as outcomes
from tests.unit import test_adapter_sdk as sdk
from tests.unit import test_approval_evidence as approvals

sdk_package = sdk.package
desk = approvals.desk
review = approvals.review


async def test_rejected_vote_survives_worker_reload_without_outbox(review):
    await review.confirm()
    async with review.db() as db:
        record = (await db.scalars(select(m.ApprovalRecordORM))).one()
    vote = dict(
        action_id=record.action_id,
        principal=Principal(subject="operator2", roles=["approver"], tenant_id="lab"),
        comment="授权不足，保留人工复核",
        decision_id="manual-decline",
        expected_approval_id=record.approval_id,
    )
    result = await approval_engine.ApprovalEngine(
        review.db, disposition_sync=review.worker()
    ).reject(**vote)
    assert result.persisted_status.value == "rejected"
    await review.db.kw["bind"].dispose()
    extension._load.cache_clear()
    restarted = extension.installed(review.settings)
    assert restarted is not review.plugin
    engine = approval_engine.ApprovalEngine(review.db, disposition_sync=review.worker())
    assert (await engine.reject(**vote)).idempotent_replay
    with pytest.raises(ApprovalDecisionConflictError):
        await review.approve()
    await review.worker().process_ready_outboxes()
    async with review.db() as db:
        assert (await db.get(m.Action, record.action_id)).status == "rejected"
        current = (await db.scalars(select(m.ApprovalRecordORM))).one()
        assert current.operator == "operator2" and current.decision_id == vote["decision_id"]
        assert current.detail["idempotency"]["operation"] == "reject"
        for table in (m.ActionExecutionJob, m.DispositionOutbox, m.DispositionReceipt):
            assert not await db.scalar(select(table))
    assert restarted.disposition.calls == review.plugin.disposition.calls == 0
    print("SITE_DECLINED durable=1 replay=1 dispatched=0")


async def test_accepted_then_package_upgrade_timeout_and_late_readback(review, sdk_package):
    await review.confirm()
    await review.approve()
    original = review.plugin.disposition
    original.applied = False
    await review.worker().process_ready_outboxes()
    assert original.calls == 1 and original.reads > 0
    async with review.db.begin() as db:
        accepted = (await db.scalars(select(m.DispositionOutbox))).one()
        assert accepted.delivery_status == "delivered"
        # 只移动隔离库中受理记录的时间，不缩短生产超时或改动审批身份。
        elapsed = timedelta(seconds=review.settings.entity_effect_timeout_seconds + 1)
        accepted.delivered_at = datetime.now(UTC) - elapsed
        action = (await db.scalars(select(m.Action))).one()
        assert action.status == "executing"
        identifier = action.execution_job_id
        binding = (await db.scalars(select(m.ApprovalRecordORM))).one().detail["adapter_binding"]

    async def reload(version):
        await review.db.kw["bind"].dispose()
        sdk.install(sdk_package, version=version)
        review.settings.adapter_version = version
        adapter = extension.installed(review.settings).disposition
        adapter.applied = True
        return adapter

    # 不同版本即使能给出成功答复，也不能代替受理时的版本确认效果。
    upgraded = await reload("1.1.0")
    await review.worker().process_ready_outboxes()
    await review.worker().reconcile_pending_entity_effects()
    assert upgraded.reads == upgraded.calls == 0
    pending = await outcomes._facts(review.db, verified=False)
    assert pending.execution_job_id == identifier

    # 恢复相同包与授权范围后只允许查单。随后重建连接池及适配器再试，仍只计一次。
    restored = await reload("1.0.0")
    assert restored is not original
    assert await review.worker().reconcile_pending_entity_effects() == 1
    assert restored.reads == 1 and not restored.calls
    restarted = await reload("1.0.0")
    await review.worker().process_ready_outboxes()
    assert not await review.worker().reconcile_pending_entity_effects()
    assert restarted.calls == restarted.reads == 0
    confirmed = await outcomes._facts(review.db, verified=True)
    assert confirmed.execution_job_id == identifier
    async with review.db() as db:
        assert (await db.get(m.SecurityEvent, confirmed.event_id)).closed_at is None
        latest = (await db.scalars(select(m.ApprovalRecordORM))).one()
        assert latest.detail["adapter_binding"] == binding
        reasons = list(await db.scalars(select(m.EventAuditLog.reason)))
        for reason in ("effect_readback_timeout", "late_effect_verified"):
            assert sum((entry or "").startswith(reason) for entry in reasons) == 1
    print("SITE_RECEIPT submitted=1 upgraded_reads=0 restored_reads=1 verified=1 replay=0")
