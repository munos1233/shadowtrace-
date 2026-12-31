"""用独立 PostgreSQL 表验证重启后的执行租约、回执和动作状态。"""

import asyncio
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.db import models as orm
from app.db.orm.approval import ApprovalRecordORM
from app.services import action_execution_service as execution


@pytest.fixture(autouse=True)
def settings(monkeypatch):
    config = SimpleNamespace(
        disposition_adapter_kind="adapter",
        action_execution_reconcile_enabled=True,
        action_execution_max_attempts=3,
        action_execution_lease_seconds=60,
    )
    monkeypatch.setattr(execution, "get_settings", lambda: config)
    return config


@pytest.fixture
async def store(audit_db):
    async with audit_db() as db, db.begin():
        for event in ("event", "other"):
            db.add(
                orm.SecurityEvent(
                    event_id=event, event_type="test", title=event, creation_source_ref={}
                )
            )
        db.add(
            orm.SourceObject(
                source_record_id="source",
                source_product="account_audit",
                connector_id="audit",
                source_tenant_id="tenant",
                source_kind="log",
                source_object_id="record",
            )
        )
    return audit_db


async def _seed(
    db, number=1, *, status="running", attempt=1, barrier=None, event="event", category="response"
):
    old = datetime.now(UTC) - timedelta(hours=1) + timedelta(seconds=number)
    action = orm.Action(
        action_id=f"a{number}",
        event_id=event,
        action_fingerprint=f"fp{number}",
        action_category=category,
        action_name="response",
        tool_name="tool",
        action_level="l1",
        execution_owner="xdr_managed" if barrier else "direct_tool",
        status="executing",
        execution_job_id=f"j{number}" if status else None,
        idempotency_key=f"key{number}",
        provider_name="test",
        updated_at=old,
    )
    db.add(action)
    await db.flush()
    if status:
        db.add(
            orm.ActionExecutionJob(
                job_id=f"j{number}",
                action_id=action.action_id,
                event_id=event,
                status=status,
                provider_name="test",
                idempotency_key=action.idempotency_key,
                updated_at=old,
                attempt=attempt,
                lease_expires_at=old,
                claimed_by="lost-worker",
            )
        )
    if barrier:
        db.add(
            orm.DispositionOutbox(
                outbox_id=f"o{number}",
                writeback_id=f"w{number}",
                disposition_id=f"d{number}",
                event_id=event,
                action_id=action.action_id,
                closure_cycle=1,
                source_record_id="source",
                source_locator_hash="test",
                source_sequence=number,
                intent_kind="entity_action_submit",
                logical_slot="entity",
                idempotency_key=action.idempotency_key,
                command_payload={},
                command_payload_sha256="0" * 64,
                delivery_status="paused" if barrier == "paused" else "delivered",
                latest_writeback_status=barrier if barrier != "paused" else "pending",
                last_error_code="conflicting_receipts" if barrier == "conflict" else None,
            )
        )
    await db.flush()


async def _recover(store, *, event_id="event", limit=20):
    return await execution.reconcile_stale_executions_for_event(
        store, event_id=event_id, limit=limit, force=True
    )


async def _snapshot(store, number=1):
    async with store() as db:
        action = await db.get(orm.Action, f"a{number}")
        job = await db.get(orm.ActionExecutionJob, f"j{number}")
        return action.status, action.execution_job_id, job.status, job.attempt


@pytest.mark.parametrize(
    ("barrier", "status", "kind"),
    [
        ("conflict", "success", "adapter"),
        ("paused", "success", "adapter"),
        ("accepted", "running", "disabled"),
        ("accepted", "running", "mock"),
        ("accepted", "running", "adapter"),
    ],
)
async def test_receipt_barrier_survives_restart_and_adapter_change(
    store, settings, barrier, status, kind
):
    async with store() as db, db.begin():
        await _seed(db, status=status, barrier=barrier, attempt=3)
    await store.kw["bind"].dispose()
    settings.disposition_adapter_kind = kind
    assert await _recover(store) == 0
    assert await _snapshot(store) == ("executing", "j1", status, 3)
    async with store() as db:
        row = (await db.scalars(select(orm.DispositionOutbox))).one()
        assert row.outbox_id == "o1"
        assert row.latest_writeback_status == ("pending" if barrier == "paused" else barrier)


@pytest.mark.parametrize(
    ("status", "target"),
    [
        ("success", "success"),
        ("partial_success", "partial_success"),
        ("failed", "failed"),
        ("cancelled", "failed"),
        ("timed_out", "failed"),
        ("unknown", "unknown"),
    ],
)
async def test_job_result_projects_once_without_losing_identity(store, status, target):
    async with store() as db, db.begin():
        await _seed(db, status=status, category="rollback" if status == "failed" else "response")
    assert await _recover(store) == 1
    await store.kw["bind"].dispose()
    assert await _recover(store) == 0
    assert await _snapshot(store) == (target, "j1", status, 1)


@pytest.mark.parametrize("status", ["success", "running"])
async def test_mismatched_job_cannot_change_another_action_or_event(store, status):
    async with store() as db, db.begin():
        await _seed(db, 1, status=status, attempt=3)
        await _seed(db, 2, status=status, attempt=3, event="other")
        await _seed(db, 3, status=status, attempt=3)
        await _seed(db, 4, status=status, attempt=3)
        (await db.get(orm.Action, "a1")).execution_job_id = "j2"
        (await db.get(orm.ActionExecutionJob, "j3")).event_id = "other"
        (await db.get(orm.ActionExecutionJob, "j4")).idempotency_key = "foreign"
    assert await _recover(store) == 0
    for number, binding in [(1, "j2"), (2, "j2"), (3, "j3"), (4, "j4")]:
        assert await _snapshot(store, number) == ("executing", binding, status, 3)


@pytest.mark.parametrize("status", ["running", "success"])
async def test_blocked_prefix_cannot_starve_recovery(store, status):
    async with store() as db, db.begin():
        for number in range(1, 21):
            barrier = ("paused", "conflict", "accepted")[number % 3]
            await _seed(db, number, barrier=barrier)
        await _seed(db, 21, status=status, attempt=3)
    assert await _recover(store, event_id=None) == 1
    result, _, job, _ = await _snapshot(store, 21)
    assert (result, job) == (
        ("failed", "timed_out") if status == "running" else ("success", "success")
    )
    assert await _recover(store, event_id=None) == 0
    for number in range(1, 21):
        assert await _snapshot(store, number) == ("executing", f"j{number}", "running", 1)


@pytest.mark.parametrize("status", ["running", "queued"])
async def test_retry_budget_last_slot_and_expiry_are_distinct(store, status):
    async with store() as db, db.begin():
        await _seed(db, status=status, attempt=2)
        await _seed(db, 2, status=status, attempt=3)
        await _seed(db, 3, status=status, attempt=3, event="other")
    await _recover(store)
    assert await _snapshot(store, 1) == ("approved", None, "queued", 3)
    action, _, job, attempt = await _snapshot(store, 2)
    assert (action, job, attempt) == ("failed", "timed_out", 3)
    assert await _snapshot(store, 3) == ("executing", "j3", status, 3)
    await store.kw["bind"].dispose()
    assert await _recover(store) == 0
    async with store() as db:
        assert (await db.get(orm.ActionExecutionJob, "j1")).claimed_by is None
        assert (await db.get(orm.ActionExecutionJob, "j2")).lease_expires_at is None


async def test_workers_skip_locked_job_and_reclaim_each_slot_once(store):
    async with store() as db, db.begin():
        await _seed(db)
        await _seed(db, 2)
    async with store() as holder, holder.begin():
        await holder.get(orm.ActionExecutionJob, "j1", with_for_update=True)
        async with asyncio.timeout(5):
            assert await _recover(store, limit=1) == 1
        assert await _snapshot(store, 1) == ("executing", "j1", "running", 1)
        assert await _snapshot(store, 2) == ("approved", None, "queued", 2)
    counts = await asyncio.gather(_recover(store), _recover(store))
    assert sum(counts) == 1
    assert await _snapshot(store, 1) == ("approved", None, "queued", 2)


async def test_claim_gap_is_not_a_missing_or_unbound_job(store):
    async with store() as db, db.begin():
        for number in range(1, 5):
            await _seed(db, number, status=None)
        (await db.get(orm.Action, "a2")).updated_at = datetime.now(UTC)
        (await db.get(orm.Action, "a3")).execution_job_id = "missing"
        (await db.get(orm.Action, "a4")).execution_phase = "post_verify"
        await _seed(db, 5)
        (await db.get(orm.Action, "a5")).execution_job_id = None
        await _seed(db, 6)
        (await db.get(orm.ActionExecutionJob, "j6")).lease_expires_at = datetime.now(
            UTC
        ) + timedelta(hours=1)
    assert await _recover(store) == 1
    async with store() as db:
        assert (await db.get(orm.Action, "a1")).status == "approved"
        for number in range(2, 7):
            assert (await db.get(orm.Action, f"a{number}")).status == "executing"
    assert await _snapshot(store, 5) == ("executing", None, "running", 1)
    assert await _snapshot(store, 6) == ("executing", "j6", "running", 1)


@pytest.mark.parametrize("mode", ["disabled", "mock", "http"])
async def test_provider_switch_cannot_requeue_unapproved_sdk_job(store, settings, mode):
    async with store.begin() as db:
        await _seed(db)
        action = await db.get(orm.Action, "a1")
        action.execution_owner = "xdr_managed"
        action.disposition_source_ref = {
            "source_kind": "alert",
            "source_product": "test",
            "source_tenant_id": "tenant",
            "connector_id": "audit",
            "source_object_id": "record",
        }
    await store.kw["bind"].dispose()
    settings.disposition_adapter_kind = mode
    assert await _recover(store) == 1
    assert await _snapshot(store) == ("unknown", "j1", "unknown", 1)
    assert await _recover(store) == 0


async def test_retry_requires_current_high_level_approval(store):
    async with store() as db, db.begin():
        for number in (1, 2, 3):
            await _seed(db, number, category="rollback")
            (await db.get(orm.Action, f"a{number}")).action_level = "l3"
        for number, cycle, operation in [(1, 1, "approve"), (2, 1, "approve"), (2, 2, "reject")]:
            db.add(
                ApprovalRecordORM(
                    approval_id=f"approval-{number}-{cycle}",
                    action_id=f"a{number}",
                    event_id="event",
                    plan_revision=1,
                    approval_cycle=cycle,
                    decision_id=f"decision-{number}-{cycle}",
                    required_level="l3",
                    decision="require_approval",
                    operator="reviewer",
                    decided_at=datetime.now(UTC),
                    detail={"idempotency": {"operation": operation}},
                )
            )
    assert await _recover(store) == 3
    assert await _snapshot(store, 1) == ("approved", None, "queued", 2)
    for number in (2, 3):
        assert await _snapshot(store, number) == ("unknown", f"j{number}", "unknown", 1)
    assert await _recover(store) == 0


async def test_unkeyed_xdr_job_requires_original_provider_key(store):
    async with store.begin() as db:
        for number in (1, 2):
            await _seed(db, number, status="success")
            await db.flush()
            action = await db.get(orm.Action, f"a{number}")
            action.execution_owner = "xdr_managed"
            action.idempotency_key = None
            job = await db.get(orm.ActionExecutionJob, f"j{number}")
            job.idempotency_key = f"a{number}:xdr" if number == 1 else "a2:entity"
    assert await _recover(store) == 1
    assert (await _snapshot(store, 1))[0] == "success"
    assert (await _snapshot(store, 2))[0] == "executing"
