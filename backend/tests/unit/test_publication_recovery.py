"""重放旧投影、双主和已入队后更正。测试不连接模型或下发动作。"""

from datetime import timedelta
from importlib import import_module
from unittest.mock import AsyncMock

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from pydantic import ValidationError
from sqlalchemy import func, select, text

from app.db import models as m
from app.db.backfill_event_publications import publication_page
from app.models.investigation_intent import IntentDeliveryAdmission
from app.models.source import SourceLog, SourceObjectKind
from app.services.context_service import EventContextStore
from tests.unit.test_auto_admission import _age_alerts, _enqueue, _mock_item
from tests.unit.test_auto_admission import simulated as simulated

pytestmark = pytest.mark.asyncio
pytest_plugins = ["tests.unit.core_db_fixtures"]


async def _preview(ctx, store, **kw):
    return await publication_page(ctx.db, store, ctx.intents.policy, tenant="lab", **kw)


async def test_history_plan_rebuilds_facts_without_publishing_tasks(simulated):
    ctx = simulated
    store = AsyncMock(spec=EventContextStore)
    store.sync_source_publication.return_value = True
    first = await ctx.events.ingest_source_object(_mock_item("history"))
    async with ctx.db() as db, db.begin():
        event = await db.get(m.SecurityEvent, first.event_id)
        event.severity = "low"
        event.evidence_digest = event.published_source_version = None
        intent = (await db.scalars(select(m.InvestigationIntent))).one()
        intent.status = "skipped"
        intent.skip_reason = "admission_fingerprint_mismatch"
        before = (intent.intent_id, intent.admission_fingerprint, intent.revision)
    plan = await _preview(ctx, store)
    (item,) = plan["items"]
    assert item["decision"] == "reproject" and item["effective_severity"] == "high"
    assert item["skipped_still_eligible"] is True
    assert plan["applied"] is False and not store.sync_source_publication.called
    async with ctx.db() as db, db.begin():
        event = await db.get(m.SecurityEvent, first.event_id)
        assert event.severity == "low" and event.investigation_version == item["version"]
        event.row_version += 1
    with pytest.raises(ValueError, match="重新预览"):
        await _preview(ctx, store, expected=plan["plan_sha256"])
    plan = await _preview(ctx, store)
    done = await _preview(ctx, store, expected=plan["plan_sha256"])
    assert done["applied"] and not done["cache_pending"]
    store.sync_source_publication.assert_awaited_once_with(first.event_id)
    again = await _preview(ctx, store)
    assert again["items"][0]["decision"] == "unchanged"
    assert again["items"][0]["version"] == item["version"] + 1
    assert again["items"][0]["skipped_still_eligible"]
    await _preview(ctx, store, expected=again["plan_sha256"])
    async with ctx.db() as db:
        intent = (await db.scalars(select(m.InvestigationIntent))).one()
        assert (intent.intent_id, intent.admission_fingerprint, intent.revision) == before
        assert intent.status == "skipped" and not await db.scalar(select(m.Action))
        assert not await db.scalar(select(m.DispositionOutbox))
    assert ctx.intents.schedule_dispatch.call_count == 1
    other = await publication_page(ctx.db, store, ctx.intents.policy, tenant="elsewhere")
    assert not other["items"]


async def test_upgrade_preserves_conflict_and_prevents_second_primary(simulated):
    ctx = simulated
    one = await ctx.events.ingest_source_object(_mock_item("parent1"))
    two = await ctx.events.ingest_source_object(_mock_item("parent2"))
    migration = import_module("migrations.versions.0084_event_publication")

    def migrate(conn, change):
        with Operations.context(MigrationContext.configure(conn)):
            change()

    async with ctx.db() as db, db.begin():
        await db.run_sync(lambda session: migrate(session.connection(), migration.downgrade))
        await db.execute(
            text("""
           INSERT INTO source_event_link (event_id,source_record_id,role,promotion_status)
           VALUES (:event,:source,'primary','promoted')
        """),
            {"event": one.event_id, "source": two.source_record_id},
        )
        await db.run_sync(lambda session: migrate(session.connection(), migration.upgrade))
        row = await db.get(m.SecurityEvent, one.event_id)
        assert row.primary_conflict
        assert not (await ctx.intents.policy.evaluate_current(db, row)).eligible
        assert (
            await db.scalar(
                select(func.count())
                .select_from(m.SourceEventLink)
                .where(
                    m.SourceEventLink.event_id == one.event_id,
                    m.SourceEventLink.role == "conflicting_primary",
                )
            )
            == 2
        )
    store = AsyncMock(spec=EventContextStore)
    plan = await _preview(ctx, store)
    conflict = next(i for i in plan["items"] if i["event_id"] == one.event_id)
    assert conflict["decision"] == "primary_conflict"
    assert conflict["primary_candidates"] == sorted([one.source_record_id, two.source_record_id])
    await _preview(ctx, store, expected=plan["plan_sha256"])
    async with ctx.db() as db:
        row = await db.get(m.SecurityEvent, one.event_id)
        assert row.primary_conflict and row.investigation_version == conflict["version"]
        assert not await db.scalar(select(m.DispositionOutbox))


async def test_enqueued_revision_replaced_once_and_late_message_rejected(simulated):
    ctx = simulated
    item = _mock_item("replace")
    first = await ctx.events.ingest_source_object(item)
    old = await ctx.intents.lookup_active_for_event(first.event_id)
    delivery = await _enqueue(ctx.intents, old.intent_id)
    assert delivery
    item.reference.source_updated_at += timedelta(seconds=5)
    item.reference.source_concurrency_token = "updated"
    item.normalized = {**item.normalized, "account": "new"}
    await ctx.events.ingest_source_object(item)
    await ctx.events.ingest_source_object(item)
    newer = await ctx.intents.lookup_active_for_event(first.event_id)
    assert newer.intent_id != old.intent_id and newer.admission_version == 2
    assert await ctx.intents.mark_started(old.intent_id, broker_task_id=delivery.task_id) in {
        IntentDeliveryAdmission.ALREADY_TERMINAL,
        IntentDeliveryAdmission.STALE_SUPERSEDED,
    }
    fresh = await _enqueue(ctx.intents, newer.intent_id)
    assert (
        fresh
        and await ctx.intents.mark_started(newer.intent_id, broker_task_id=fresh.task_id)
        is IntentDeliveryAdmission.ACCEPTED
    )
    async with ctx.db() as db:
        rows = (await db.scalars(select(m.InvestigationIntent))).all()
        assert sorted(i.status for i in rows) == ["skipped", "started"]
        assert not await db.scalar(select(m.Action))
    assert ctx.intents.schedule_dispatch.call_count == 2


async def test_plain_log_withdrawal_requires_real_boolean():
    ref = _mock_item("log").reference.model_copy(update={"source_kind": SourceObjectKind.LOG})
    for invalid in (1, "false", None):
        with pytest.raises(ValidationError):
            SourceLog(reference=ref, normalized={"withdrawn": invalid})
    assert SourceLog(reference=ref, normalized={"withdrawn": True}).normalized["withdrawn"] is True


async def test_legacy_promoted_v1_requires_effective_publication_before_use(simulated):
    from app.services.event_evidence import response_source
    from app.services.investigation_intent_service import resolve_response_link_role

    ctx = simulated
    store = AsyncMock(spec=EventContextStore)
    alert = _mock_item("legacy-alert", alert=True)
    first = await ctx.events.ingest_source_object(alert)
    parent = _mock_item("parent")
    parent.related_alert_refs = [alert.reference]
    second = await ctx.events.ingest_source_object(parent)
    assert second.promoted
    async with ctx.db() as db, db.begin():
        origin = await db.scalar(
            select(m.SourceEventLink).where(
                m.SourceEventLink.source_record_id == first.source_record_id
            )
        )
        origin.role, origin.promotion_status = "provisional", "promoted"
        row = await db.get(m.SecurityEvent, first.event_id)
        row.evidence_digest = row.published_source_version = None
        current = await db.get(m.SourceObject, second.source_record_id)
        assert current.current_state_version == 1
        assert not (await ctx.intents.policy.evaluate_current(db, row)).eligible
        assert await response_source(db, row) is None
    plan = await _preview(ctx, store)
    assert plan["items"][0]["decision"] == "reproject"
    await _preview(ctx, store, expected=plan["plan_sha256"])
    async with ctx.db() as db:
        row = await db.get(m.SecurityEvent, first.event_id)
        assert (await ctx.intents.policy.evaluate_current(db, row)).eligible
        assert await resolve_response_link_role(db, first.event_id) == "primary"
        current = await response_source(db, row)
        assert current and current.source_record_id == second.source_record_id
        current.current_source_disposition = "completed"
        await db.flush()
        assert await response_source(db, row) is None
        assert (await ctx.intents.policy.evaluate_current(db, row)).reason == "source_closed"


async def test_aged_provisional_preview_uses_same_window_and_does_not_enqueue(simulated):
    ctx = simulated
    store = AsyncMock(spec=EventContextStore)
    first = await ctx.events.ingest_source_object(_mock_item("aged", alert=True))
    plan = await _preview(ctx, store)
    assert "provisional_hold" in plan["items"][0]["current_admission"]
    await _age_alerts(ctx, first.event_id)
    assert await ctx.intents._materialize_provisional_intents(limit=1) == 1
    async with ctx.db() as db, db.begin():
        task = (await db.scalars(select(m.InvestigationIntent))).one()
        task.status = "skipped"
        task.skip_reason = "admission_fingerprint_mismatch"
    plan = await _preview(ctx, store)
    assert plan["items"][0]["skipped_still_eligible"]
    await _preview(ctx, store, expected=plan["plan_sha256"])
    async with ctx.db() as db:
        assert (await db.scalars(select(m.InvestigationIntent.status))).all() == ["skipped"]
