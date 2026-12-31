"""自动调查准入回放。使用独立测试库，停在持久化派发和 worker 准入，不访问外部模型。"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from sqlalchemy import select

from app.adapters import extension, factory, sdk
from app.core import config
from app.core.auth import Principal
from app.core.errors import InvestigationInProgressError
from app.db import models as m
from app.ingestion.source_ingester import SourceIngester
from app.models.enums import EventType, Severity
from app.models.investigation_intent import IntentDeliveryAdmission
from app.services import event_service
from app.services.auto_investigate_policy import _signal_issue
from app.services.investigation_capability import capability
from app.services.investigation_intent_service import (
    InvestigationIntentService,
    http_investigation_payload_sha256,
)
from tests.unit import test_adapter_sdk

sdk_package = test_adapter_sdk.package


def _services(db, settings, monkeypatch):
    monkeypatch.setattr(config, "get_settings", lambda: settings)
    monkeypatch.setattr(event_service, "get_settings", lambda: settings)
    intents = InvestigationIntentService(db, settings=settings)
    # 控制推进次序，不投递到实际代理。领取、提交和消费沿用生产事务。
    monkeypatch.setattr(intents, "schedule_dispatch", MagicMock())
    store = AsyncMock()
    store.get_full_context.return_value = {}
    store.get.return_value = None
    events = event_service.EventService(
        db, store, degraded_flags=MagicMock(), investigation_intent=intents
    )
    return SimpleNamespace(db=db, settings=settings, intents=intents, events=events)


@pytest.fixture
def desk(sdk_package, audit_db, monkeypatch):
    settings = test_adapter_sdk.site(
        LLM_MODE="openai_compatible",
        TASK_MODE="celery",
        LLM_PRIMARY_MODEL="fixture-model",
        LLM_FALLBACK_MODELS="",
        LLM_API_KEY="fixture",
        LLM_API_BASE_URL="https://fixture.invalid",
        AUTO_INVESTIGATE_ENABLED=True,
        AUTO_INVESTIGATE_MIN_SEVERITY="high",
        AUTO_INVESTIGATE_EVENT_TYPES="account_anomaly",
        ORCHESTRATION_MODE="graph",
    )
    ctx = _services(audit_db, settings, monkeypatch)
    ctx.plugin = extension.installed(settings)
    ctx.item = ctx.plugin.source.item
    ingester = SourceIngester(ctx.events, audit_db, source_mode="adapter")
    adapter = factory.build_source_adapter(settings)

    async def poll():
        result = await ingester.poll(adapter, ctx.plugin.object_kinds, batch_size=50)
        assert not result.errors and result.accepted + result.duplicate == 1, result

    ctx.poll = poll
    return ctx


async def _logs(db, event_id):
    return list(
        await db.scalars(
            select(m.EventAuditLog.reason)
            .where(
                m.EventAuditLog.event_id == event_id,
                m.EventAuditLog.operator == "AutoInvestigatePolicyService",
            )
            .order_by(m.EventAuditLog.id)
        )
    )


async def _pending(ctx):
    async with ctx.db() as db:
        row = (await db.scalars(select(m.InvestigationIntent))).one()
        assert row.status == "pending" and row.intent_kind == "auto_investigate"
        assert row.include_response_execution is False
        assert row.admission_fingerprint and len(row.admission_fingerprint) == 64
        event = await db.get(m.SecurityEvent, row.event_id)
        decision = await ctx.intents.policy.evaluate_current(db, event)
        assert decision.eligible and decision.fingerprint == row.admission_fingerprint, decision
        assert await _logs(db, row.event_id) == [decision.reason]
        return row


async def _enqueue(service, intent_id):
    assert await service._claim_intent(intent_id) == intent_id
    return await service._commit_enqueued_publish_target(intent_id)


async def _skipped(ctx, original, reason=None):
    async with ctx.db() as db:
        row = await db.get(m.InvestigationIntent, original.intent_id)
        assert row.status == "skipped" and row.skip_reason
        if reason:
            assert row.skip_reason == reason
        assert row.admission_fingerprint == original.admission_fingerprint
        logs = await _logs(db, row.event_id)
        assert len(logs) == 2 and row.skip_reason in logs[-1]
        assert not await db.scalar(select(m.LLMCallLog))
        assert not await db.scalar(select(m.Action))
    assert not ctx.plugin.disposition.calls


@pytest.mark.asyncio
async def test_registered_incident_replay_dispatch_and_worker_admission(desk):
    await desk.poll()
    await desk.poll()
    row = await _pending(desk)
    desk.intents.schedule_dispatch.assert_called_once()
    target = await _enqueue(desk.intents, row.intent_id)
    assert target.event_id == row.event_id and not target.include_response_execution
    assert not await desk.intents._claim_intent(row.intent_id)
    worker = InvestigationIntentService(desk.db, settings=desk.settings)
    for change in (
        {"event_id": "other"},
        {"include_response_execution": True},
        {"generate_report": True},
        {"orchestration_mode": "analysis_only"},
    ):
        invalid = await worker.mark_started(row.intent_id, broker_task_id=target.task_id, **change)
        assert invalid is IntentDeliveryAdmission.STALE_SUPERSEDED
    admission = await worker.mark_started(row.intent_id, broker_task_id=target.task_id)
    assert admission is IntentDeliveryAdmission.ACCEPTED
    async with desk.db() as db:
        saved = await db.get(m.InvestigationIntent, row.intent_id)
        assert (
            saved.status == "started" and saved.admission_fingerprint == row.admission_fingerprint
        )
        assert not await db.scalar(select(m.Action))
    assert not desk.plugin.disposition.calls
    duplicate = await worker.mark_started(row.intent_id, broker_task_id=target.task_id)
    assert duplicate is IntentDeliveryAdmission.STALE_SUPERSEDED
    desk.settings.auto_investigate_enabled = False
    replay = await worker.mark_started(
        row.intent_id, broker_task_id=target.task_id, allow_redelivery=True
    )
    assert replay is IntentDeliveryAdmission.ALREADY_TERMINAL
    await _skipped(desk, row, "disabled")


@pytest.mark.asyncio
async def test_declined_events_preserved_without_duplicate_dispatch(desk):
    base = desk.item.normalized.copy()
    for num, (fields, reason) in enumerate(
        (
            ({"severity": "low"}, "below_min_severity"),
            ({"event_type": "malicious_process"}, "event_type_not_allowed"),
            ({"explicit_alert": False}, "telemetry_only"),
            ({"audit_only": True}, "telemetry_only"),
            ({"subject_observation": "candidate"}, "weak_attribution"),
            ({"evidence_reason": "weak_attribution"}, "weak_attribution"),
            ({"withdrawn": True}, "source_closed"),
            (
                {"policy_evidence": {"complete": True, "evidence_reason": "exec_attempt_only"}},
                "weak_attribution",
            ),
            (
                {"normalized": {"attributes": {"identity_conflict": True}}},
                "weak_attribution",
            ),
            (
                {"normalized": {"attributes": {"withdrawn": True}}},
                "source_closed",
            ),
        )
    ):
        desk.item.reference.source_object_id = f"declined-{num}"
        desk.item.normalized = base | fields
        await desk.poll()
        await desk.poll()
        async with desk.db() as db:
            event = (
                await db.scalars(
                    select(m.SecurityEvent).where(
                        m.SecurityEvent.creation_source_ref["source_object_id"].astext
                        == f"declined-{num}"
                    )
                )
            ).one()
            assert event.status == "new"
            assert await _logs(db, event.event_id) == [f"auto_investigate:skipped_{reason}"]
            assert not await db.scalar(select(m.InvestigationIntent))
    desk.intents.schedule_dispatch.assert_not_called()


@pytest.mark.parametrize("key", ["policy_evidence", "probe_policy_evidence"])
@pytest.mark.parametrize("layer", ["root", "attributes", "normalized", "normalized.attributes"])
def test_strong_proof_cannot_mask_a_parallel_counter_signal(key, layer):
    proof = {"complete": True, "reason": "confirmed", "independent_process": True}
    value = {key: proof}
    for name in reversed(layer.split(".")):
        if name != "root":
            value = {name: value}
    assert _signal_issue(value) is None
    proof["evidence_reason"] = "exec_attempt_only"
    assert _signal_issue(value) == "weak_attribution"
    proof.update(reason="aggregate_without_attribution", evidence_reason="confirmed")
    assert _signal_issue(value) == "weak_attribution"


@pytest.mark.asyncio
@pytest.mark.parametrize("redelivery", [False, True])
async def test_redelivery_rechecks_both_reason_fields_and_keeps_source(desk, redelivery):
    desk.item.normalized["policy_evidence"] = {"complete": True, "reason": "confirmed"}
    await desk.poll()
    row = await _pending(desk)
    target = await _enqueue(desk.intents, row.intent_id)
    worker = InvestigationIntentService(desk.db, settings=desk.settings)
    if redelivery:
        assert (
            await worker.mark_started(row.intent_id, broker_task_id=target.task_id)
            is IntentDeliveryAdmission.ACCEPTED
        )
    async with desk.db.begin() as db:
        event = await db.get(m.SecurityEvent, row.event_id)
        event.raw_alert_snapshot = {
            "normalized": {
                "attributes": {
                    "probe_policy_evidence": {
                        "complete": True,
                        "reason": "confirmed",
                        "evidence_reason": "rule_without_verified_identity",
                    }
                }
            }
        }
    assert (
        await worker.mark_started(
            row.intent_id, broker_task_id=target.task_id, allow_redelivery=redelivery
        )
        is IntentDeliveryAdmission.ALREADY_TERMINAL
    )
    await _skipped(desk, row, "weak_attribution")
    async with desk.db() as db:
        assert (await db.get(m.SecurityEvent, row.event_id)).status == "new"
        assert (await db.scalars(select(m.SourceObject))).one().normalized["policy_evidence"]


@pytest.mark.asyncio
async def test_correction_supersedes_queued_evidence_without_reopening(desk):
    await desk.poll()
    original = await _pending(desk)
    ref = desk.item.reference
    ref.source_updated_at += timedelta(seconds=1)
    ref.source_concurrency_token = "v2"
    desk.item.normalized = desk.item.normalized | {"withdrawn": True}
    await desk.poll()
    async with desk.db() as db:
        source = (await db.scalars(select(m.SourceObject))).one()
        assert source.current_state_version == 2 and source.normalized["withdrawn"]
    assert await desk.intents._claim_intent(original.intent_id) is None
    await _skipped(desk, original, "source_closed")
    desk.intents.schedule_dispatch.assert_called_once()


@pytest.mark.asyncio
async def test_existing_auto_intent_without_evidence_fingerprint_cannot_dispatch(desk):
    await desk.poll()
    row = await _pending(desk)
    async with desk.db() as db, db.begin():
        legacy = await db.get(m.InvestigationIntent, row.intent_id)
        legacy.admission_fingerprint = row.admission_fingerprint = None
    assert await _enqueue(desk.intents, row.intent_id) is None
    await _skipped(desk, row, "missing_fingerprint")


@pytest.mark.asyncio
@pytest.mark.parametrize("change", ["binding", "health", "disabled", "fingerprint"])
async def test_worker_fails_closed_after_enqueue(desk, monkeypatch, change):
    await desk.poll()
    row = await _pending(desk)
    target = await _enqueue(desk.intents, row.intent_id)
    if change == "binding":
        async with desk.db() as db, db.begin():
            event = await db.get(m.SecurityEvent, row.event_id)
            event.creation_source_ref = event.creation_source_ref | {
                "source_tenant_id": "elsewhere"
            }
        reason = "untrusted_provenance"
    elif change == "health":
        monkeypatch.setattr(
            type(desk.plugin),
            "health",
            lambda _: sdk.AdapterHealth(
                datetime.now(UTC) - timedelta(minutes=2), sdk.ConnectorStatus.ONLINE
            ),
        )
        reason = "adapter_unavailable"
    elif change == "disabled":
        desk.settings.auto_investigate_enabled = False
        reason = "disabled"
    else:
        async with desk.db() as db, db.begin():
            original = await db.get(m.InvestigationIntent, row.intent_id)
            original.admission_fingerprint = row.admission_fingerprint = "a" * 64
        reason = "admission_fingerprint_mismatch"
    worker = InvestigationIntentService(desk.db, settings=desk.settings)
    assert (
        await worker.mark_started(row.intent_id, broker_task_id=target.task_id)
        is IntentDeliveryAdmission.ALREADY_TERMINAL
    )
    await _skipped(desk, row, reason)


async def _manual_args(desk, row):
    actor = Principal(subject="analyst1", roles=["analyst"], tenant_id="lab")
    async with desk.db() as db:
        event = await db.get(m.SecurityEvent, row.event_id)
        preview = capability(event, actor, desk.settings)
    assert preview.can_analyze
    fields = dict(
        event_id=event.event_id,
        orchestration_mode="graph",
        include_response_execution=False,
        generate_report=True,
    )
    return dict(
        **fields,
        requested_by=actor.subject,
        request_idempotency_key="operator-1",
        request_payload_sha256=http_investigation_payload_sha256(**fields, force_replan=False),
        preview=preview,
        principal=actor,
    )


@pytest.mark.asyncio
async def test_manual_review_supersedes_automatic_intent_and_stays_idempotent(desk):
    await desk.poll()
    row = await _pending(desk)
    desk.settings.auto_investigate_enabled = False
    args = await _manual_args(desk, row)
    first = await desk.intents.create_or_replay_http_intent(**args)
    second = await desk.intents.create_or_replay_http_intent(**args)
    assert first.created and not second.created and second.intent_id == first.intent_id
    async with desk.db() as db:
        superseded = await db.get(m.InvestigationIntent, row.intent_id)
        assert superseded.skip_reason == "superseded_by_http_investigate"
    target = await _enqueue(desk.intents, first.intent_id)
    admission = await desk.intents.mark_started(first.intent_id, broker_task_id=target.task_id)
    assert admission is IntentDeliveryAdmission.ACCEPTED


async def _correct_incident(desk, severity="high"):
    ref = desk.item.reference
    ref.source_updated_at += timedelta(seconds=1)
    ref.source_concurrency_token = "v2"
    desk.item.normalized = desk.item.normalized | {"severity": severity, "account": "bob"}
    await desk.poll()
    await desk.poll()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "stage,severity",
    [("pending", "high"), ("claimed", "high"), ("enqueued", "high"), ("enqueued", "low")],
)
async def test_outdated_manual_preview_releases_new_version_admission(desk, stage, severity):
    await desk.poll()
    row = await _pending(desk)
    manual = await desk.intents.create_or_replay_http_intent(**await _manual_args(desk, row))
    if stage == "claimed":
        assert await desk.intents._claim_intent(manual.intent_id)
    if stage == "enqueued":
        assert await _enqueue(desk.intents, manual.intent_id)
    await _correct_incident(desk, severity)
    async with desk.db() as db:
        expired = await db.get(m.InvestigationIntent, manual.intent_id)
        assert (
            expired.status == "skipped" and expired.skip_reason == "investigation_preview_changed"
        )
        assert expired.admission_version == 1
        pending = (
            await db.scalars(
                select(m.InvestigationIntent).where(m.InvestigationIntent.status != "skipped")
            )
        ).all()
        if severity == "high":
            (fresh,) = pending
            assert fresh.status == "pending" and fresh.admission_version == 2
            assert fresh.intent_kind == "auto_investigate" and not fresh.generate_report
            assert not fresh.include_response_execution and not fresh.requested_by
        else:
            assert not pending
    assert (
        await desk.intents.mark_started(manual.intent_id, broker_task_id=manual.task_id)
        is IntentDeliveryAdmission.ALREADY_TERMINAL
    )
    assert desk.intents.schedule_dispatch.call_count == 1 + int(severity == "high")


@pytest.mark.asyncio
@pytest.mark.parametrize("manual", [False, True])
async def test_started_work_defers_new_publication_until_pure_investigation_retry(desk, manual):
    await desk.poll()
    row = await _pending(desk)
    if manual:
        row = await desk.intents.create_or_replay_http_intent(**await _manual_args(desk, row))
    first = await _enqueue(desk.intents, row.intent_id)
    assert (
        await desk.intents.mark_started(row.intent_id, broker_task_id=first.task_id)
        is IntentDeliveryAdmission.ACCEPTED
    )
    await _correct_incident(desk)
    desk.intents.schedule_dispatch.assert_called_once()
    if not manual:
        with pytest.raises(InvestigationInProgressError):
            await desk.intents.create_or_replay_http_intent(**await _manual_args(desk, row))
    assert not await desk.intents._claim_batch(limit=10)
    # 已接手的任务交还后，重启进程只允许当前版本重新准入。
    worker = InvestigationIntentService(desk.db, settings=desk.settings)
    assert await worker.mark_retry(row.intent_id, broker_task_id=first.task_id, error="worker_lost")
    assert await _enqueue(worker, row.intent_id) is None
    async with desk.db() as db:
        old = await db.get(m.InvestigationIntent, row.intent_id)
        assert old.status == "skipped"
        fresh = (
            await db.scalars(
                select(m.InvestigationIntent).where(m.InvestigationIntent.status == "pending")
            )
        ).one()
        assert fresh.admission_version == 2 and not fresh.include_response_execution
    target = await _enqueue(worker, fresh.intent_id)
    assert target and target.task_id != first.task_id and not target.resume_from_checkpoint
    assert (
        await worker.mark_started(fresh.intent_id, broker_task_id=target.task_id)
        is IntentDeliveryAdmission.ACCEPTED
    )


@pytest.fixture
def simulated(audit_db, monkeypatch):
    return _services(
        audit_db,
        config.Settings(
            _env_file=None,
            APP_ENV="development",
            SOURCE_MODE="mock_xdr",
            LLM_MODE="mock",
            SIMULATION_ENABLED=True,
            TOOL_MODE="mock",
            DISPOSITION_MODE="mock_xdr",
            DISPOSITION_ADAPTER_KIND="mock",
            AUTO_RESPONSE_ENABLED=False,
            AUTO_INVESTIGATE_ENABLED=True,
            AUTO_INVESTIGATE_MIN_SEVERITY="high",
            AUTO_INVESTIGATE_EVENT_TYPES="account_anomaly",
            AUTO_INVESTIGATE_PROVISIONAL_WINDOW_S=300,
        ),
        monkeypatch,
    )


def _mock_item(name, *, alert=False, product="mock_xdr", severity=Severity.HIGH):
    ref = sdk.SourceReference(
        connector_id=product + "-fixture",
        source_tenant_id="lab",
        source_product=product,
        source_kind=sdk.SourceObjectKind.ALERT if alert else sdk.SourceObjectKind.INCIDENT,
        source_object_id=name,
        source_object_type="alert" if alert else "incident",
        source_concurrency_token="rev-1",
        source_updated_at=datetime.now(UTC) - timedelta(hours=1),
    )
    return event_service.IngestableSource(
        reference=ref,
        severity=severity,
        title="Test investigation",
        source_type="mock_xdr",
        event_type=EventType.ACCOUNT_ANOMALY,
        normalized={
            "severity": severity.value,
            "event_type": "account_anomaly",
            "explicit_alert": True,
        },
    )


@pytest.mark.asyncio
async def test_mock_provenance_cannot_be_asserted_by_one_matching_field(simulated):
    ctx = simulated
    await ctx.events.ingest_source_object(_mock_item("genuine"))
    await _pending(ctx)
    conflict = await ctx.events.ingest_source_object(_mock_item("mixed", product="external"))
    ctx.settings.simulation_enabled = False
    disabled = await ctx.events.ingest_source_object(_mock_item("no-simulation"))
    async with ctx.db() as db:
        row = (await db.scalars(select(m.InvestigationIntent))).one()
        assert row.event_id not in (conflict.event_id, disabled.event_id)
        assert await _logs(db, conflict.event_id) == [
            "auto_investigate:skipped_untrusted_provenance"
        ]
        assert (await _logs(db, disabled.event_id))[0].startswith("auto_investigate:skipped_")
    ctx.intents.schedule_dispatch.assert_called_once()


async def _age_alerts(ctx, *event_ids):
    async with ctx.db() as db, db.begin():
        assert not await db.scalar(select(m.InvestigationIntent))
        for index, event_id in enumerate(event_ids):
            at = datetime.now(UTC) - timedelta(minutes=20 - index)
            event = await db.get(m.SecurityEvent, event_id)
            link = (
                await db.scalars(
                    select(m.SourceEventLink).where(m.SourceEventLink.event_id == event_id)
                )
            ).one()
            event.created_at = link.created_at = at


@pytest.mark.asyncio
async def test_aged_alert_must_not_mix_old_high_priority_with_revised_low_source(simulated):
    ctx = simulated
    alert = _mock_item("corrected", alert=True)
    first = await ctx.events.ingest_source_object(alert)
    alert.reference.source_updated_at += timedelta(seconds=2)
    alert.reference.source_concurrency_token = "rev-2"
    alert.severity = Severity.LOW
    alert.normalized = alert.normalized | {"severity": "low"}
    await ctx.events.ingest_source_object(alert)
    await _age_alerts(ctx, first.event_id)
    assert not await ctx.intents._materialize_provisional_intents(limit=1)
    async with ctx.db() as db:
        event = await db.get(m.SecurityEvent, first.event_id)
        source = await db.get(m.SourceObject, first.source_record_id)
        assert event.severity == source.normalized["severity"] == "low"
        assert event.published_source_version == source.current_state_version
        assert event.investigation_version == 2
        assert source.current_state_version == 2
        assert not await db.scalar(select(m.InvestigationIntent))
        logs = await _logs(db, first.event_id)
        assert logs[-1].startswith("auto_investigate:skipped_")
        assert logs[-1] != "auto_investigate:skipped_provisional_hold"
    ctx.intents.schedule_dispatch.assert_not_called()


@pytest.mark.asyncio
async def test_mock_alert_waits_for_server_window_and_does_not_starve(simulated):
    ctx = simulated
    late = await ctx.events.ingest_source_object(
        _mock_item("low", alert=True, severity=Severity.LOW)
    )
    high = await ctx.events.ingest_source_object(_mock_item("high", alert=True))
    # 来源时间一小时前，服务端刚入库，不能跳过等待窗口。
    assert not await ctx.intents._materialize_provisional_intents(limit=1)
    await _age_alerts(ctx, late.event_id, high.event_id)
    for _ in range(3):
        await ctx.intents._materialize_provisional_intents(limit=1)
    async with ctx.db() as db:
        row = (await db.scalars(select(m.InvestigationIntent))).one()
        assert row.event_id == high.event_id
        assert (await _logs(db, late.event_id)).count(
            "auto_investigate:skipped_below_min_severity"
        ) == 1
    target = await _enqueue(ctx.intents, row.intent_id)
    assert target and not target.include_response_execution


@pytest.mark.asyncio
@pytest.mark.parametrize("queued", [False, True])
async def test_promoted_alert_checks_primary_incident_without_rewriting_origin(simulated, queued):
    ctx = simulated
    alert = _mock_item("orphan", alert=True)
    first = await ctx.events.ingest_source_object(alert)
    if queued:
        await _age_alerts(ctx, first.event_id)
        assert await ctx.intents._materialize_provisional_intents(limit=1) == 1
        async with ctx.db() as db:
            before = (await db.scalars(select(m.InvestigationIntent))).one()
        old = await _enqueue(ctx.intents, before.intent_id)
        assert old
    incident = _mock_item("parent")
    incident.related_alert_refs = [alert.reference]
    second = await ctx.events.ingest_source_object(incident)
    assert second.promoted and first.event_id == second.event_id
    async with ctx.db() as db:
        event = await db.get(m.SecurityEvent, first.event_id)
        assert event.creation_source_ref["source_object_id"] == "orphan"
        assert event.current_primary_source_record_id == second.source_record_id
        row = (await db.scalars(select(m.InvestigationIntent))).one()
        current = await ctx.intents.policy.evaluate_current(db, event)
        assert current.eligible and current.fingerprint == row.admission_fingerprint
    assert ctx.intents.schedule_dispatch.call_count == 1 + int(queued)
    target = await _enqueue(ctx.intents, row.intent_id)
    assert target and not target.include_response_execution
    if queued:
        assert old.intent_id == target.intent_id and old.task_id != target.task_id
        assert row.revision == before.revision + 1
        assert row.admission_fingerprint != before.admission_fingerprint
        # 旧轮次的迟到失败不能撤回已经提交的新一轮。
        await ctx.intents._revert_enqueued_after_publish_failure(old, ConnectionError())
        stale = await ctx.intents.mark_started(row.intent_id, broker_task_id=old.task_id)
        assert stale is IntentDeliveryAdmission.STALE_SUPERSEDED
    accepted = await ctx.intents.mark_started(row.intent_id, broker_task_id=target.task_id)
    assert accepted is IntentDeliveryAdmission.ACCEPTED


@pytest.mark.asyncio
async def test_resume_from_checkpoint_after_verified_worker_retry(desk):
    await desk.poll()
    row = await _pending(desk)
    original = await _enqueue(desk.intents, row.intent_id)
    first = await desk.intents.mark_started(row.intent_id, broker_task_id=original.task_id)
    assert first is IntentDeliveryAdmission.ACCEPTED
    async with desk.db() as db, db.begin():
        event = await db.get(m.SecurityEvent, row.event_id)
        event.status = "triaging"
    assert await desk.intents.mark_retry(
        row.intent_id, broker_task_id=original.task_id, error="worker_lost"
    )
    target = await _enqueue(desk.intents, row.intent_id)
    assert target.resume_from_checkpoint and not target.include_response_execution
    assert target.task_id != original.task_id
    accepted = await desk.intents.mark_started(row.intent_id, broker_task_id=target.task_id)
    assert accepted is IntentDeliveryAdmission.ACCEPTED


@pytest.mark.asyncio
async def test_live_site_price_admission_and_repricing_before_dispatch(desk, monkeypatch):
    from pydantic import ValidationError

    from app.services.analysis_admission import model_issue

    settings = desk.settings
    settings.llm_primary_model = "real-site"
    assert model_issue(settings) == "price_unknown"
    settings.llm_fallback_models = "backup"
    valid = {"price_version": "v1", "prompt_per_1k": 0.2, "completion_per_1k": 0.4}
    for amount in [0, -1, float("nan"), float("inf"), True, "0.1"]:
        with pytest.raises(ValidationError):
            config.Settings(
                _env_file=None, LLM_MODEL_PRICES={"real-site": valid | {"prompt_per_1k": amount}}
            )
    for name in ("mock", "mock-model", "fixture-model", " "):
        with pytest.raises(ValidationError):
            config.Settings(_env_file=None, LLM_MODEL_PRICES={name: valid})
    settings.llm_model_prices = {"real-site": config.SiteModelPrice(**valid)}
    assert model_issue(settings) == "price_unknown"
    settings.llm_model_prices["backup"] = config.SiteModelPrice(**valid)
    assert model_issue(settings) is None
    await desk.poll()
    pending = await _pending(desk)
    settings.llm_model_prices["backup"] = config.SiteModelPrice(**(valid | {"price_version": "v2"}))
    assert await _enqueue(desk.intents, pending.intent_id) is None
    await _skipped(desk, pending, "admission_fingerprint_mismatch")


@pytest.mark.asyncio
async def test_adapter_cannot_preview_or_enqueue_mock_only_pipeline(desk):
    desk.settings.orchestration_mode = "analysis_only"
    await desk.poll()
    actor = Principal(subject="analyst", roles=["analyst"], tenant_id="lab")
    async with desk.db() as db:
        event = (await db.scalars(select(m.SecurityEvent))).one()
        value = capability(event, actor, desk.settings)
        assert not value.can_analyze and not value.can_propose_response
        assert "graph" in " ".join(value.disabled_reasons)
        assert "auto_investigate:skipped_pipeline_unavailable" in await _logs(db, event.event_id)
        assert not await db.scalar(select(m.InvestigationIntent))
        assert not await db.scalar(select(m.Action))
    desk.intents.schedule_dispatch.assert_not_called()
