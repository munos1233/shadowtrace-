"""B2。扩展独立 PortLab 的输入类型，沿用线上校验、分页、事件、处置和准入实现。"""

import asyncio
from dataclasses import replace
from datetime import timedelta
from importlib import import_module

import pytest
from sqlalchemy import select

from app.adapters import factory, sdk
from app.core.auth import Principal
from app.db import models as m
from app.ingestion.source_ingester import SourceIngester
from app.models.enums import EventType, Severity, SourceObjectKind
from app.services.action_draft_service import ActionDraftService
from app.services.approval_engine import ApprovalEngine
from app.services.event_evidence import current_reference
from app.services.investigation_capability import capability
from tests.unit import test_auto_admission
from tests.unit.test_auto_admission import _mock_item, _pending
from tests.unit.test_auto_admission import desk as desk
from tests.unit.test_auto_admission import simulated as simulated

pytestmark = pytest.mark.asyncio
wheel = test_auto_admission.sdk_package


@pytest.fixture
def sdk_package(wheel, monkeypatch):
    portlab = import_module("portlab")
    register = portlab.register
    monkeypatch.setattr(
        portlab,
        "register",
        lambda scope: replace(
            register(scope),
            object_kinds=(SourceObjectKind.ALERT, SourceObjectKind.INCIDENT, SourceObjectKind.LOG),
        ),
    )
    return wheel


async def poll(ctx, item):
    kind = item.reference.source_kind

    async def page(object_types, *, connector_id=None, **kw):
        return sdk.SourcePage(
            object_kind=kind,
            items=[item],
            connector_id=connector_id,
            schema_version=item.reference.schema_version,
        )

    src = ctx.plugin.source
    old = src.list_objects
    src.list_objects = page
    try:
        summary = await SourceIngester(ctx.events, ctx.db, source_mode="adapter").poll(
            factory.build_source_adapter(ctx.settings), [kind], batch_size=50
        )
        assert not summary.errors and summary.accepted + summary.duplicate == 1, summary
    finally:
        src.list_objects = old


async def published(ctx):
    async with ctx.db() as db:
        event = (await db.scalars(select(m.SecurityEvent))).one()
        source = await db.get(m.SourceObject, event.current_primary_source_record_id)
        assert source.current_state_version == event.published_source_version
        assert len(event.evidence_digest) == 64
        eligible = await ctx.intents.policy.evaluate_current(db, event)
        pending = list(
            await db.scalars(
                select(m.InvestigationIntent).where(m.InvestigationIntent.status == "pending")
            )
        )
        assert len(pending) == int(eligible.eligible), eligible
        if pending:
            assert pending[0].admission_fingerprint == eligible.fingerprint
        assert not await db.scalar(select(m.Action))
        return event, eligible, pending


@pytest.mark.parametrize("first,second", [("low", "high"), ("high", "low"), ("high", "high")])
async def test_promotion_switches_all_consumers(desk, first, second):
    item = desk.item
    item.normalized["severity"] = item.level = second
    ref = item.reference.model_copy(
        update={
            "source_kind": SourceObjectKind.ALERT,
            "source_object_id": "alert-1",
            "source_object_type": "access_alert",
        }
    )
    await poll(
        desk,
        sdk.SourceAlert(
            reference=ref,
            raw_payload={"account": "acct"},
            normalized=dict(item.normalized, severity=first),
        ),
    )
    before, _, _ = await published(desk)
    item.related_alert_refs = [ref]
    await poll(desk, item)
    event, decision, _ = await published(desk)
    assert event.event_id == before.event_id
    assert (
        event.severity == second and event.investigation_version == before.investigation_version + 1
    )
    assert event.creation_source_ref == before.creation_source_ref
    assert (
        event.disposition_source_ref["source_object_id"]
        == current_reference(event)["source_object_id"]
        == "case-1"
    )
    assert decision.eligible == (second == "high")
    assert (await desk.events.get_evidence_query_scope(event.event_id)).source_object_id == "case-1"
    actor = Principal(subject="analyst1", roles=["analyst"], tenant_id="lab")
    assert "disable_account" in [
        op["operation_code"] for op in capability(event, actor, desk.settings).response_operations
    ]
    answer = await ActionDraftService(desk.db, ApprovalEngine(desk.db)).create_draft(
        event_id=event.event_id,
        device_id="lab-main",
        operation_code="disable_account",
        target_type="account",
        target="acct",
        parameters={},
        principal=actor,
        reason="review",
        request_id="request-acct",
        preview_only=True,
    )
    assert answer["preview"]
    await poll(desk, item)
    replay, _, _ = await published(desk)
    assert replay.investigation_version == event.investigation_version


async def test_incident_revision_watermark_and_explicit_classification(desk):
    item = desk.item
    item.normalized["severity"] = item.level = "low"
    await poll(desk, item)
    first, decision, _ = await published(desk)
    assert not decision.eligible and first.severity == "low"
    item.reference.source_updated_at += timedelta(seconds=1)
    item.reference.source_concurrency_token = "v2"
    item.normalized["severity"] = item.level = "high"
    item.title = "Revised"
    await poll(desk, item)
    second, decision, pending = await published(desk)
    assert decision.eligible and second.title == "Revised"
    assert (
        second.severity == "high"
        and second.investigation_version == first.investigation_version + 1
    )
    assert second.creation_source_ref == first.creation_source_ref
    item.reference.source_updated_at += timedelta(seconds=1)
    item.reference.source_concurrency_token = "v3"
    await poll(desk, item)
    third, _, again = await published(desk)
    assert third.published_source_version == 3
    assert third.investigation_version == second.investigation_version
    assert again[0].intent_id == pending[0].intent_id and again[0].revision == pending[0].revision
    item.reference.source_updated_at -= timedelta(seconds=1)
    item.reference.source_concurrency_token = "v2"
    item.normalized["severity"] = item.level = "low"
    await poll(desk, item)
    unchanged, _, _ = await published(desk)
    assert unchanged.severity == "high" and unchanged.published_source_version == 3
    await desk.events.update_classification(
        second.event_id,
        event_type=EventType.OTHER,
        reason="operator confirmed",
        operator="reviewer",
    )
    item.reference.source_updated_at += timedelta(seconds=2)
    item.reference.source_concurrency_token = "v4"
    await poll(desk, item)
    latest, decision, _ = await published(desk)
    assert not decision.eligible and latest.event_type == "other" and latest.severity == "low"
    assert latest.investigation_version == second.investigation_version + 2


def log_for(ctx):
    ref = ctx.item.reference.model_copy(
        update={
            "source_kind": SourceObjectKind.LOG,
            "source_object_id": "log-x",
            "source_object_type": "log",
            "parent_source_object_id": "case-1",
        }
    )
    return sdk.SourceLog(
        reference=ref, normalized={"account": "alice"}, raw_payload={"account": "alice"}
    )


@pytest.mark.parametrize("log_first", [True, False])
async def test_log_correction_and_withdrawal_rebuilds_evidence(desk, log_first):
    log = log_for(desk)
    if log_first:
        await poll(desk, log)
    await poll(desk, desk.item)
    if not log_first:
        original = await _pending(desk)
        await poll(desk, log)
    first, _, active = await published(desk)
    assert [a["username"] for a in first.entities["accounts"]] == ["alice"]
    if not log_first:
        assert active[0].admission_fingerprint != original.admission_fingerprint
    for version, fields in enumerate(
        (
            {"account": "bob"},
            {"account": "bob", "identity_conflict": True},
            {"withdrawn": True},
        ),
        2,
    ):
        log.reference.source_updated_at += timedelta(seconds=1)
        log.reference.source_concurrency_token = f"v{version}"
        log.normalized = fields
        if version == 4:
            log.reference.parent_source_object_id = None
        await poll(desk, log)
        current, decision, _ = await published(desk)
        assert current.investigation_version == first.investigation_version + version - 1
        if version != 4:
            assert [a["username"] for a in current.entities["accounts"]] == ["bob"]
        else:
            assert not current.entities
        assert decision.eligible == (version != 3)
        assert bool(current_reference(current)) == (version != 3)
    await poll(desk, log)
    same, _, _ = await published(desk)
    assert same.investigation_version == current.investigation_version


@pytest.mark.parametrize("race", [False, True])
async def test_double_promotion_never_replaces_claimed_alert(simulated, race):
    alert = _mock_item("orphan", alert=True)
    result = await simulated.events.ingest_source_object(alert)
    parents = [_mock_item(f"parent-{i}", severity=Severity.HIGH) for i in range(2)]
    for item in parents:
        item.related_alert_refs = [alert.reference]
    if race:
        results = await asyncio.gather(
            *(simulated.events.ingest_source_object(item) for item in parents)
        )
    else:
        results = [await simulated.events.ingest_source_object(item) for item in parents]
    assert sum(r.promoted for r in results) == 1
    assert len({r.event_id for r in results}) == 2
    winner = next(r for r in results if r.promoted)
    async with simulated.db() as db:
        event = await db.get(m.SecurityEvent, result.event_id)
        assert winner.event_id == event.event_id
        assert winner.source_record_id == event.current_primary_source_record_id
        assert event.investigation_version == 2
        links = (
            await db.scalars(
                select(m.SourceEventLink).where(m.SourceEventLink.event_id == result.event_id)
            )
        ).all()
        assert sorted(link.role for link in links) == ["primary", "related"]
        conflict = (
            await db.scalars(
                select(m.DataQualityError).where(
                    m.DataQualityError.error_category == "primary_source_conflict"
                )
            )
        ).one()
        assert conflict.event_id == event.event_id and conflict.detail["status"] == "pending_review"


async def test_late_same_id_parent_removes_cross_connector_guess(simulated):
    first = _mock_item("same")
    one = await simulated.events.ingest_source_object(first)
    ingester = SourceIngester(simulated.events, simulated.db, source_mode="mock_xdr")
    log = sdk.SourceLog(
        reference=first.reference.model_copy(
            update={
                "connector_id": "extra-logs",
                "parent_source_object_id": "same",
                "source_kind": SourceObjectKind.LOG,
                "source_object_type": "log",
                "source_object_id": "child",
            }
        ),
        normalized={"account": "alice"},
    )
    await ingester._persist_supporting_object(log, source_type="mock_xdr")
    async with simulated.db() as db:
        attached = await db.get(m.SecurityEvent, one.event_id)
        assert [a["username"] for a in attached.entities["accounts"]] == ["alice"]
    second = _mock_item("same")
    second.reference.connector_id = "another"
    two = await simulated.events.ingest_source_object(second)
    assert two.event_id != one.event_id
    async with simulated.db() as db:
        detached = await db.get(m.SecurityEvent, one.event_id)
        assert not detached.entities
        assert detached.investigation_version == attached.investigation_version + 1
        assert not (await db.get(m.SecurityEvent, two.event_id)).entities
        assert await db.scalar(
            select(m.DataQualityError).where(
                m.DataQualityError.error_category == "supporting_parent_conflict"
            )
        )
    log.reference.connector_id = "another"
    await ingester._persist_supporting_object(log, source_type="mock_xdr")
    async with simulated.db() as db:
        assert not (await db.get(m.SecurityEvent, one.event_id)).entities
        same = await db.get(m.SecurityEvent, two.event_id)
        assert [a["username"] for a in same.entities["accounts"]] == ["alice"]


async def test_concurrent_log_publications_survive_restart(simulated):
    parent = _mock_item("case-a")
    started = await simulated.events.ingest_source_object(parent)
    ingester = SourceIngester(simulated.events, simulated.db, source_mode="mock_xdr")

    async def ingest(name):
        log = sdk.SourceLog(
            reference=parent.reference.model_copy(
                update={
                    "parent_source_object_id": "case-a",
                    "source_kind": SourceObjectKind.LOG,
                    "source_object_type": "log",
                    "source_object_id": name,
                }
            ),
            normalized={"account": name},
        )
        await ingester._persist_supporting_object(log, source_type="mock_xdr")

    await asyncio.gather(ingest("alice"), ingest("bob"))
    event, decision, pending = await published(simulated)
    assert decision.eligible and len(pending) == 1 and event.event_id == started.event_id
    assert event.investigation_version == 3
    assert {a["username"] for a in event.entities["accounts"]} == {"alice", "bob"}
    async with simulated.db() as db:
        latest = (
            await db.scalars(
                select(m.EventContextJournal)
                .where(
                    m.EventContextJournal.event_id == event.event_id,
                    m.EventContextJournal.field_name == "event",
                )
                .order_by(m.EventContextJournal.version.desc())
            )
        ).first()
        assert latest.version == 3
        assert latest.value["severity"] == event.severity
        assert not await simulated.events.republish_in_session(db, event, preview=True)
