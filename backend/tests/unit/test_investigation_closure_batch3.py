"""第三批：重复调查合并、只读研判消费和迟到证据复核。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from fastapi import FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from app.api.v1 import incidents
from app.core.auth import ROLE_ANALYST, Principal, get_principal
from app.db import models as orm
from app.services.investigation_group import refresh_groups, split_group
from app.services.readonly_review import (
    consume_readonly_reviews,
    evaluate_readonly,
    plan_readonly_review,
    recheck_late_evidence,
    source_readiness,
)
from tests.unit.test_p1_4_incidents import incident_db as _incident_db
from tests.unit.test_readonly_review_batch4 import _event

incident_db = _incident_db

TENANT = "ohos"
BOOT = "11111111-2222-3333-4444-555555555555"
OTHER_BOOT = "77777777-2222-3333-4444-555555555555"
BATCH = "1735000000000:" + ("ab" * 32)
OTHER_BATCH = "1735000001000:" + ("cd" * 32)
START = datetime(2026, 12, 24, 7, 43, 48, tzinfo=UTC)
analyst = Principal(subject="analyst", tenant_id=TENANT, roles=[ROLE_ANALYST])


def _connector(device: str) -> orm.SourceConnector:
    return orm.SourceConnector(
        connector_id=device, source_product="ohos_edr_probe", display_name=device
    )


def _source(
    record_id: str,
    object_id: str,
    device: str,
    *,
    boot: str = BOOT,
    payload: dict | None = None,
    event_name: str = "FILE_CLOSE_WRITE",
    withdrawn: bool = False,
) -> orm.SourceObject:
    body = payload or {}
    return orm.SourceObject(
        source_record_id=record_id,
        source_product="ohos_edr_probe",
        source_tenant_id=TENANT,
        connector_id=device,
        source_kind="alert",
        source_object_id=object_id,
        current_state_version=1,
        normalized={"withdrawn": withdrawn, "boot_id": boot},
        raw_payload={
            "bootId": boot,
            "deviceId": device,
            "eventId": object_id,
            "source": {"eventName": event_name, "layer": "RANSOMWARE_RULE" if event_name == "RANSOMWARE_ACTIVITY" else "KERNEL_INOTIFY"},
            "payload": body,
        },
        source_updated_at=START,
    )


def _alert_event(
    event_id: str,
    device: str,
    severity: str,
    rule: str,
    *,
    boot: str = BOOT,
    batch: str = BATCH,
    source_id: str,
    occurred: datetime | None = None,
    objects: list[str] | None = None,
):
    when = occurred or START
    return orm.SecurityEvent(
        event_id=event_id,
        event_type="A2_FILE",
        title=f"RANSOMWARE_ACTIVITY ({rule})",
        status="new",
        severity=severity,
        occurred_at=when,
        created_at=when,
        current_primary_source_record_id=source_id,
        creation_source_ref={
            "source_product": "ohos_edr_probe",
            "source_tenant_id": TENANT,
            "connector_id": device,
            "source_kind": "alert",
            "source_object_id": event_id,
        },
        raw_alert_snapshot={
            "normalized": {
                "severity": severity,
                "ioc_rule_id": rule,
                "rule_id": rule,
                "source_event_name": "RANSOMWARE_ACTIVITY",
                "source_layer": "RANSOMWARE_RULE",
                "boot_id": boot,
                "ransomware_batch": batch,
                "object_ids": objects or [],
                "probe_policy_evidence": {
                    "reason": "aggregate_without_attribution",
                    "complete": False,
                },
            }
        },
    )


async def _seed_stage(
    db,
    *,
    event_id: str,
    device: str,
    severity: str,
    rule: str,
    objects: list[str],
    refs: list[str],
    boot: str = BOOT,
    batch: str = BATCH,
    occurred: datetime | None = None,
    with_refs: bool = True,
):
    source_id = f"src-{event_id}"
    db.add(
        _source(
            source_id,
            event_id,
            device,
            boot=boot,
            event_name="RANSOMWARE_ACTIVITY",
            payload={"representativeIds": refs, "directory": f"/data/local/tmp/{device}"},
        )
    )
    if with_refs:
        for index, (ref, object_id) in enumerate(zip(refs, objects, strict=True)):
            db.add(
                _source(
                    f"src-{ref}",
                    ref,
                    device,
                    boot=boot,
                    payload={"fileObjectId": object_id, "filePath": f"/data/local/tmp/{device}/{index}"},
                )
            )
    db.add(
        _alert_event(
            event_id,
            device,
            severity,
            rule,
            boot=boot,
            batch=batch,
            source_id=source_id,
            occurred=occurred,
            objects=objects,
        )
    )
    await db.flush()
    db.add(
        orm.SourceEventLink(
            source_record_id=source_id,
            event_id=event_id,
            role="primary",
            promotion_status="promoted",
        )
    )


async def _list(incident_db, monkeypatch, **params):
    app = FastAPI()
    app.include_router(incidents.router, prefix="/api/v1")
    app.dependency_overrides[get_principal] = lambda: analyst
    app.dependency_overrides[incidents._get_session_factory] = lambda: incident_db
    monkeypatch.setattr(incidents, "probe_access_policy", lambda: None)
    monkeypatch.setattr(incidents, "_scope", lambda _principal: None)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/api/v1/incidents", params={"priority": True, **params})
    assert response.status_code == 200, response.text
    return response.json()


@pytest.mark.asyncio
async def test_cross_bucket_and_same_bucket_share_one_primary_task(incident_db, monkeypatch):
    async with incident_db() as db, db.begin():
        db.add_all([_connector("board-a"), _connector("board-b")])
        await _seed_stage(
            db,
            event_id="high-cross",
            device="board-a",
            severity="high",
            rule="ransomware_bulk_rename",
            objects=["obj-a1", "obj-a2"],
            refs=["ref-a1", "ref-a2"],
            occurred=START,
        )
        await _seed_stage(
            db,
            event_id="crit-cross",
            device="board-a",
            severity="critical",
            rule="ransomware_combined",
            objects=["obj-a2", "obj-a3"],
            refs=["ref-a2b", "ref-a3"],
            occurred=START + timedelta(seconds=2),
        )
        await _seed_stage(
            db,
            event_id="high-same",
            device="board-b",
            severity="high",
            rule="ransomware_high_entropy_writes",
            objects=["obj-b1", "obj-b2"],
            refs=["ref-b1", "ref-b2"],
            batch=OTHER_BATCH,
            occurred=START + timedelta(seconds=40),
        )
        await _seed_stage(
            db,
            event_id="crit-same",
            device="board-b",
            severity="critical",
            rule="ransomware_combined",
            objects=["obj-b2", "obj-b3"],
            refs=["ref-b2b", "ref-b3"],
            batch=OTHER_BATCH,
            occurred=START + timedelta(seconds=42),
        )
    page = await _list(incident_db, monkeypatch)
    assert page["alert_total"] == 2
    primaries = {row["event_id"]: row for row in page["alerts"]}
    assert set(primaries) == {"crit-cross", "crit-same"}
    for row in page["alerts"]:
        assert row["stage_count"] == 2
        assert {stage["severity"] for stage in row["stages"]} == {"high", "critical"}
    filtered = await _list(incident_db, monkeypatch, event_id="high-cross")
    assert filtered["alert_total"] == 1
    assert filtered["alerts"][0]["event_id"] == "crit-cross"


@pytest.mark.asyncio
async def test_cross_device_different_objects_and_time_only_do_not_merge(incident_db, monkeypatch):
    async with incident_db() as db, db.begin():
        db.add_all([_connector("board-a"), _connector("board-b")])
        await _seed_stage(
            db,
            event_id="a-high",
            device="board-a",
            severity="high",
            rule="ransomware_bulk_rename",
            objects=["shared-looking"],
            refs=["a-ref"],
        )
        await _seed_stage(
            db,
            event_id="b-crit",
            device="board-b",
            severity="critical",
            rule="ransomware_combined",
            objects=["shared-looking"],
            refs=["b-ref"],
        )
        await _seed_stage(
            db,
            event_id="a-other-object",
            device="board-a",
            severity="critical",
            rule="ransomware_combined",
            objects=["other-object"],
            refs=["a-other"],
            occurred=START + timedelta(seconds=1),
        )
        await _seed_stage(
            db,
            event_id="a-time-only",
            device="board-a",
            severity="high",
            rule="ransomware_bulk_rename",
            objects=["time-object"],
            refs=["a-time"],
            batch=OTHER_BATCH,
            occurred=START + timedelta(seconds=1),
        )
        await _seed_stage(
            db,
            event_id="a-other-boot",
            device="board-a",
            severity="critical",
            rule="ransomware_combined",
            objects=["shared-looking"],
            refs=["a-boot"],
            boot=OTHER_BOOT,
        )
    page = await _list(incident_db, monkeypatch)
    assert page["alert_total"] == 5
    assert {row["event_id"] for row in page["alerts"]} == {
        "a-high",
        "b-crit",
        "a-other-object",
        "a-time-only",
        "a-other-boot",
    }
    assert all(row["stage_count"] == 1 for row in page["alerts"])


@pytest.mark.asyncio
async def test_split_and_withdrawn_objects_recompute_the_obligation(incident_db, monkeypatch):
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        await _seed_stage(
            db,
            event_id="high-split",
            device="board-a",
            severity="high",
            rule="ransomware_bulk_rename",
            objects=["obj-1", "obj-2"],
            refs=["ref-1", "ref-2"],
        )
        await _seed_stage(
            db,
            event_id="crit-split",
            device="board-a",
            severity="critical",
            rule="ransomware_combined",
            objects=["obj-2", "obj-3"],
            refs=["ref-2b", "ref-3"],
            occurred=START + timedelta(seconds=2),
        )
        await refresh_groups(db, TENANT, "board-a")
        group = await split_group(db, TENANT, "crit-split")
        assert group is not None and group.split is True
    split_page = await _list(incident_db, monkeypatch)
    assert split_page["alert_total"] == 2

    async with incident_db() as db, db.begin():
        for record_id in ("src-ref-2", "src-ref-2b"):
            row = await db.get(orm.SourceObject, record_id)
            row.normalized = {**(row.normalized or {}), "withdrawn": True}
        await refresh_groups(db, TENANT, "board-a")
        remaining = list(await db.scalars(select(orm.ProbeInvestigationGroup)))
        assert remaining == []
    withdrawn = await _list(incident_db, monkeypatch)
    assert withdrawn["alert_total"] == 2


@pytest.mark.asyncio
async def test_missing_ready_flag_waits_for_real_sources(incident_db):
    event = _event("crit-wait", "board-a", "critical", "aggregate_without_attribution")
    event.raw_alert_snapshot["normalized"].pop("representative_sources_ready")
    event.occurred_at = datetime.now(UTC)
    event.created_at = event.occurred_at
    event.current_primary_source_record_id = "src-crit-wait"
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        db.add(
            _source(
                "src-crit-wait",
                "crit-wait",
                "board-a",
                event_name="RANSOMWARE_ACTIVITY",
                payload={"representativeIds": ["late-1", "late-2"]},
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id=event.event_id,
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                occurred_at=event.occurred_at,
                creation_source_ref=event.creation_source_ref,
                current_primary_source_record_id="src-crit-wait",
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        stored = await db.get(orm.SecurityEvent, event.event_id)
        readiness = await source_readiness(db, stored)
        assert readiness.expected == 2 and readiness.arrived == 0 and readiness.ready is False
        planned = await plan_readonly_review(db, stored, now=event.occurred_at)
        assert planned is not None and planned.status == "waiting_evidence"
        consumed = await consume_readonly_reviews(db, now=event.occurred_at)
        assert consumed["completed"] == 0
        assert await db.scalar(select(func.count()).select_from(orm.Action)) == 0
        stored.status = "new"
        assert stored.closed_at is None


@pytest.mark.asyncio
async def test_alert_first_then_late_sources_wake_and_consume(incident_db):
    event = _event("crit-late", "board-a", "critical", "aggregate_without_attribution")
    event.raw_alert_snapshot["normalized"].pop("representative_sources_ready", None)
    event.occurred_at = datetime.now(UTC)
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        db.add(
            _source(
                "src-crit-late",
                "crit-late",
                "board-a",
                event_name="RANSOMWARE_ACTIVITY",
                payload={"representativeIds": ["late-a", "late-b"]},
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id="crit-late",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                occurred_at=event.occurred_at,
                creation_source_ref={
                    **event.creation_source_ref,
                    "source_kind": "alert",
                    "source_object_id": "crit-late",
                },
                current_primary_source_record_id="src-crit-late",
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        await db.flush()
        db.add(
            orm.SourceEventLink(
                source_record_id="src-crit-late",
                event_id="crit-late",
                role="primary",
                promotion_status="promoted",
            )
        )
        stored = await db.get(orm.SecurityEvent, "crit-late")
        planned = await plan_readonly_review(db, stored, now=event.occurred_at)
        assert planned.status == "waiting_evidence"
    async with incident_db() as db, db.begin():
        first = _source("src-late-a", "late-a", "board-a", payload={"fileObjectId": "obj-a"})
        db.add(first)
        await recheck_late_evidence(db, first, now=event.occurred_at)
        current = await db.scalar(
            select(orm.ProbeReadonlyReview)
            .where(orm.ProbeReadonlyReview.event_id == "crit-late")
            .order_by(orm.ProbeReadonlyReview.version.desc())
        )
        assert current.status == "waiting_evidence"
        second = _source("src-late-b", "late-b", "board-a", payload={"fileObjectId": "obj-b"})
        db.add(second)
        result = await recheck_late_evidence(db, second, now=event.occurred_at)
        assert result["completed"] == 1
        done = await db.scalar(
            select(orm.ProbeReadonlyReview)
            .where(orm.ProbeReadonlyReview.event_id == "crit-late")
            .order_by(orm.ProbeReadonlyReview.version.desc())
        )
        assert done.status == "adopted"
        assert done.attempt_count >= 1
        assert done.assessment["automatic_action_allowed"] is False
        again = await consume_readonly_reviews(db, now=event.occurred_at)
        assert again["completed"] == 0
        event_row = await db.get(orm.SecurityEvent, "crit-late")
        assert event_row.status == "new" and event_row.closed_at is None
        assert await db.scalar(select(func.count()).select_from(orm.Action)) == 0


@pytest.mark.asyncio
async def test_sources_first_restart_duplicate_and_withdrawn_orders(incident_db):
    event = _event("crit-order", "board-a", "critical", "aggregate_without_attribution")
    event.raw_alert_snapshot["normalized"].pop("representative_sources_ready", None)
    event.occurred_at = datetime.now(UTC)
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        db.add(_source("src-early-a", "early-a", "board-a", payload={"fileObjectId": "obj-a"}))
        db.add(_source("src-early-b", "early-b", "board-a", payload={"fileObjectId": "obj-b"}))
        db.add(
            _source(
                "src-crit-order",
                "crit-order",
                "board-a",
                event_name="RANSOMWARE_ACTIVITY",
                payload={"representativeIds": ["early-a", "early-b"]},
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id="crit-order",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                occurred_at=event.occurred_at,
                creation_source_ref={
                    **event.creation_source_ref,
                    "source_kind": "alert",
                    "source_object_id": "crit-order",
                },
                current_primary_source_record_id="src-crit-order",
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        stored = await db.get(orm.SecurityEvent, "crit-order")
        planned = await plan_readonly_review(db, stored, now=event.occurred_at)
        assert planned.status == "pending_review"
        first = await consume_readonly_reviews(db, now=event.occurred_at, owner="worker-1")
        assert first["completed"] == 1
        restarted = await consume_readonly_reviews(db, now=event.occurred_at, owner="worker-2")
        assert restarted["completed"] == 0
        duplicate = _source("src-early-a", "early-a", "board-a", payload={"fileObjectId": "obj-a"})
        replay = await recheck_late_evidence(db, duplicate, now=event.occurred_at)
        assert replay["completed"] == 0
        withdrawn = await db.get(orm.SourceObject, "src-early-b")
        withdrawn.normalized = {**(withdrawn.normalized or {}), "withdrawn": True}
        after = await recheck_late_evidence(db, withdrawn, now=event.occurred_at)
        latest = await db.scalar(
            select(orm.ProbeReadonlyReview)
            .where(orm.ProbeReadonlyReview.event_id == "crit-order")
            .order_by(orm.ProbeReadonlyReview.version.desc())
        )
        assert latest.version >= 2
        assert latest.status in {"waiting_evidence", "human_todo"}
        assert after["completed"] == 0
        row = await db.get(orm.SecurityEvent, "crit-order")
        assert row.closed_at is None
        assert await db.scalar(select(func.count()).select_from(orm.Action)) == 0


@pytest.mark.asyncio
async def test_timeout_and_disabled_review_require_human(incident_db, monkeypatch):
    event = _event(
        "crit-timeout",
        "board-a",
        "critical",
        "aggregate_without_attribution",
        occurred=datetime.now(UTC) - timedelta(seconds=40),
    )
    event.raw_alert_snapshot["normalized"].pop("representative_sources_ready", None)
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        db.add(
            _source(
                "src-crit-timeout",
                "crit-timeout",
                "board-a",
                event_name="RANSOMWARE_ACTIVITY",
                payload={"representativeIds": ["missing-ref"]},
            )
        )
        db.add(
            orm.SecurityEvent(
                event_id="crit-timeout",
                event_type="A2_FILE",
                title="combined",
                severity="critical",
                occurred_at=event.occurred_at,
                creation_source_ref=event.creation_source_ref,
                current_primary_source_record_id="src-crit-timeout",
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        stored = await db.get(orm.SecurityEvent, "crit-timeout")
        planned = await plan_readonly_review(db, stored)
        assert planned.status == "human_todo"
        consumed = await consume_readonly_reviews(db)
        assert consumed["completed"] == 0
        current = await db.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.event_id == "crit-timeout"
            )
        )
        assert current.status == "human_todo"

    ready = _event("crit-off", "board-a", "critical", "aggregate_without_attribution")
    monkeypatch.setattr("app.services.readonly_review.review_enabled", lambda settings=None: False)
    decision = evaluate_readonly(ready, enabled=False)
    assert decision.status == "manual_required"
    assert decision.reason == "readonly_disabled"


@pytest.mark.asyncio
async def test_readonly_api_exposes_status_label(incident_db, monkeypatch):
    from app.api.v1 import probe_reviews as api

    event = _event("crit-a", "board-a", "critical", "aggregate_without_attribution")
    async with incident_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id=event.event_id,
                event_type="A2_FILE",
                title="combined",
                creation_source_ref=event.creation_source_ref,
                severity="critical",
                raw_alert_snapshot=event.raw_alert_snapshot,
            )
        )
        stored = await db.get(orm.SecurityEvent, event.event_id)
        await plan_readonly_review(db, stored)
    monkeypatch.setattr(api, "get_session_factory", lambda: incident_db)

    async def fake_current(*_args, **_kwargs):
        return {"can_review": True}

    monkeypatch.setattr(api, "_current", fake_current)
    payload = await api.read_readonly_reviews(event.event_id, analyst)
    assert payload["items"][0]["status"] == "pending_review"
    assert payload["items"][0]["status_label"] == "待只读研判"
    assert payload["items"][0]["automatic_action_allowed"] is False
