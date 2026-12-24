"""第四批：只读复核路径、六条历史告警回放和去重版本。"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import func, select

from app.core.config import Settings
from app.db import models as orm
from app.services.auto_investigate_policy import AutoInvestigatePolicyService
from app.services.readonly_review import (
    evaluate_readonly,
    plan_readonly_review,
    publish_readonly_result,
    replay_six,
)
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db


def _event(
    event_id: str,
    device: str,
    severity: str,
    reason: str,
    *,
    rule: str = "ransomware_combined",
    ready: bool = True,
    occurred: datetime | None = None,
):
    return SimpleNamespace(
        event_id=event_id,
        status="new",
        severity=severity,
        event_type="a2_file",
        source_type="ohos_probe",
        occurred_at=occurred or datetime(2026, 12, 23, 12, 32, tzinfo=UTC),
        created_at=occurred or datetime(2026, 12, 23, 12, 32, tzinfo=UTC),
        creation_source_ref={
            "source_product": "ohos_edr_probe",
            "source_tenant_id": "ohos",
            "connector_id": device,
        },
        raw_alert_snapshot={
            "normalized": {
                "severity": severity,
                "event_type": "a2_file",
                "ioc_rule_id": rule,
                "source_event_name": "RANSOMWARE_ACTIVITY",
                "source_layer": "RANSOMWARE_RULE",
                "representative_sources_ready": ready,
                "verified_object_count": 3 if severity == "critical" else 0,
                "object_ids": [f"{device}-obj"],
                "gaps": ["writer_unknown"] if severity == "critical" else [],
                "probe_policy_evidence": {
                    "reason": reason,
                    "complete": reason == "canary_observed",
                },
            }
        },
    )


def _six():
    return [
        _event("crit-a", "board-a", "critical", "aggregate_without_attribution"),
        _event("crit-b", "board-b", "critical", "aggregate_without_attribution"),
        _event("med-a1", "board-a", "medium", "aggregate_without_attribution"),
        _event(
            "med-a2",
            "board-a",
            "medium",
            "aggregate_without_attribution",
            rule="ransomware_bulk_rename",
        ),
        _event("med-b1", "board-b", "medium", "aggregate_without_attribution"),
        _event(
            "med-b2",
            "board-b",
            "medium",
            "encoded_argument_only",
            rule="builtin.exec.encoded_argument",
        ),
    ]


def test_old_policy_still_admits_zero_of_six_and_new_path_plans_two_readonly_reviews():
    events = _six()
    policy = AutoInvestigatePolicyService(
        Settings(auto_investigate_enabled=True, auto_investigate_min_severity="medium")
    )
    replay = replay_six(events, old_policy=policy, new_enabled=True)
    assert replay["old_eligible"] == 0
    assert len(replay["readonly_plans"]) == 2
    devices = {item.snapshot["device_id"] for item in replay["readonly_plans"]}
    assert devices == {"board-a", "board-b"}
    assert len(replay["clues"]) == 4
    assert replay["actions"] == 0
    strong = AutoInvestigatePolicyService(
        Settings(auto_investigate_enabled=True, auto_investigate_min_severity="medium")
    ).evaluate(
        _event("canary", "board-a", "critical", "canary_observed"),
        link_role="primary",
        source_product="ohos_edr_probe",
    )
    assert strong.eligible is True
    canary = evaluate_readonly(_event("canary", "board-a", "critical", "canary_observed"))
    assert canary.eligible is False


def test_incomplete_sources_wait_then_keep_human_todo():
    pending = _event(
        "late",
        "board-a",
        "critical",
        "aggregate_without_attribution",
        ready=False,
        occurred=datetime.now(UTC),
    )
    waiting = evaluate_readonly(pending, now=datetime.now(UTC))
    assert waiting.status == "waiting_evidence"
    stale = evaluate_readonly(pending, now=datetime.now(UTC) + timedelta(seconds=31))
    assert stale.status == "human_todo"
    missing = _event(
        "missing",
        "board-a",
        "critical",
        "aggregate_without_attribution",
        occurred=datetime.now(UTC),
    )
    missing.raw_alert_snapshot["normalized"].pop("representative_sources_ready")
    absent = evaluate_readonly(missing, now=datetime.now(UTC))
    assert absent.status == "waiting_evidence"
    assert absent.eligible is False


@pytest.mark.asyncio
async def test_same_purpose_dedups_and_late_result_cannot_overwrite(incident_db):
    event = _event("crit-a", "board-a", "critical", "aggregate_without_attribution")
    async with incident_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id=event.event_id,
                event_type="A2_FILE",
                title="combined",
                creation_source_ref=event.creation_source_ref,
                severity="critical",
            )
        )
    async with incident_db() as db, db.begin():
        first = await plan_readonly_review(db, event)
        again = await plan_readonly_review(db, event)
        assert first is not None and again is not None
        assert first.review_id == again.review_id
        changed = _event("crit-a", "board-a", "critical", "aggregate_without_attribution")
        changed.raw_alert_snapshot["normalized"]["verified_object_count"] = 4
        second = await plan_readonly_review(db, changed)
        assert second is not None and second.version == 2
        late = await publish_readonly_result(
            db, first.review_id, version=1, assessment={"valid": True, "conclusion": "suspicious"}
        )
        assert late is None
        current = await publish_readonly_result(
            db,
            second.review_id,
            version=2,
            assessment={"valid": True, "conclusion": "insufficient"},
        )
        assert current is not None and current.status == "adopted"
        assert await db.scalar(select(func.count()).select_from(orm.Action)) == 0
        assert await db.scalar(select(func.count()).select_from(orm.ProbeReadonlyReview)) == 2


@pytest.mark.asyncio
async def test_manual_and_auto_share_one_logical_review(incident_db):
    event = _event("crit-b", "board-b", "critical", "aggregate_without_attribution")
    async with incident_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id=event.event_id,
                event_type="A2_FILE",
                title="combined",
                creation_source_ref=event.creation_source_ref,
                severity="critical",
            )
        )
    async with incident_db() as db, db.begin():
        auto = await plan_readonly_review(db, event)
        manual = await plan_readonly_review(db, event)
        assert auto is not None and manual is not None
        assert auto.review_id == manual.review_id
        background = _event("crit-b", "board-b", "critical", "aggregate_without_attribution")
        background.raw_alert_snapshot["normalized"]["display_order"] = 9
        same = await plan_readonly_review(db, background)
        assert same is not None and same.review_id == auto.review_id
        assert await db.scalar(select(func.count()).select_from(orm.ProbeReadonlyReview)) == 1


@pytest.mark.asyncio
async def test_readonly_review_status_is_queryable(incident_db, monkeypatch):
    from app.api.v1 import probe_reviews as api
    from app.core.auth import Principal

    event = _event("crit-a", "board-a", "critical", "aggregate_without_attribution")
    actor = Principal(subject="analyst", tenant_id="ohos", roles=["analyst"])
    async with incident_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id=event.event_id,
                event_type="A2_FILE",
                title="combined",
                creation_source_ref=event.creation_source_ref,
                severity="critical",
            )
        )
        await plan_readonly_review(db, event)
    monkeypatch.setattr(api, "get_session_factory", lambda: incident_db)

    async def fake_current(*_args, **_kwargs):
        return {"can_review": True}

    monkeypatch.setattr(api, "_current", fake_current)
    payload = await api.read_readonly_reviews(event.event_id, actor)
    assert payload["items"][0]["status"] == "pending_review"
    assert payload["items"][0]["automatic_action_allowed"] is False
