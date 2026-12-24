"""第二批工作台筛选与调查能力契约。"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import select

from app.core.auth import Principal
from app.db import models
from app.services.investigation_capability import investigation_capability
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db


def test_readonly_approver_cannot_analyze_or_propose():
    settings = SimpleNamespace(
        orchestration_mode="graph", llm_mode="mock", task_mode="celery"
    )
    event = SimpleNamespace(
        event_id="evt-1",
        status="new",
        creation_source_ref=SimpleNamespace(connector_id="board-a"),
        investigation_version=3,
    )
    cap = investigation_capability(
        principal=Principal(subject="viewer", roles=["approver"], tenant_id="ohos"),
        event=event,
        settings=settings,
        policy=None,
        evidence_version=3,
    )
    assert cap["can_analyze"] is False
    assert cap["can_propose_response"] is False
    assert cap["can_review_evidence"] is True
    assert cap["evidence_version"] == 3
    assert "调查角色" in "".join(cap["disabled_reasons"])


def test_analyst_can_analyze_and_propose_when_full_loop_enabled():
    settings = SimpleNamespace(
        orchestration_mode="graph", llm_mode="mock", task_mode="celery"
    )
    event = SimpleNamespace(
        event_id="evt-1",
        status="new",
        creation_source_ref={"connector_id": "board-a"},
    )
    cap = investigation_capability(
        principal=Principal(subject="analyst", roles=["analyst"], tenant_id="ohos"),
        event=event,
        settings=settings,
        policy=None,
        evidence_version=2,
    )
    assert cap["can_analyze"] is True
    assert cap["can_propose_response"] is True
    assert cap["analysis_mode"] == "full_loop"
    assert cap["model_state"] == "mock"


def test_closed_event_cannot_start_investigation():
    settings = SimpleNamespace(
        orchestration_mode="graph", llm_mode="mock", task_mode="celery"
    )
    event = SimpleNamespace(
        event_id="evt-1",
        status="closed",
        creation_source_ref=SimpleNamespace(connector_id="board-a"),
    )
    cap = investigation_capability(
        principal=Principal(subject="analyst", roles=["analyst"], tenant_id="ohos"),
        event=event,
        settings=settings,
        policy=None,
    )
    assert cap["can_analyze"] is False
    assert "已结束" in "".join(cap["disabled_reasons"])


def test_analysis_only_keeps_analyze_and_blocks_response():
    settings = SimpleNamespace(
        orchestration_mode="analysis_only", llm_mode="mock", task_mode="celery"
    )
    event = SimpleNamespace(
        event_id="evt-1",
        status="new",
        creation_source_ref=SimpleNamespace(connector_id="board-a"),
    )
    cap = investigation_capability(
        principal=Principal(subject="analyst", roles=["analyst"], tenant_id="ohos"),
        event=event,
        settings=settings,
        policy=None,
    )
    assert cap["can_analyze"] is True
    assert cap["can_propose_response"] is False
    assert cap["analysis_mode"] == "analysis_only"


def _case(
    index: int, device: str, directory: str, level: str = "low"
) -> models.ProbeFileActivityCase:
    now = datetime(2026, 12, 24, tzinfo=UTC) + timedelta(seconds=index)
    return models.ProbeFileActivityCase(
        activity_id=f"fact-{device}-{index}",
        source_tenant_id="tenant-a",
        device_id=device,
        boot_id="boot-a",
        directory=directory,
        identity_key=f"id-{device}-{index}",
        first_seen=now,
        last_seen=now,
        observation_count=1,
        object_count=1,
        object_ids=["obj"],
        observation_ids=["obs"],
        source_object_ids=["src"],
        source_object_count=1,
        writer={"strength": "unknown"},
        assessment={"detected_level": level},
        evidence_truncated=False,
        state="active",
    )


@pytest.mark.asyncio
async def test_file_activity_pages_filters_and_snapshot(incident_db):
    from app.api.v1.incidents import list_file_activity

    async with incident_db() as db, db.begin():
        db.add_all(
            [
                _case(i, "board-a", f"/data/a/{i}", "critical" if i == 0 else "low")
                for i in range(21)
            ]
            + [_case(i, "board-b", f"/data/b/{i}") for i in range(5)]
        )
    principal = Principal(subject="analyst", roles=["analyst"], tenant_id="tenant-a")
    first = await list_file_activity(
        principal, incident_db, device="board-a", page=1, page_size=20
    )
    second = await list_file_activity(
        principal,
        incident_db,
        device="board-a",
        page=2,
        page_size=20,
        snapshot=datetime.fromisoformat(first["snapshot"]),
    )
    assert first["total"] == 21
    assert len(first["items"]) == 20
    assert len(second["items"]) == 1
    assert {row["activity_id"] for row in first["items"]}.isdisjoint(
        {row["activity_id"] for row in second["items"]}
    )
    filtered = await list_file_activity(
        principal, incident_db, device="board-a", risk="critical", page=1, page_size=20
    )
    assert filtered["total"] == 1
    assert filtered["items"][0]["assessment"]["detected_level"] == "critical"
    other = await list_file_activity(
        principal, incident_db, device="board-b", directory="/data/b", page=1, page_size=20
    )
    assert other["total"] == 5
    async with incident_db() as db, db.begin():
        db.add_all([_case(i, "board-c", f"/data/c/{i}") for i in range(69)])
        db.add_all([_case(i, "board-d", f"/data/d/{i}") for i in range(265)])
    sixty_nine = await list_file_activity(
        principal, incident_db, device="board-c", page=2, page_size=20
    )
    two_sixty_five = await list_file_activity(
        principal, incident_db, device="board-d", page=1, page_size=20
    )
    two_sixty_five_page2 = await list_file_activity(
        principal,
        incident_db,
        device="board-d",
        page=2,
        page_size=20,
        snapshot=datetime.fromisoformat(two_sixty_five["snapshot"]),
    )
    assert sixty_nine["total"] == 69
    assert len(sixty_nine["items"]) == 20
    assert two_sixty_five["total"] == 265
    assert {row["activity_id"] for row in two_sixty_five["items"]}.isdisjoint(
        {row["activity_id"] for row in two_sixty_five_page2["items"]}
    )
    async with incident_db() as db:
        assert await db.scalar(select(models.ProbeFileActivityCase)) is not None
