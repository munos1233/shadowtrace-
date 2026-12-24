"""文件活动案件、写者代次和勒索误报上下文的纯逻辑回归。"""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import select

from app.db import models
from app.services.file_activity_case import (
    build_case,
    event_kind,
    ransomware_assessment,
    writer_attribution,
)
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db


def _record(index, *, pid=0, ticks=0, generation=0, boot="boot-a", writer="", state=""):
    attrs = {
        "source_event_name": "FILE_CLOSE_WRITE",
        "file_path": "/data/app/el2/100/base/com.example/data/report.txt",
        "fileObjectId": f"2049:{index}",
        "writer_attribution": writer,
        "writer_audit_state": state,
    }
    if pid:
        attrs.update(
            pid=pid,
            process_start_ticks=ticks,
            process_exec_generation=generation,
            process_observer_id="observer-a",
        )
    return {
        "observation_id": f"obs-{index}",
        "source_object_id": f"src-{index}",
        "tenant": "tenant-a",
        "device": "board-a",
        "boot_id": boot,
        "kind": "write",
        "path": attrs["file_path"],
        "directory": "/data/app/el2/100/base/com.example/data",
        "bucket": 170000000,
        "observed_at": datetime(2026, 12, 23, tzinfo=UTC) + timedelta(milliseconds=index),
        "object_id": attrs["fileObjectId"],
        "attrs": attrs,
    }


def test_same_pid_different_process_generation_is_conflict():
    result = writer_attribution(
        [
            _record(1, pid=77, ticks=100, generation=1, writer="direct_process"),
            _record(2, pid=77, ticks=100, generation=2, writer="direct_process"),
        ]
    )
    assert result["candidate_count"] == 2
    assert result["strength"] == "conflict"
    assert {item["exec_gen"] for item in result["candidates"]} == {1, 2}


def test_pid_only_is_never_a_writer_identity():
    row = _record(1)
    row["attrs"]["pid"] = 77
    assert writer_attribution([row])["strength"] == "pid_only"


def test_file_case_survives_without_pid_and_is_bounded():
    case = build_case([_record(1), _record(2), _record(3)])
    assert case is not None
    assert case["writer"]["strength"] == "unknown"
    assert case["object_count"] == 3
    assert len(case["observation_ids"]) == 3
    assert case["assessment"]["automatic_action_allowed"] is False


def test_confirmed_writer_can_enable_only_verified_combination():
    writer = writer_attribution(
        [_record(1, pid=77, ticks=100, generation=1, writer="direct_process")]
    )
    strong = ransomware_assessment(
        {
            "reason": "combined",
            "supportedObjects": 3,
            "overlapObjects": 3,
        },
        writer=writer,
    )
    assert strong["detected_level"] == "critical"
    assert strong["automatic_action_allowed"] is False
    unknown = ransomware_assessment(
        {"reason": "combined", "supportedObjects": 3, "overlapObjects": 3},
        writer={"strength": "unknown"},
    )
    assert unknown["detected_level"] == "critical"
    assert unknown["automatic_action_allowed"] is False
    canary = ransomware_assessment({"reason": "canary_tamper", "canary_tampered": True})
    assert canary["detected_level"] == "critical"
    assert canary["automatic_action_allowed"] is False


def test_backup_and_partial_samples_are_context_not_silent_drops():
    result = ransomware_assessment(
        {
            "reason": "bulk_rename",
            "riskBasis": "archive_workflow",
            "archiveHeaders": 8,
            "archiveMoves": 8,
            "sampleMissed": 2,
        }
    )
    assert result["detected_level"] == "high"
    assert result["false_positive_contexts"] == ["archive_workflow"]
    assert result["evidence_completeness"] == "partial"
    assert result["review_required"] is True
    assert result["automatic_action_allowed"] is False


def test_file_event_vocabulary_keeps_rename_writer_and_canary_signals():
    assert event_kind({"source_event_name": "FILE_MOVED_FROM"}) == "rename"
    assert event_kind({"source_event_name": "FILE_WRITER_EVIDENCE"}) == "write"
    assert event_kind({"source_event_name": "RANSOMWARE_CANARY_SIGNAL"}) == "canary"
    assert event_kind(
        {"source_event_name": "FILE_ATTRIB", "action": "attribute_change"}
    ) == "attribute"
    assert event_kind({"source_event_name": "FILE_DELETE", "action": "delete"}) == "remove"


@pytest.mark.asyncio
async def test_persisted_activity_rebuild_and_supersession(incident_db):
    row = models.BehaviorObservation(
        observation_id="file-1",
        source_tenant_id="tenant-a",
        detection_scope_id="scope-a",
        source_product="ohos_probe",
        connector_id="board-a",
        source_kind="alert",
        source_object_id="source-file-1",
        source_revision=1,
        source_ref={"source_object_id": "source-file-1"},
        observed_at=datetime(2026, 12, 23, tzinfo=UTC),
        ingested_at=datetime(2026, 12, 23, tzinfo=UTC),
        entity_refs=[],
        action="close_write",
        category="file",
        normalized_attributes={
            "source_event_name": "FILE_CLOSE_WRITE",
            "file_path": "/data/app/el2/100/base/com.example/data/report.txt",
            "fileObjectId": "2049:1",
            "boot_id": "boot-a",
            "writer_attribution": "not_observed",
        },
        schema_version="1.0",
        projection_schema_version="1.0",
        content_hash="hash-file-1",
        observation_hash="hash-file-1",
        idempotency_key="file-1",
        provenance={"source_record_id": "source-file-1"},
    )
    from app.services import file_activity_case

    async with incident_db() as db, db.begin():
        db.add(row)
        assert await file_activity_case.sync(db, [row]) == 1
    async with incident_db() as db:
        stored = await db.scalar(select(models.ProbeFileActivityCase))
        assert stored and stored.state == "active" and stored.writer["strength"] == "unknown"
        assert stored.object_count == 1
        assert stored.publication_version == 1
    async with incident_db() as db, db.begin():
        assert await file_activity_case.sync(db, [row]) == 1
    async with incident_db() as db:
        stored = await db.scalar(select(models.ProbeFileActivityCase))
        assert stored and stored.publication_version == 1
    correction = models.BehaviorObservation(
        observation_id="file-2",
        source_tenant_id="tenant-a",
        detection_scope_id="scope-a",
        source_product="ohos_probe",
        connector_id="board-a",
        source_kind="alert",
        source_object_id="source-file-2",
        source_revision=2,
        source_ref={"source_object_id": "source-file-2"},
        observed_at=row.observed_at + timedelta(seconds=1),
        ingested_at=row.ingested_at + timedelta(seconds=1),
        entity_refs=[],
        action="process_exit",
        category="process",
        normalized_attributes={"source_event_name": "PROC_EXIT"},
        schema_version="1.0",
        projection_schema_version="1.0",
        content_hash="hash-file-2",
        observation_hash="hash-file-2",
        idempotency_key="file-2",
        provenance={"source_record_id": "source-file-2"},
        supersedes_observation_id="file-1",
    )
    async with incident_db() as db, db.begin():
        db.add(correction)
    async with incident_db() as db, db.begin():
        assert await file_activity_case.sync(db, [row, correction]) == 0
    async with incident_db() as db:
        stored = await db.scalar(select(models.ProbeFileActivityCase))
        assert stored and stored.state == "withdrawn"
        assert stored.withdrawal_reason == "evidence_superseded"
        assert stored.publication_version == 2
