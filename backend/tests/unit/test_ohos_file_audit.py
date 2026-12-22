"""短写真实关闭帧、乱序补证与可信度投影。"""

import json
import os
from copy import deepcopy
from pathlib import Path

import pytest
from sqlalchemy import select
from test_ohos_probe_business_rework3 import harness as harness
from test_ohos_probe_timeline import frame
from test_ohos_probe_timeline import timeline_db as timeline_db

from app.adapters.ohos_probe import timeline
from app.adapters.ohos_probe.translator import (
    build_source_alert,
    extract_correlation_keys,
    translate_security_event,
)
from app.db import models as m
from app.ingestion.probe_telemetry import probe_entity_refs
from app.services.probe_incident_assembler import _candidate_only, _trusted


def message(name="evt-1700000000000-1"):
    stamp = 1700000000000
    obj = "2049:456"
    return frame(name, ms=stamp) | {
        "category": "A2_FILE",
        "subject": {"pid": -1},
        "source": {"layer": "KERNEL_INOTIFY", "domain": "FS", "eventName": "FILE_CLOSE_WRITE"},
        "processObserverId": "88-1000",
        "eventClock": {"wallMs": stamp, "monoMs": 10000, "segment": 2},
        "windowAggCount": 1,
        "detection": {"severity": "LOW"},
        "payload": {
            "isDir": False,
            "filePath": "/data/local/tmp/payroll/tax",
            "fileObjectId": obj,
            "fileContentStamp": "100:200:300",
            "fileChangeStamp": "201:123",
            "writerAttribution": "not_observed",
            "writerAudit": {
                "pid": 2000,
                "uid": 3000,
                "startTicks": 10,
                "execGen": 2,
                "state": "open_candidate",
                "object": obj,
                "serial": 123,
                "operation": "openat2",
                "openedAtMs": stamp - 2,
                "closeContent": "100:200:300",
                "closeChange": "201:123",
            },
        },
    }


def verify(msg, expected):
    result = translate_security_event(msg)
    assert result.accepted, result.reject_reason
    attrs = result.normalized_attributes
    assert attrs.get("writer_audit_state") == expected, attrs
    norm = build_source_alert(result).normalized
    roles = [x.role for x in probe_entity_refs(norm) if x.entity_type == "process"]
    positive = expected in ("open_candidate", "fd_corroborated")
    assert roles == (["candidate"] if positive else [])
    assert not {"process", "application"} & norm["probe_policy_evidence"].keys()
    _, _, keys = extract_correlation_keys(result.event)
    assert not {"process_instance", "process_exec", "parent_process"} & keys.keys()
    if positive:
        assert _candidate_only({"subject_observation": norm["subject_observation"], "timing": None})
        assert (
            _trusted(
                {
                    "subject_observation": norm["subject_observation"],
                    "timing": None,
                }
            )
            is None
        )
        assert norm["probe_policy_evidence"]["reason"] == "weak_attribution"
    else:
        assert attrs.get("subject_observation") == "unattributed"
    return norm


def test_claims_are_only_candidates():
    row = message()
    verify(row, "open_candidate")
    for key, value in (
        ("pid", True),
        ("uid", -1),
        ("execGen", 0),
        ("startTicks", "10"),
        ("serial", 0),
        ("operation", "write"),
        ("openedAtMs", 1700000000001),
        ("openedAtMs", 1699999997999),
        ("object", "2049:457"),
        ("closeContent", "101:200:300"),
        ("closeChange", "200:300"),
    ):
        invalid = deepcopy(row)
        invalid["payload"]["writerAudit"][key] = value
        verify(invalid, "invalid")
    for key, value in (
        ("bootId", ""),
        ("processObserverId", "x"),
        ("eventClock", {}),
        ("windowAggCount", 2),
    ):
        verify(row | {key: value}, "invalid")
    row["subject"] = {"pid": 2000, "uid": 3000, "startTicks": 10, "execGen": 2}
    row["payload"].update(
        writerAttribution="writable_fd_version", writerAgeMs=100, subjectObservation="fd_candidate"
    )
    row["payload"]["writerAudit"]["state"] = "fd_corroborated"
    verify(row, "fd_corroborated")
    row["subject"]["execGen"] = 3
    verify(row, "invalid")
    row = message()
    row["payload"].update(
        writerAttribution="multiple_candidates",
        writerAudit={"state": "multiple_candidates"},
        writer_audit_state="open_candidate",
        subject_observation="kernel_event",
        pid=2323,
    )
    verify(row, "multiple_candidates")


@pytest.mark.asyncio
async def test_file_audit_replay(timeline_db, harness):
    path = os.environ.get("EDR_FILE_AUDIT_FRAMES")
    if not path:
        pytest.skip("使用 tools/test_writer_continuity.sh --audit 生成 Linux 帧")
    rows = [json.loads(line) for line in Path(path).read_text().splitlines()]
    assert len(rows) == len({row["eventId"] for row in rows}) == 192
    for row in rows:
        norm = verify(row, "open_candidate")
        assert norm["pid"] == row["payload"]["writerAudit"]["pid"]
    send, _, _ = harness
    samples = rows[:4] + rows[-4:]
    for row in samples:
        await send(frame(row["eventId"]) | row)
    await timeline_db.kw["bind"].dispose()
    for row in reversed(samples):
        await send(frame(row["eventId"]) | row)
    async with timeline_db() as db:
        observed = (await db.scalars(select(m.BehaviorObservation))).all()
        assert len(observed) == 8
        assert not await db.scalar(select(m.SecurityEvent))
        for row in observed:
            attrs = row.normalized_attributes
            assert attrs["subject_observation"] == "audit_open_candidate"
            assert attrs["writer_audit_state"] == "open_candidate"
            assert [r["role"] for r in row.entity_refs if r["entity_type"] == "process"] == [
                "candidate"
            ]
    print("FILE_AUDIT_SOC_PASS checked=192 stored=8 replay=8 trusted=0")


@pytest.mark.asyncio
@pytest.mark.parametrize("reverse", [True, False])
async def test_late_evidence(timeline_db, harness, reverse):
    send, api, _ = harness
    for index, mismatch in enumerate(
        ("processObserverId", "bootId", "fileChangeStamp", "fd", None)
    ):
        original = message(f"evt-1700000000000-{index}")
        proof = deepcopy(original)
        proof["eventId"] += "-writer"
        proof["source"]["eventName"] = "FILE_WRITER_EVIDENCE"
        proof["payload"]["writerSourceEventId"] = original["eventId"]
        if mismatch == "fileChangeStamp":
            proof["payload"][mismatch] = "123:456"
            proof["payload"]["writerAudit"]["closeChange"] = "123:456"
        elif mismatch == "fd":
            original["subject"] = {"pid": 42, "uid": 3000, "startTicks": 55, "execGen": 2}
            original["payload"].update(
                writerAttribution="writable_fd_version",
                writerAgeMs=100,
                subjectObservation="fd_candidate",
            )
        elif mismatch:
            proof[mismatch] = (
                "7-1001"
                if mismatch == "processObserverId"
                else "aaaa1111-1111-1111-1111-111111111111"
            )
        original["payload"]["writerAudit"] = {"state": "pending"}
        verify(original, "pending")
        await send(proof if reverse else original)
        await timeline_db.kw["bind"].dispose()
        await send(original if reverse else proof)
        await send(proof)
        async with timeline_db() as db:
            record = await db.scalar(
                select(m.SourceObject).where(m.SourceObject.source_object_id == original["eventId"])
            )
            assert record and not await db.scalar(select(m.SecurityEvent))
        result = await timeline.read_source_timeline(
            record.source_record_id, session_factory=timeline_db
        )
        entry = result.entries[0][0]
        assert not entry.process_identity_trusted
        if mismatch:
            assert entry.writer_audit_state == "pending" and not entry.writer_evidence_id
            assert entry.pid is None
        else:
            assert entry.writer_audit_state == "open_candidate", entry
            assert entry.writer_evidence_id == proof["eventId"]
            assert entry.pid == 2000 and entry.writer_audit_serial == 123
            client, grant = api()
            url = f"source-records/{record.source_record_id}/probe-timeline"
            async with client:
                response = await client.get(url)
                assert response.status_code == 200
                entries = response.json()["entries"]
                anchor = next(e for e in entries if e["relationship"] == "anchor")
                assert anchor["source_event_id"] == original["eventId"]
                assert anchor["writer_open_age_ms"] == 2
                assert not any(e["event_name"] == "FILE_WRITER_EVIDENCE" for e in entries)
                grant(["other"])
                assert (await client.get(url)).status_code == 404
