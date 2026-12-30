"""第四批：签名积压可排空，采集源退化计入设备健康，写者与对象核验不过度确认。"""

from __future__ import annotations

from datetime import timedelta

from app.adapters.ohos_probe.coverage import online_status
from app.adapters.ohos_probe.signature_merge import (
    MAINTENANCE_BATCH,
    MAX_WAITING,
    _FINAL_CONFLICTS,
)
from app.services import file_activity_case as fac
from tests.unit.test_file_activity_batch1 import DIR, START, _plain_record, _signal_attrs
from tests.unit.test_ohos_probe_coverage import SAMPLED, _fresh_view


def test_signature_waiting_capacity_covers_endpoint_bursts():
    assert MAX_WAITING > 128
    assert MAINTENANCE_BATCH > 8
    assert "revision_conflict" in _FINAL_CONFLICTS


def test_fresh_degraded_source_marks_device_degraded():
    view = _fresh_view()
    view["sources"] = [
        {"source": "KERNEL_INOTIFY", "state": "degraded", "freshness": "fresh"},
        {"source": "KERNEL_PROCFS", "state": "enabled", "freshness": "fresh"},
        {"source": "RANSOMWARE_RULE", "state": "degraded", "freshness": "fresh"},
    ]
    status = online_status(view, connected=True)
    assert status["status"] == "degraded"
    assert "source_degraded:KERNEL_INOTIFY" in status["reasons"]
    assert "source_degraded:RANSOMWARE_RULE" in status["reasons"]


def test_fd_corroborated_stays_candidate_writer():
    row = _plain_record(
        1,
        START,
        pid=77,
        process_start_ticks=100,
        process_exec_generation=1,
        process_observer_id="observer-a",
        writer_attribution="audit_open_fd_candidate",
        writer_audit_state="fd_corroborated",
        subject_observation="kernel_event",
    )
    result = fac.writer_attribution([row])
    assert result["strength"] == "candidate"
    assert result["candidates"][0]["strength"] == "candidate"


def test_object_pairs_require_order_version_and_unique_objects():
    attrs = _signal_attrs(
        directory=DIR,
        boot="boot",
        reason="combined",
        severity="critical",
        supported=3,
        overlap=3,
        first=START,
        last=START + timedelta(seconds=4),
        risk="same_object_combination",
        high_ids=["w1", "w2"],
        move_ids=["m1", "m2"],
        pairs=[
            {"writeId": "w1", "moveId": "m1", "writeAfterMove": False},
            {"writeId": "w2", "moveId": "m2", "writeAfterMove": False},
        ],
    )
    write = {
        **_plain_record(1, START),
        "source_object_id": "w1",
        "object_id": "2049:1",
        "attrs": {"attributes": {"contentHash": "aaa"}},
    }
    move_late = {
        **_plain_record(2, START + timedelta(milliseconds=2)),
        "source_object_id": "m1",
        "object_id": "2049:1",
        "attrs": {"attributes": {"contentHash": "aaa"}},
    }
    write_other = {
        **_plain_record(3, START + timedelta(milliseconds=3)),
        "source_object_id": "w2",
        "object_id": "2049:1",
        "attrs": {"attributes": {"contentHash": "bbb"}},
    }
    move_mismatch = {
        **_plain_record(4, START + timedelta(milliseconds=4)),
        "source_object_id": "m2",
        "object_id": "2049:1",
        "attrs": {"attributes": {"contentHash": "ccc"}},
    }
    signal = {
        **_plain_record(9, START + timedelta(seconds=4)),
        "kind": "ransomware",
        "attrs": attrs,
        "path": DIR,
        "directory": DIR,
        "source_object_id": "sig",
    }
    # 两次写入不构成改名证据。正例补齐真实 FILE_MOVED_TO 的来源路径。
    records = [write, move_late, write_other, move_mismatch, signal]
    assert fac._verified_objects(attrs["attributes"], records) == 0
    move_late = {**move_late, "kind": "rename", "attrs": {
        "source_event_name": "FILE_MOVED_TO",
        "attributes": {"contentHash": "aaa", "fromPath": write["path"]},
    }}
    move_mismatch = {**move_mismatch, "kind": "rename", "attrs": {
        "source_event_name": "FILE_MOVED_TO",
        "attributes": {"contentHash": "ccc", "fromPath": write_other["path"]},
    }}
    assert fac._verified_objects(attrs["attributes"], [write_other, move_mismatch, signal]) == 0
    missing_origin = {**move_late, "attrs": {"attributes": {"contentHash": "aaa"}}}
    assert fac._verified_objects(attrs["attributes"], [write, missing_origin, signal]) == 0
    assert fac._verified_objects(attrs["attributes"], [write, move_late, write_other, move_mismatch, signal]) == 1
    reversed_move = {**move_late, "observed_at": START - timedelta(milliseconds=1)}
    assert fac._verified_objects(attrs["attributes"], [write, reversed_move, signal]) == 0


def test_writer_preview_truncation_does_not_hide_full_continuation():
    rows = [
        _plain_record(
            index,
            START,
            pid=70 + index,
            process_start_ticks=100 + index,
            process_exec_generation=1,
            process_observer_id=f"observer-{index}",
            writer_attribution="kernel_event",
        )
        for index in range(1, 11)
    ]
    preview = fac.writer_attribution(rows, preview=True)
    full = fac.writer_attribution(rows, preview=False)
    assert preview["truncated"] is True
    assert len(preview["candidates"]) == 8
    assert len(full["candidates"]) == 10
