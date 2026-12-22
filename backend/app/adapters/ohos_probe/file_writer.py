"""定向 Audit 只证明取得可写句柄。候选永不提供执行或自动处置凭据。"""

from typing import Any

from app.services.probe_fact_links import fields

CANDIDATES = ("fd_candidate", "audit_open_candidate")
INCONCLUSIVE = (
    "multiple_candidates",
    "generation_conflict",
    "insufficient_object",
    "unbound",
    "incomplete",
    "no_match",
    "budget",
    "pending",
)
CONFLICTS = ("multiple_candidates", "generation_conflict")


def _int(value: Any, minimum: int = 1, maximum: int = 2**63 - 1) -> bool:
    return type(value) is int and minimum <= value <= maximum


def matching_close(original: dict, evidence: dict) -> bool:
    """补证可以撤回原候选，不能事后创造或替换 FD 采样。"""
    source = original.get("raw_alert_snapshot") or {}
    proof = evidence.get("raw_alert_snapshot") or {}
    if (
        source.get("timestampMs") != proof.get("timestampMs")
        or not _int(source.get("windowAggCount"), 1, 1)
        or not _int(proof.get("windowAggCount"), 1, 1)
    ):
        return False
    if evidence.get("writer_audit_state") in CONFLICTS:
        return True
    before, after = source.get("payload") or {}, proof.get("payload") or {}
    if any(
        before.get(key) != after.get(key)
        for key in ("writerAttribution", "writerAgeMs", "subjectObservation", "isDir")
    ):
        return False
    return all(
        (source.get("subject") or {}).get(key) == (proof.get("subject") or {}).get(key)
        for key in ("pid", "uid", "startTicks", "execGen")
    )


def apply_writer_audit(raw: dict, attrs: dict, data: dict, subject: dict, valid_fd: bool) -> None:
    """只从相互一致的原始帧提取候选。任何缺项都不拼接其他进程的字段。"""
    name = attrs["source_event_name"]
    if name not in ("FILE_CLOSE_WRITE", "FILE_WRITER_EVIDENCE"):
        return
    supplement = name == "FILE_WRITER_EVIDENCE"
    report = data.get("writerAudit")
    if report is None and not supplement:
        return
    attrs["writer_audit_state"] = "invalid"
    if (
        not isinstance(report, dict)
        or raw.get("category") != "A2_FILE"
        or attrs["source_layer"] != "KERNEL_INOTIFY"
        or attrs["source_domain"] != "FS"
    ):
        return
    if supplement:
        source = data.get("writerSourceEventId")
        if (
            not isinstance(source, str)
            or not 0 < len(source) <= 110
            or raw.get("eventId") != source + "-writer"
        ):
            return
        attrs["writer_source_event_id"] = source
    state = report.get("state")
    fd = data.get("writerAttribution")
    if state in INCONCLUSIVE:
        if state in CONFLICTS and fd != state:
            return
        if state != "pending" or not supplement:
            attrs["writer_audit_state"] = state
        return
    if state not in ("open_candidate", "fd_corroborated"):
        return
    obj = fields(data)
    path = data.get("filePath")
    opened = report.get("openedAtMs")
    closed = attrs.get("capture_wall_ms")
    count = raw.get("windowAggCount")
    if not (
        attrs.get("boot_id")
        and attrs.get("process_observer_id")
        and attrs.get("clock_segment")
        and _int(count, 1, 1)
        and _int(closed)
        and _int(opened)
        and _int(raw.get("timestampMs"))
        and closed == raw.get("timestampMs")
        and 0 <= closed - opened <= 2000
        and data.get("isDir", False) is False
        and isinstance(path, str)
        and path.startswith("/")
        and len(path) <= 1024
        and not any(x in ("", ".", "..") for x in path.split("/")[1:])
        and data.get("file_path", path) == path
        and obj["object"]
        and obj["stamp"]
        and obj["changed"]
        and obj["object"] == report.get("object")
        and obj["stamp"] == report.get("closeContent")
        and obj["changed"] == report.get("closeChange")
        and _int(report.get("pid"), 1, 2**31 - 1)
        and _int(report.get("uid"), 0, 2**31 - 1)
        and _int(report.get("startTicks"))
        and _int(report.get("execGen"))
        and _int(report.get("serial"), 1, 2**32 - 1)
        and report.get("operation") in ("open", "openat", "openat2")
    ):
        return
    if state == "fd_corroborated":
        if not valid_fd or any(
            subject.get(key) != report[key] for key in ("pid", "startTicks", "execGen")
        ):
            return
        if subject.get("uid", -1) not in (-1, report["uid"]):
            return
    elif (
        valid_fd
        or fd
        not in (
            "not_observed",
            "observed_after_event",
            "observation_expired",
            "version_mismatch",
        )
        or subject.get("pid", -1) not in (-1, None)
        or data.get("subjectObservation") is not None
    ):
        return
    else:
        attrs.update(
            subject_observation="audit_open_candidate",
            pid=report["pid"],
            uid=report["uid"],
            process_start_ticks=report["startTicks"],
            process_exec_generation=report["execGen"],
        )
    attrs.update(
        writer_audit_state=state,
        writer_audit_serial=report["serial"],
        writer_audit_operation=report["operation"],
        writer_open_age_ms=closed - opened,
        writer_fd_result=fd,
        writer_attribution="audit_open_fd_candidate" if valid_fd else "audit_open_candidate",
    )
