"""从已提交的探针来源对象读取时间线。研判 worker 和 API 共用同一查询。"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import Text, case, func, literal, literal_column, or_, select, union_all
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.ohos_probe.exec_revision import logical_id
from app.adapters.ohos_probe.file_writer import matching_close
from app.adapters.ohos_probe.ransomware import Evidence, inspect_activity
from app.adapters.ohos_probe.translator import (
    SAME_DEVICE_CORRELATION_WINDOW,
    correlate_device_events,
    extract_correlation_keys,
    translate_security_event,
)
from app.core.probe_access import PROBE_PRODUCTS
from app.db.models import ProbeSignatureArchive, SourceObject
from app.db.models import SecurityEvent as EventRow
from app.db.session import get_session_factory
from app.models.security_event import SecurityEvent
from app.models.source import SourceReference

TIMELINE_LIMIT = 20
TIMELINE_TIMEOUT_S = 2.0
_CONTEXT_CANDIDATES = 64

# 常量路径保持与迁移表达式相同，预编译查询也能匹配 PostgreSQL 索引。
_PROBE_ALERT = literal_column(
    "source_kind = 'alert' AND source_product IN ('ohos_edr_probe', 'ohos_probe')"
)
_BOOT = literal_column("left(coalesce(raw_payload->>'bootId', ''), 37)", Text())
_PID = literal_column("left(raw_payload#>>'{subject,pid}', 11)", Text())
_TICKS = literal_column("left(raw_payload#>>'{subject,startTicks}', 20)", Text())
_OBSERVER = literal_column("left(raw_payload->>'processObserverId', 32)", Text())
_EXEC_GEN = literal_column("left(raw_payload#>>'{subject,execGen}', 20)", Text())
_PPID = literal_column("left(raw_payload#>>'{subject,ppid}', 11)", Text())
_PARENT_TICKS = literal_column("left(raw_payload#>>'{subject,parentStartTicks}', 20)", Text())
_TRUSTED_SUBJECT = literal_column(
    "raw_payload#>>'{source,layer}' IN ('KERNEL_NETLINK', 'KERNEL_AUDIT', 'KERNEL_PROCFS') "
    "AND jsonb_typeof(raw_payload#>'{subject,pid}') = 'number' "
    "AND jsonb_typeof(raw_payload#>'{subject,startTicks}') = 'number' "
    "AND (raw_payload#>>'{payload,subjectObservation}') IS DISTINCT FROM 'fd_candidate' "
    "AND CASE WHEN normalized ? 'exec_revision' THEN "
    "normalized#>>'{attributes,subject_observation}' = 'kernel_event' AND "
    "normalized#>>'{attributes,process_identity_timing}' IS DISTINCT FROM 'live_lookup' "
    "ELSE (raw_payload#>>'{payload,processIdentityTiming}') IS DISTINCT FROM 'live_lookup' "
    "AND raw_payload#>>'{payload,identityConflict}' IS DISTINCT FROM 'true' "
    "AND raw_payload#>>'{payload,attemptOnly}' IS DISTINCT FROM 'true' "
    "AND raw_payload#>>'{payload,execAttemptOnly}' IS DISTINCT FROM 'true' "
    "AND raw_payload#>>'{payload,success}' IS DISTINCT FROM 'false' "
    "AND raw_payload#>>'{payload,auditExec,success}' IS DISTINCT FROM 'false' "
    "AND raw_payload#>>'{payload,kernel_saw_exec}' IS DISTINCT FROM 'false' "
    "AND raw_payload#>>'{payload,proc_snapshot_matched}' IS DISTINCT FROM 'false' "
    "AND raw_payload#>>'{payload,exe_identity_matched}' IS DISTINCT FROM 'false' END"
)

# 与 translator 的线上字段别名保持一致。SQL 只预筛，最终判断仍使用翻译后的身份和维度。
_CONTEXT_PATHS = {
    "comm": (("subject", "comm"),),
    "exe_path": (("subject", "exePath"),),
    "file_path": (("payload", "filePath"), ("payload", "file_path")),
    "bundle_name": (
        ("subject", "bundleName"),
        ("subject", "bundle_name"),
        ("payload", "bundleName"),
        ("payload", "bundle_name"),
        ("payload", "TO_CALL_PKG"),
        ("payload", "toCallPkg"),
        ("payload", "to_call_pkg"),
    ),
    "remote_ip": tuple(
        ("payload", key) for key in ("remoteIp", "remote_ip", "peerIp", "PEER_IP", "peer_ip")
    ),
}


def _json_fields(column, fields: tuple[str, ...]):
    args = []
    for key in fields:
        args.extend((key, column[key]))
    return func.jsonb_build_object(*args, type_=JSONB())


_RAW = SourceObject.raw_payload
# 同一维度取优先级最高的非空值。例如主体包名已上报时，被调用包名不能占据候选名额。
_CONTEXT_FIELDS = {
    dimension: func.coalesce(
        *(func.nullif(func.btrim(_RAW[path].astext, " \t\n\r\f\v"), "") for path in paths)
    )
    for dimension, paths in _CONTEXT_PATHS.items()
}
_FRAME = (
    _json_fields(
        _RAW,
        (
            "msgType",
            "schemaVersion",
            "timestampMs",
            "eventClock",
            "windowAggCount",
            "timestamp",
            "category",
            "bootId",
            "processObserverId",
        ),
    ).op("||")(
        func.jsonb_build_object(
            "source",
            _json_fields(_RAW["source"], ("layer", "domain", "eventName")),
            "subject",
            _json_fields(
                _RAW["subject"],
                (
                    "pid",
                    "uid",
                    "ppid",
                    "startTicks",
                    "parentStartTicks",
                    "execGen",
                    "comm",
                    "exePath",
                    "bundleName",
                    "bundle_name",
                ),
            ),
            "payload",
            _json_fields(
                _RAW["payload"],
                (
                    "bundleName",
                    "bundle_name",
                    "filePath",
                    "file_path",
                    "remoteIp",
                    "remote_ip",
                    "peerIp",
                    "peer_ip",
                    "PEER_IP",
                    "subjectObservation",
                    "writerAttribution",
                    "writerAgeMs",
                    "writerAudit",
                    "writerSourceEventId",
                    "fileObjectId",
                    "fileContentStamp",
                    "fileChangeStamp",
                    "isDir",
                    "processIdentityTiming",
                    "identityConflict",
                    "execAttemptOnly",
                    "attemptOnly",
                    "success",
                    "kernel_saw_exec",
                    "proc_snapshot_matched",
                    "exe_identity_matched",
                    "collectStartTicks",
                    "enricherObservedStartTicks",
                    "enricherObservedUid",
                    "enricherObservedExe",
                    "auditExec",
                    "hapSignature",
                    "executableIntegrity",
                    "sourceEventId",
                    "TO_CALL_PKG",
                    "toCallPkg",
                    "to_call_pkg",
                ),
            ),
            type_=JSONB(),
        ),
    )
).label("frame")

_SELECT = select(
    SourceObject.source_record_id,
    SourceObject.source_product,
    SourceObject.source_tenant_id,
    SourceObject.connector_id,
    SourceObject.source_object_id,
    SourceObject.schema_version,
    SourceObject.source_updated_at,
    SourceObject.ingested_at,
    SourceObject.normalized["stage_reason"].astext.label("stage_reason"),
    SourceObject.normalized["stage_outcome"].astext.label("stage_outcome"),
    SourceObject.normalized[("clock_at_receive", "reason")].astext.label("clock_reason"),
    or_(
        SourceObject.normalized["source_event_name"].astext == "PERSIST_PARAM_MODIFIED",
        SourceObject.normalized["agg_key"].astext.like("A5:PARAM:%"),
        _RAW["aggKey"].astext.like("A5:PARAM:%"),
    ).label("parameter_notice"),
    # 仅在候选已限量后读取完整修订。身份索引仍使用校验过的不可变首版字段。
    case(
        (
            SourceObject.normalized["exec_revision"].astext.is_not(None),
            SourceObject.normalized[("attributes", "raw_alert_snapshot")],
        ),
        else_=_FRAME,
    ).label("frame"),
    SourceObject.normalized["exec_revision"].astext.label("exec_revision"),
    SourceObject.current_state_version,
).where(_PROBE_ALERT)


class TimelineEntry(BaseModel):
    source_event_id: str
    capture_mono_ms: int | None = None
    clock_segment: int | None = None
    clock_reason: str | None = None
    stage_reason: str | None = None
    stage_outcome: str | None = None
    occurred_at: datetime
    event_type: str
    event_name: str
    relationship: str
    matched_dimensions: list[str]
    subject_observation: str | None
    boot_id: str | None
    pid: int | None
    process_start_ticks: str | None
    process_observer_id: str | None
    process_exec_generation: str | None
    process_identity_timing: str | None
    context: dict[str, str]
    installation_certificate: dict[str, Any] | None
    executable_integrity: dict[str, Any] | None
    writer_audit_state: str | None = None
    writer_audit_serial: int | None = None
    writer_audit_operation: str | None = None
    writer_open_age_ms: int | None = None
    writer_evidence_id: str | None = None
    source_revision: int = 1
    ransomware: Evidence | None = None
    signature_evidence: list[dict[str, Any]] = Field(default_factory=list)
    independent_process: bool | None = None
    source_layer: str | None = None
    source_domain: str | None = None
    # 仅表示有可用于相关性判断的身份键，不等于独立核验或执行授权。
    process_identity_trusted: bool = False
    ppid: int | None = None
    parent_start_ticks: str | None = None


def _entry(event: SecurityEvent, dimensions: list[str]) -> TimelineEntry:
    attrs = event.attributes
    if not dimensions:
        relation = "anchor"
    elif "process_exec" in dimensions:
        relation = "same_execution"
    elif "process_instance" in dimensions:
        relation = "same_process"
    elif "parent_process" in dimensions:
        relation = "parent_child"
    else:
        relation = "shared_context"
    # 以字符串返回 64 位计数，避免浏览器舍入。
    ticks = attrs.get("process_start_ticks")
    generation = attrs.get("process_exec_generation")
    _, _, keys = extract_correlation_keys(event)
    parent = keys.get("parent_process")
    return TimelineEntry(
        source_event_id=event.event_id,
        writer_audit_state=attrs.get("writer_audit_state"),
        writer_audit_serial=attrs.get("writer_audit_serial"),
        writer_audit_operation=attrs.get("writer_audit_operation"),
        writer_open_age_ms=attrs.get("writer_open_age_ms"),
        capture_mono_ms=attrs.get("capture_mono_ms"),
        clock_segment=attrs.get("clock_segment"),
        clock_reason=attrs.get("clock_reason"),
        stage_reason=attrs.get("stage_reason"),
        stage_outcome=attrs.get("stage_outcome"),
        source_revision=attrs.get("current_exec_version", 1),
        occurred_at=event.occurred_at,
        event_type=event.event_type.value,
        event_name=str(attrs.get("source_event_name") or "")[:96],
        source_layer=str(attrs.get("source_layer") or "")[:96] or None,
        source_domain=str(attrs.get("source_domain") or "")[:96] or None,
        relationship=relation,
        matched_dimensions=dimensions,
        subject_observation=attrs.get("subject_observation"),
        boot_id=attrs.get("boot_id"),
        pid=attrs.get("pid") if type(attrs.get("pid")) is int and attrs["pid"] < 2**31 else None,
        process_start_ticks=str(ticks) if ticks is not None else None,
        process_observer_id=attrs.get("process_observer_id"),
        process_exec_generation=str(generation) if generation is not None else None,
        process_identity_timing=attrs.get("process_identity_timing"),
        process_identity_trusted="process_instance" in keys,
        ppid=parent[1] if parent else None,
        parent_start_ticks=str(parent[2]) if parent else None,
        context={
            key: attrs[key][:512]
            for key in ("comm", "exe_path", "bundle_name", "file_path", "remote_ip", "peer_ip")
            if isinstance(attrs.get(key), str) and attrs[key]
        },
        installation_certificate=attrs.get("hap_signature"),
        executable_integrity=attrs.get("executable_integrity"),
    )


@dataclass(frozen=True, slots=True)
class ProbeTimeline:
    # 每项同时保留数据库中冻结的来源引用，供证据归档。
    entries: list[tuple[TimelineEntry, SourceReference]]
    limited: bool
    limit_reasons: tuple[str, ...] = ()


def _event(row) -> SecurityEvent | None:
    frame = dict(row.frame or {})
    payload = frame.get("payload")
    if isinstance(payload, dict) and payload.get("writerAudit") is not None:
        # SQL 投影会把缺失键展开成 null。兼容只有 filePath 的探针帧。
        if payload.get("file_path") is None:
            payload.pop("file_path", None)
    if getattr(row, "parameter_notice", False):
        # 旧聚合键也能标识参数通知，禁止时间线把服务进程当操作主体。
        frame["subject"] = {}
        frame["payload"] = {}
    if "execRevision" in frame:
        if logical_id(frame) != row.source_object_id or frame.get("deviceId") != row.connector_id:
            return None
        frame.pop("execRevision")
    frame.update(eventId=row.source_object_id, deviceId=row.connector_id)
    translated = translate_security_event(frame, ingested_at=row.ingested_at)
    event = translated.event
    if event is None or event.attributes.get("timestamp_missing") or row.source_updated_at is None:
        return None
    if getattr(row, "exec_revision", None):
        event.attributes["current_exec_version"] = row.current_state_version
    for key in ("stage_reason", "stage_outcome", "clock_reason"):
        value = getattr(row, key, None)
        if isinstance(value, str) and 0 < len(value) < 48:
            event.attributes[key] = value
    event.occurred_at = row.source_updated_at
    event.creation_source_ref = SourceReference(
        source_kind="alert",
        source_object_id=row.source_object_id,
        source_product=row.source_product,
        source_tenant_id=row.source_tenant_id,
        connector_id=row.connector_id,
        schema_version=row.schema_version,
        source_updated_at=row.source_updated_at,
        ingested_at=row.ingested_at,
    )
    return event


async def _neighbors(db: AsyncSession, scoped, anchor_row, anchor: SecurityEvent):
    _, occurred_at, keys = extract_correlation_keys(anchor)
    # 缺失/无效的启动标识不能作为某次共同启动的证据，保留锚点供单独研判。
    if occurred_at is None or "boot_id" not in keys:
        return [], []
    at = SourceObject.source_updated_at
    record = SourceObject.source_record_id
    window = SAME_DEVICE_CORRELATION_WINDOW
    base = scoped.where(
        _BOOT == keys["boot_id"],
        at.between(occurred_at - window, occurred_at + window),
        record != anchor_row.source_record_id,
        # 补证是原始关闭的说明，不能占一条独立行为的名额。
        _RAW["source"]["eventName"].astext.is_distinct_from("FILE_WRITER_EVIDENCE"),
    )
    searches = []
    if process := keys.get("process_instance"):
        _, pid, ticks = process
        instance = (_PID == str(pid), _TICKS == str(ticks), _TRUSTED_SUBJECT)
        if execution := keys.get("process_exec"):
            searches.append(
                (
                    base.where(
                        *instance,
                        _OBSERVER == execution[3],
                        _EXEC_GEN == str(execution[4]),
                        func.jsonb_typeof(_RAW["subject"]["execGen"]) == "number",
                    ),
                    TIMELINE_LIMIT,
                )
            )
        searches.append((base.where(*instance), TIMELINE_LIMIT))
        searches.append(
            (
                base.where(
                    _PPID == str(pid),
                    _PARENT_TICKS == str(ticks),
                    _TRUSTED_SUBJECT,
                    func.jsonb_typeof(_RAW["subject"]["ppid"]) == "number",
                    func.jsonb_typeof(_RAW["subject"]["parentStartTicks"]) == "number",
                ),
                TIMELINE_LIMIT,
            )
        )
    if parent := keys.get("parent_process"):
        searches.append(
            (
                base.where(_PID == str(parent[1]), _TICKS == str(parent[2]), _TRUSTED_SUBJECT),
                TIMELINE_LIMIT,
            )
        )
    shared = [field == keys[name] for name, field in _CONTEXT_FIELDS.items() if name in keys]
    if shared:
        searches.append((base.where(or_(*shared)), _CONTEXT_CANDIDATES))
    if not searches:
        return [], []

    # 从锚点向前、向后分别按 0044 的索引顺序取有界 ID。避免对整窗按 abs 排序，
    # 也避免重复拉取同一事件的 JSON。每路多取一条，只对实际筛中的候选报告截断。
    branches = []
    buckets = [[] for _ in searches]
    for index, (query, limit) in enumerate(searches):
        ids = query.with_only_columns(record, at, literal(index)).limit(limit + 1)
        branches.extend(
            (
                ids.where(at <= occurred_at).order_by(at.desc(), record.desc()),
                ids.where(at > occurred_at).order_by(at.asc(), record.asc()),
            )
        )
    for record_id, timestamp, index in await db.execute(union_all(*branches)):
        buckets[index].append((abs(timestamp - occurred_at), record_id))

    selected = set()
    reasons = []
    for bucket, (_, limit) in zip(buckets, searches, strict=True):
        if len(bucket) > limit:
            reason = (
                "context_candidate_limit"
                if limit == _CONTEXT_CANDIDATES
                else "process_candidate_limit"
            )
            if reason not in reasons:
                reasons.append(reason)
        selected.update(record_id for _, record_id in sorted(bucket)[:limit])
    if not selected:
        return [], reasons
    rows = await db.execute(base.where(record.in_(sorted(selected))))
    correlated = correlate_device_events(
        anchor,
        [candidate for row in rows if (candidate := _event(row)) is not None],
        max_items=TIMELINE_LIMIT + 1,
    )
    if len(correlated) > TIMELINE_LIMIT:
        reasons.append("result_limit")
    return correlated[:TIMELINE_LIMIT], reasons


async def _read(db: AsyncSession, event_id: str) -> ProbeTimeline | None:
    anchor_result = (
        await db.execute(
            select(
                EventRow.creation_source_ref,
                EventRow.raw_alert_snapshot["normalized"]["signature_evidence"],
                EventRow.raw_alert_snapshot["normalized"]["probe_policy_evidence"][
                    "independent_process"
                ],
            ).where(EventRow.event_id == event_id)
        )
    ).first()
    if anchor_result is None:
        return None
    ref, supplements, independent = anchor_result
    if (
        not isinstance(ref, dict)
        or ref.get("source_product") not in PROBE_PRODUCTS
        or ref.get("source_kind", "alert") != "alert"
        or not all(
            isinstance(ref.get(key), str) and ref[key]
            for key in ("source_tenant_id", "connector_id", "source_object_id")
        )
    ):
        return None
    return await _read_scoped(db, ref, supplements, independent)


async def _attach_writer_reports(db, scoped, entries, events):
    # 仅对未决项发一次按 ID 批查。既不扫描整段时间，也不扩大案件成员或重新触发研判。
    pending = {
        entry.source_event_id + "-writer": (entry, event.attributes)
        for (entry, _), event in zip(entries, events, strict=True)
        if entry.writer_audit_state == "pending" and entry.event_name == "FILE_CLOSE_WRITE"
    }
    if not pending:
        return
    rows = await db.execute(scoped.where(SourceObject.source_object_id.in_(pending)))
    for row in rows:
        proof = _event(row)
        if proof is None:
            continue
        attrs = proof.attributes
        entry, original = pending[row.source_object_id]
        if (
            attrs.get("source_event_name") != "FILE_WRITER_EVIDENCE"
            or attrs.get("writer_source_event_id") != entry.source_event_id
            or attrs.get("writer_audit_state") in (None, "invalid", "pending")
            or not matching_close(original, attrs)
            or any(
                not original.get(key) or original[key] != attrs.get(key)
                for key in (
                    "boot_id", "process_observer_id", "clock_segment", "capture_wall_ms",
                    "capture_mono_ms", "file_path", "fileObjectId",
                    "fileContentStamp", "fileChangeStamp",
                )
            )
        ):
            continue
        report = _entry(proof, [])
        entry.writer_evidence_id = row.source_object_id
        entry.writer_audit_state = report.writer_audit_state
        entry.writer_audit_serial = report.writer_audit_serial
        entry.writer_audit_operation = report.writer_audit_operation
        entry.writer_open_age_ms = report.writer_open_age_ms
        entry.subject_observation = report.subject_observation
        entry.pid = report.pid
        entry.process_start_ticks = report.process_start_ticks
        entry.process_exec_generation = report.process_exec_generation


async def _read_scoped(db, ref, supplements=None, independent=None, *, current=None):
    scoped = _SELECT.where(
        SourceObject.source_product == ref["source_product"],
        SourceObject.source_tenant_id == ref["source_tenant_id"],
        SourceObject.connector_id == ref["connector_id"],
        # 旧记录可能只有冻结的 connector_id；帧内设备与它冲突时不可强行归给本设备。
        or_(
            _RAW["deviceId"].astext.is_(None),
            func.btrim(_RAW["deviceId"].astext) == ref["connector_id"],
        ),
    )
    anchor_row = (
        await db.execute(scoped.where(SourceObject.source_object_id == ref["source_object_id"]))
    ).first()
    if current is not None and current.current_state_version > 1:
        # 来源入口展示当前修订。事件入口及历史邻居使用原始冻结帧，只能读取首版补证。
        from types import SimpleNamespace

        attrs = (current.normalized or {}).get("attributes")
        frame = attrs.get("raw_alert_snapshot") if isinstance(attrs, dict) else None
        updated = current.current_source_updated_at
        if (
            not isinstance(frame, dict)
            or not updated
            or frame.get("deviceId") != current.connector_id
            or frame.get("timestampMs") != round(updated.timestamp() * 1000)
            or logical_id(frame) != current.source_object_id
        ):
            return ProbeTimeline([], True, ("revision_unavailable",))
        anchor_row = SimpleNamespace(
            **ref,
            frame=frame,
            clock_reason=(current.normalized.get("clock_at_receive") or {}).get("reason"),
            source_updated_at=updated,
            source_record_id=current.source_record_id,
            schema_version=current.schema_version,
            ingested_at=current.ingested_at,
            current_state_version=current.current_state_version,
            exec_revision=current.normalized.get("exec_revision"),
        )
    if anchor_row is None or (anchor := _event(anchor_row)) is None:
        return ProbeTimeline([], False)
    correlated, reasons = await _neighbors(db, scoped, anchor_row, anchor)
    first = _entry(anchor, [])
    if current is not None:
        first.source_revision = current.current_state_version
    if getattr(anchor_row, "exec_revision", None) or current is not None:
        independent = anchor.attributes.get("probe_policy_evidence", {}).get("independent_process")
        supplements = None
    if isinstance(supplements, list):
        first.signature_evidence = [s for s in supplements[:32] if isinstance(s, dict)]
    if first.event_name == "RANSOMWARE_ACTIVITY" and first.source_layer == "RANSOMWARE_RULE":
        first.ransomware = await inspect_activity(db, ref, first.boot_id)
    if first.event_name == "PROC_EXEC":
        first.independent_process = independent is True and first.process_identity_trusted
    entries = [(first, anchor.creation_source_ref)]
    for candidate, dimensions in correlated:
        assert isinstance(candidate, SecurityEvent)
        entries.append((_entry(candidate, dimensions), candidate.creation_source_ref))
    await _attach_writer_reports(db, scoped, entries, [anchor, *(event for event, _ in correlated)])
    # 严格复用当前作用域，最多二十个邻居加锚点，不在候选扫描阶段读取归档。
    archive = ProbeSignatureArchive
    items = {entry.source_event_id: entry for entry, _ in entries}
    facts = await db.execute(
        select(SourceObject.source_object_id, archive.source_revision, archive.evidence)
        .join(archive, archive.source_record_id == SourceObject.source_record_id)
        .where(
            SourceObject.source_product == ref["source_product"],
            SourceObject.source_tenant_id == ref["source_tenant_id"],
            SourceObject.connector_id == ref["connector_id"],
            SourceObject.source_kind == "alert",
            SourceObject.source_object_id.in_(items.keys()),
            archive.source_revision.in_({1, first.source_revision}),
        )
    )
    for key, revision, evidence in facts:
        entry = items[key]
        if entry.source_revision == revision:
            # 兼容只有旧事件快照的已归档记录。
            merged = {e["sampleKey"]: e for e in entry.signature_evidence if "sampleKey" in e}
            merged.update({e["sampleKey"]: e for e in evidence})
            entry.signature_evidence = list(merged.values())[:32]
    return ProbeTimeline(entries, bool(reasons), tuple(reasons))


async def read_source_timeline(
    source_record_id: str, *, session_factory=None
) -> ProbeTimeline | None:
    factory = session_factory or get_session_factory()
    async with asyncio.timeout(TIMELINE_TIMEOUT_S), factory() as db:
        current = await db.get(SourceObject, source_record_id)
        if (
            not current
            or current.source_product not in PROBE_PRODUCTS
            or current.source_kind != "alert"
        ):
            return None
        ref = {
            k: getattr(current, k)
            for k in ("source_product", "source_tenant_id", "connector_id", "source_object_id")
        }
        return await _read_scoped(db, ref, current=current)


async def read_probe_timeline(event_id: str, *, session_factory=None) -> ProbeTimeline | None:
    """返回锚点和最多 20 条关联记录。数据库不可用与空时间线分开处理。"""
    factory = session_factory or get_session_factory()
    async with asyncio.timeout(TIMELINE_TIMEOUT_S), factory() as db:
        return await _read(db, event_id)
