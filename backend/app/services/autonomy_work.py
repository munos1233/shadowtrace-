"""事务内登记，网关在独立任务中消费。重启、重复回执和竞争消费共享业务键。"""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.contracts import get_endpoint_disposition_port, get_telemetry_evidence_port
from app.core.config import get_settings
from app.core.probe_access import probe_access_policy
from app.db import models as orm
from app.db.models.autonomy import AutonomyWork
from app.db.session import get_session_factory
from app.models.behavior_observation import (
    BehaviorObservation,
    BehaviorObservationProvenance,
    BehaviorObservationSourceRef,
)
from app.models.enums import EventStatus, FinalVerdict, Severity
from app.models.ids import report_id_for_event
from app.models.report import InvestigationReport, ReportSection
from app.services.auto_investigate_policy import _normalized_snapshot
from app.services.behavior_observation_service import BehaviorObservationService
from app.services.fleet_circuit_breaker import outcome
from app.services.probe_autonomy import APP, READ, STRONG, principal, values

logger = logging.getLogger(__name__)


async def schedule(
    db: AsyncSession, event_id: str, kind: str, anchor: str = "", **data: Any
) -> None:
    await db.execute(
        insert(AutonomyWork)
        .values(
            key=kind + ":" + (anchor or event_id),
            event_id=event_id,
            kind=kind,
            state="ready",
            data=data,
        )
        .on_conflict_do_nothing()
    )


async def reversal(db: AsyncSession, event_id: str, reason: str) -> None:
    if get_settings().probe_autonomy_enabled:
        await schedule(db, event_id, "reverse", reason=reason)


async def withdraw_case(db: AsyncSession, case: Any) -> None:
    if not get_settings().probe_autonomy_enabled:
        return
    for event in await db.scalars(
        select(orm.SecurityEvent).where(
            orm.SecurityEvent.event_id.in_(case.security_event_ids or [])
        )
    ):
        ref = event.creation_source_ref
        if (
            ref.get("connector_id") == case.device_id
            and ref.get("source_tenant_id") == case.source_tenant_id
        ):
            await reversal(db, event.event_id, "case_withdrawn")


async def plan(
    db: AsyncSession, event: orm.SecurityEvent, assessment: dict[str, Any] | None = None
) -> None:
    cfg = get_settings()
    if not cfg.probe_autonomy_enabled or event.severity not in {"high", "critical"}:
        return
    if assessment:
        assessment = {
            k: assessment[k]
            for k in ("engine", "request", "conclusion", "gaps", "model")
            if k in assessment
        }
    ev = _normalized_snapshot(event).get("probe_policy_evidence") or {}
    if ev.get("complete") and ev.get("reason") in STRONG:
        # 初次告警的缺省置信度为零。等待真实评分事务触发，不能提前耗掉唯一送审键。
        if not event.confidence and not assessment:
            return
        await schedule(db, event.event_id, "control", assessment=assessment or {})
    elif (
        cfg.readonly_review_enabled
        and (assessment or {}).get("engine") != "risk"
        and ev.get("reason")
        in {
            "weak_attribution",
            "insufficient_evidence",
            "aggregate_without_attribution",
            "ioc_without_verified_identity",
            "rule_without_verified_identity",
        }
    ):
        await schedule(db, event.event_id, "investigate", assessment=assessment or {})


async def propose(db: AsyncSession, job: AutonomyWork, event: orm.SecurityEvent) -> str:
    from app.api.v1.deps import get_approval_engine
    from app.services.action_draft_service import ActionDraftService, manual_operation_hint

    cfg = get_settings()
    if (
        not cfg.probe_autonomy_enabled
        or event.closed_at
        or (await db.get(AutonomyWork, "reverse:" + event.event_id)) is not None
    ):
        return "cancelled"
    tenant = event.creation_source_ref["source_tenant_id"]
    did = event.creation_source_ref["connector_id"]
    who = principal(tenant)
    policy = probe_access_policy()
    if not policy or not policy.can(who, "respond", did):
        return "manual"
    allowed = values(cfg.probe_autonomy_operations)
    device = get_endpoint_disposition_port().get_session_manager().get_session(did)
    if not device or not device.connected:
        raise ValueError("device_offline")
    if job.data.get("assessment", {}).get("fact"):
        from app.services.probe_autonomy import effective_event

        event = await effective_event(db, event, job.data["assessment"]["fact"])
    norm = _normalized_snapshot(event)
    assessment = job.data.get("assessment", {})
    params: dict[str, Any] = {}
    target_type, target = "host", did
    if job.kind == "investigate":
        if assessment.get("engine") == "model":
            op = assessment.get("request")
            if op not in READ:
                return "manual"
        else:
            op = "GET_HOST_ISOLATION" if event.event_type == "A3_NETWORK" else "COLLECT_EVIDENCE"
        if op == "COLLECT_EVIDENCE":
            params = {"kind": "processes"}
    elif (norm.get("probe_policy_evidence") or {}).get("reason") == "canary_observed":
        if "ISOLATE_HOST" in allowed:
            op = "ISOLATE_HOST"
        else:
            op = "QUARANTINE_FILE"
            params = norm.get("staged_object") or {}
            target_type, target = "file", params.get("path", "")
    elif event.event_type == "A2_FILE":
        op = "UPDATE_WATCH_DIRS"
        target_type, target = "file", norm.get("watch_directory", "")
        params = {"dirs": [target], "mode": "ADD"}
    elif event.event_type == "A8_HAP_PERM" and norm.get("sensor") in {"CAMERA", "MICROPHONE"}:
        if "SET_DISABLE_POLICY" in allowed:
            op = "SET_DISABLE_POLICY"
            params = {"permissionName": "ohos.permission." + norm["sensor"], "isDisable": True}
        else:
            op = "SET_MUTE_POLICY"
            params = {"callerType": norm["sensor"], "isMute": True}
    else:
        op = APP
        denial, params = manual_operation_hint(op, event, device)
        if denial:
            return "manual"
        target_type, target = "process", params["bundleName"]
    if op not in allowed:
        return "manual"
    service = ActionDraftService(get_session_factory(), await get_approval_engine())
    args = dict(
        event_id=event.event_id,
        device_id=did,
        operation_code=op,
        target_type=target_type,
        target=target,
        parameters=params,
        principal=who,
        access_policy=policy,
        reason="策略复核 " + cfg.probe_autonomy_version,
        request_id=job.key,
        autonomy=assessment,
    )
    preview = await service.create_draft(**args, preview_only=True)
    created = await service.create_draft(**args, preview_hash=preview["preview"]["preview_hash"])
    job.data = {**job.data, "action": created["action_id"]}
    return "submitted"


async def receipt_work(
    db: AsyncSession, box: orm.DispositionOutbox, action: orm.Action, record: Any, reason: str
) -> None:
    if not action.auto_execute and action.action_category != "rollback":
        return
    approval = await get_endpoint_disposition_port().latest_approval(db, action)
    detail = (approval.detail or {}).get("autonomy") if approval else None
    if not detail:
        return
    successful = bool(record and record.verified and action.status == "success")
    recovery = action.action_category == "rollback"
    readonly = action.tool_name in READ
    data: dict[str, Any] = {"action": action.action_id, "reason": reason, "binding": detail}
    if successful and readonly:
        step = record.results[0]
        evidence = step.get("evidence") or {}
        fields = {
            k: evidence[k]
            for k in ("kind", "artifactId", "sha256", "partial", "bytes", "state", "isolated")
            if k in evidence
        }
        fields.update(
            device_id=detail["device"],
            operation=action.tool_name,
            event_id=action.event_id,
            command_id=record.command_id,
            verified=True,
        )
        digest = hashlib.sha256(json.dumps(fields, sort_keys=True).encode()).hexdigest()
        stamp = datetime.now(UTC)
        fact = BehaviorObservation(
            observation_id="obs-" + digest[:32],
            source_tenant_id=detail["tenant"],
            detection_scope_id=detail["device"],
            source_ref=BehaviorObservationSourceRef(
                source_product=(action.disposition_source_ref or {})["source_product"],
                connector_id=detail["device"],
                source_kind="receipt",
                source_object_id=record.command_id,
                source_object_type="probe-readback",
                source_revision=1,
            ),
            observed_at=stamp,
            ingested_at=stamp,
            action="probe_readback",
            category="evidence",
            normalized_attributes=fields,
            content_hash=digest,
            observation_hash=digest,
            idempotency_key="probe-read:" + record.command_id,
            provenance=BehaviorObservationProvenance(
                source_record_id=box.source_record_id,
                raw_payload_hash=digest,
                projection_engine="verified_receipt_v1",
            ),
        )
        saved = await BehaviorObservationService(get_session_factory()).persist_in_session(db, fact)
        data["fact"] = saved.observation_id
    if recovery and action.source_action_id:
        original = await db.get(orm.Action, action.source_action_id, with_for_update=True)
        if (
            successful
            and original
            and original.status == "success"
            and original.rollback_status == "pending"
        ):
            original.status = "rolled_back"
            original.rollback_status = "completed"
        elif original and not successful:
            original.rollback_status = "manual_required"
    kind = "failed" if not successful else "rollback" if recovery else "success"
    if not detail.get("manual_recovery"):
        await outcome(
            db, detail["tenant"], detail["device"], action.action_id, kind, detail["generation"]
        )
    purpose = (
        "manual"
        if not successful
        else "restored"
        if recovery
        else "reassess"
        if readonly
        else "verify"
    )
    if purpose == "manual":
        data["priority"] = "high"
    await schedule(db, action.event_id, purpose, action.action_id, **data)


async def reassess(db: AsyncSession, job: AutonomyWork, event: orm.SecurityEvent) -> str:
    fact = await db.get(orm.BehaviorObservation, job.data["fact"])
    binding = job.data["binding"]
    if (
        not fact
        or fact.connector_id != binding["device"]
        or fact.source_tenant_id != binding["tenant"]
        or fact.normalized_attributes.get("partial")
        or binding["source"] != event.current_primary_source_record_id
    ):
        return "manual"
    source = await db.get(orm.SourceObject, binding["source"])
    if not source:
        return "manual"
    current = source.normalized or {}
    port = get_telemetry_evidence_port()
    if current.get("withdrawn") is True or port.withdrawn(
        port.current_frame(current) or source.raw_payload
    ):
        await reversal(db, event.event_id, "verified_refutation")
        await schedule(
            db,
            event.event_id,
            "dismiss",
            fact=fact.observation_id,
            action=job.data["action"],
            binding=binding,
        )
        return "refuted"
    ev = current.get("probe_policy_evidence") or {}
    if ev.get("complete") is True and ev.get("reason") in STRONG:
        await schedule(
            db,
            event.event_id,
            "control",
            assessment={
                "engine": "verified_readback",
                "conclusion": "suspicious",
                "fact": fact.observation_id,
            },
        )
        return "escalated"
    return "manual"


async def source_updated(
    db: AsyncSession, event: orm.SecurityEvent, source: orm.SourceObject
) -> None:
    """回执先到时，仅在同一来源出现新的明确结论后唤醒一次。"""
    if (
        not get_settings().probe_autonomy_enabled
        or event.current_primary_source_record_id != source.source_record_id
    ):
        return
    ref = event.creation_source_ref or {}
    if not all(
        ref.get(key) and ref[key] == getattr(source, key)
        for key in (
            "source_product",
            "source_tenant_id",
            "connector_id",
            "source_kind",
            "source_object_id",
        )
    ):
        return
    norm = source.normalized or {}
    ev = norm.get("probe_policy_evidence") or {}
    port = get_telemetry_evidence_port()
    negative = norm.get("withdrawn") is True or port.withdrawn(
        port.current_frame(norm) or source.raw_payload
    )
    if negative:
        await reversal(db, event.event_id, "late_counterevidence")
    if event.closed_at or not (
        negative or (ev.get("complete") is True and ev.get("reason") in STRONG)
    ):
        return
    tasks = await db.scalars(
        select(AutonomyWork)
        .where(
            AutonomyWork.event_id == event.event_id,
            AutonomyWork.kind == "reassess",
            AutonomyWork.state == "manual",
        )
        .with_for_update(skip_locked=True)
    )
    for task in tasks:
        if task.data.get("late_recheck") or task.data.get("error"):
            continue
        task.data = {**task.data, "late_recheck": True}
        task.state = "ready"
        task.due = func.now()


async def finish(event: orm.SecurityEvent, job: AutonomyWork) -> str:
    from app.api.v1.deps import get_event_service, get_state_machine

    service = await get_event_service()
    machine = await get_state_machine()
    dismiss = job.kind == "dismiss"
    verdict = FinalVerdict.FALSE_POSITIVE if dismiss else FinalVerdict.CONFIRMED_THREAT
    path = [
        EventStatus.NEW,
        EventStatus.TRIAGING,
        EventStatus.COLLECTING_EVIDENCE,
        EventStatus.ANALYZING,
        EventStatus.SCORING,
        EventStatus.REPORTING,
    ]
    actor = "probe-policy:" + get_settings().probe_autonomy_subject
    if event.closed_at:
        return "closed"
    if event.status not in path or event.final_verdict not in ("none", verdict.value):
        return "manual"
    for target in path[path.index(EventStatus(event.status)) + 1 :]:
        await machine.transition(event.event_id, target, operator=actor, reason=job.key)
    await service.set_final_verdict(event.event_id, verdict, operator=actor)
    summary = "反证核实，排除误报" if dismiss else "强证据命中，探针已确认应用管控生效"
    if not await service.get_report(event_id=event.event_id):
        await service.upsert_report(
            InvestigationReport(
                report_id=report_id_for_event(event.event_id),
                event_id=event.event_id,
                title=event.title,
                summary=summary,
                final_verdict=verdict,
                risk_score=event.risk_score,
                severity=Severity(event.severity),
                generated_by=actor,
                generated_at=datetime.now(UTC),
                sections=[
                    ReportSection(
                        key="verification",
                        title="复核依据",
                        content=summary,
                        data={
                            "action": job.data.get("action"),
                            "fact": job.data.get("fact"),
                            "rule": job.data.get("binding", {}).get("rule"),
                        },
                    )
                ],
            )
        )
    await machine.transition(event.event_id, EventStatus.CLOSED, operator=actor, reason=job.key)
    return "closed"


async def process(db: AsyncSession, job: AutonomyWork) -> str:
    event = await db.get(orm.SecurityEvent, job.event_id)
    if not event:
        return "cancelled"
    if job.kind == "reverse":
        from app.api.v1.deps import get_rollback_service

        service = await get_rollback_service()
        results = await service.rollback_event(
            event.event_id,
            get_settings().probe_autonomy_subject,
            job.data["reason"],
            automated=True,
        )
        if any(r.warning and not r.rollback_action_id for r in results):
            return "manual"
        return "compensating" if results else "no_effect"
    if job.kind in {"investigate", "control"}:
        return await propose(db, job, event)
    if job.kind == "restored":
        return "verified"
    if job.kind == "manual":
        return "manual"
    action = await db.get(orm.Action, job.data["action"]) if job.data.get("action") else None
    if job.kind != "dismiss" and (
        not action
        or action.status != "success"
        or action.effect_verification_status != "readback_verified"
    ):
        return "manual"
    if job.kind == "reassess":
        return await reassess(db, job, event)
    if job.kind == "verify":
        if await db.get(AutonomyWork, "reverse:" + event.event_id):
            await schedule(
                db, event.event_id, "reverse", "late:" + job.data["action"], reason="late_success"
            )
            return "reversed"
        if not action or action.tool_name != APP:
            # 查询、扩展监听和副本隔离不构成对威胁已消除的证明。
            return "manual"
    if await db.scalar(
        select(orm.Action.action_id)
        .where(
            orm.Action.event_id == event.event_id,
            orm.Action.status.not_in(("success", "superseded", "rejected", "rolled_back")),
        )
        .limit(1)
    ):
        return "manual"
    await validate_closure(
        db, event, "probe-policy:" + get_settings().probe_autonomy_subject, job.key, preflight=True
    )
    return await finish(event, job)


async def drain(factory: Any, limit: int = 8) -> int:
    count = 0
    for _ in range(limit):
        async with factory() as db, db.begin():
            job = await db.scalar(
                select(AutonomyWork)
                .where(AutonomyWork.state == "ready", AutonomyWork.due <= func.clock_timestamp())
                .order_by(AutonomyWork.due)
                .limit(1)
                .with_for_update(skip_locked=True)
            )
            if not job:
                break
            count += 1
            try:
                async with db.begin_nested():
                    state = await process(db, job)
            except Exception as error:
                await db.refresh(job)
                logger.exception("自治任务执行未完成 %s", job.key)
                attempts = job.data.get("attempts", 0) + 1
                job.data = {**job.data, "attempts": attempts, "error": type(error).__name__}
                job.due = await db.scalar(select(func.clock_timestamp())) + timedelta(
                    seconds=2**attempts
                )
                state = "manual" if attempts >= 4 else "ready"
            job.state = state
            if state == "manual":
                job.data = {**job.data, "priority": "high"}
                db.add(
                    orm.EventAuditLog(
                        event_id=job.event_id,
                        operator="probe-policy",
                        from_status=None,
                        to_status=None,
                        reason="高优人工复核 " + job.key,
                    )
                )
    return count


async def reverse_facts(db: AsyncSession, rows: list[orm.BehaviorObservation]) -> None:
    for fact in rows:
        attrs = fact.normalized_attributes or {}
        if not (
            attrs.get("withdrawn") is True
            or get_telemetry_evidence_port().projection_denial(attrs)
            in {"identity_conflict", "exec_attempt_only"}
        ):
            continue
        ref = orm.SecurityEvent.creation_source_ref
        for eid in await db.scalars(
            select(orm.SecurityEvent.event_id).where(
                ref["source_tenant_id"].as_string() == fact.source_tenant_id,
                ref["connector_id"].as_string() == fact.connector_id,
                ref["source_product"].as_string() == fact.source_product,
                ref["source_kind"].as_string() == fact.source_kind,
                ref["source_object_id"].as_string() == fact.source_object_id,
            )
        ):
            await reversal(db, eid, "late_counterevidence")


async def validate_closure(
    db: AsyncSession,
    event: orm.SecurityEvent,
    actor: str,
    key: str | None,
    *,
    preflight: bool = False,
) -> None:
    from app.services.probe_autonomy import bound_primary, evidence_hash, policy_hash, refuted

    cfg = get_settings()
    job = await db.get(AutonomyWork, key) if key else None
    if (
        not cfg.probe_autonomy_enabled
        or actor != "probe-policy:" + cfg.probe_autonomy_subject
        or not job
        or job.event_id != event.event_id
        or job.kind not in ("dismiss", "verify")
        or job.state != "ready"
    ):
        raise ValueError("invalid autonomous closure")
    binding = job.data["binding"]
    action = await db.get(orm.Action, job.data["action"])
    source = await db.get(orm.SourceObject, binding["source"])
    if (
        not action
        or action.event_id != event.event_id
        or action.status != "success"
        or action.effect_verification_status != "readback_verified"
        or not action.auto_execute
        or not source
        or not await bound_primary(db, event)
        or binding["source"] != event.current_primary_source_record_id
        or binding["config"] != policy_hash()
        or action.rollback_status
    ):
        raise ValueError("stale closure")
    access = probe_access_policy()
    if not access or not access.can(principal(binding["tenant"]), "respond", binding["device"]):
        raise ValueError("scope revoked")
    current = source.normalized or {}
    port = get_telemetry_evidence_port()
    withdrawn = current.get("withdrawn") is True or port.withdrawn(
        port.current_frame(current) or source.raw_payload
    )
    if job.kind == "dismiss":
        if (
            not withdrawn
            or (not preflight and event.final_verdict != "false_positive")
            or action.tool_name not in READ
        ):
            raise ValueError("no confirmed counterevidence")
    elif (
        await refuted(db, event, source)
        or (not preflight and event.final_verdict != "confirmed_threat")
        or action.tool_name != APP
        or evidence_hash(current.get("probe_policy_evidence", {})) != binding["evidence_hash"]
        or await db.get(AutonomyWork, "reverse:" + event.event_id) is not None
    ):
        raise ValueError("control refuted")
    if await db.scalar(
        select(orm.Action.action_id)
        .where(
            orm.Action.event_id == event.event_id,
            orm.Action.status.not_in(("success", "rejected", "superseded", "rolled_back")),
        )
        .limit(1)
    ):
        raise ValueError("execution pending")
