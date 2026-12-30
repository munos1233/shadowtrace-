"""仅补偿经过回执共识、未被其他设备操作覆盖的同一对象。"""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.contracts import get_endpoint_disposition_port, get_recovery_command_port
from app.core.config import get_settings
from app.core.probe_access import event_is_in_scope, probe_access_policy, probe_action_digest
from app.db import models as orm
from app.db.models.autonomy import AutonomyWork
from app.models.approval import ApprovalDecision, ApprovalDecisionKind
from app.models.ids import new_action_id
from app.models.rollback_result import RollbackResult
from app.services.action_mapper import action_from_orm
from app.services.autonomy_work import schedule
from app.services.fleet_circuit_breaker import reserve
from app.services.probe_autonomy import (
    READ,
    RESTORE,
    REVERSIBLE,
    bind,
    policy_hash,
    record_decision,
    tier,
    values,
)


async def eligible_source(
    db: AsyncSession, row: orm.Action, did: str
) -> orm.DispositionOutbox | None:
    if (
        row.status != "success"
        or row.action_category != "response"
        or row.execution_phase != "immediate"
        or row.effect_verification_status != "readback_verified"
        or row.writeback_status != "confirmed"
        or row.source_action_id
        or row.superseded_by_revision
        or row.tool_name not in REVERSIBLE | RESTORE
        or tier(row.tool_name) not in {"auto_rollback", "approval_required_restore"}
    ):
        return None
    port = get_endpoint_disposition_port()
    approval = await port.latest_approval(db, row)
    if not approval or approval.detail.get("probe_action_sha256") != probe_action_digest(row):
        return None
    box = await db.scalar(
        select(orm.DispositionOutbox).where(
            orm.DispositionOutbox.action_id == row.action_id,
            orm.DispositionOutbox.probe_device_id == did,
            orm.DispositionOutbox.latest_writeback_status == "confirmed",
            orm.DispositionOutbox.superseded_by_disposition_id.is_(None),
        )
    )
    device = port.get_session_manager().get_session(did)
    if (
        not box
        or not device
        or not device.connected
        or not await port.recovery_current(db, device, box, row.tool_name)
    ):
        return None
    return box


async def can_deliver(db: AsyncSession, row: orm.Action, did: str) -> bool:
    source = await db.get(orm.Action, row.source_action_id)
    if (
        not source
        or source.event_id != row.event_id
        or source.rollback_status != "pending"
        or source.disposition_source_ref != row.disposition_source_ref
        or source.target != row.target
        or source.target_type != row.target_type
    ):
        return False
    box = await eligible_source(db, source, did)
    return bool(box and inverse(source, box) == (row.tool_name, row.parameters))


async def recovery_view(
    db: AsyncSession, event: orm.SecurityEvent, row: orm.Action
) -> orm.SecurityEvent:
    """补证后执行的应用管控按原批准身份解除，不从已撤回的告警推断目标。"""
    from app.services.probe_autonomy import evidence_hash

    source = await db.get(orm.Action, row.source_action_id)
    if not source or source.event_id != event.event_id:
        return event
    approval = await get_endpoint_disposition_port().latest_approval(db, source)
    detail = (approval.detail or {}) if approval else {}
    ev = detail.get("approved_application_evidence")
    if not ev or evidence_hash(ev) != detail.get("autonomy", {}).get("evidence_hash"):
        return event
    view = orm.SecurityEvent(**{k: v for k, v in vars(event).items() if not k.startswith("_")})
    view.raw_alert_snapshot = {"normalized": {"probe_policy_evidence": ev}}
    return view


def inverse(row: orm.Action, box: orm.DispositionOutbox) -> tuple[str, dict[str, Any]] | None:
    if row.tool_name == "ISOLATE_HOST":
        return "RELEASE_HOST_ISOLATION", {}
    if row.tool_name == "QUARANTINE_FILE" and box.probe_command_id:
        return "RESTORE_QUARANTINED_FILE", {
            **row.parameters,
            "quarantineId": hashlib.sha256(box.probe_command_id.encode()).hexdigest(),
        }
    result = get_recovery_command_port().build_recovery_operation(
        row.tool_name, row.parameters, previous_ioc_snapshot=None
    )
    if not result:
        return None
    return result["op"], result["params"]


async def enqueue(
    service: Any, db: AsyncSession, row: orm.Action, actor: str, reason: str, automated: bool
) -> RollbackResult:
    cfg = get_settings()
    action_id = row.action_id
    ref = row.disposition_source_ref or {}
    tenant, did = ref.get("source_tenant_id", ""), ref.get("connector_id", "")
    policy = probe_access_policy()
    port = get_endpoint_disposition_port()
    event = await db.get(orm.SecurityEvent, row.event_id, with_for_update=True)

    async def reject(why: str) -> RollbackResult:
        if why != "record_only":
            await schedule(
                db, row.event_id, "manual", action_id, action=action_id, reason=why, priority="high"
            )
        db.add(
            orm.EventAuditLog(
                event_id=row.event_id, operator=actor, reason=f"rollback {action_id} {why}"
            )
        )
        return RollbackResult(action_id=action_id, warning=why)

    if (
        not event
        or not policy
        or policy.independent_review
        or not actor
        or not event_is_in_scope(ref, policy, frozenset({did}))
        or not event_is_in_scope(event.creation_source_ref, policy, frozenset({did}))
        or actor not in policy.subjects
        or did not in policy.subjects[actor].respond
        or cfg.block_live_action_execution
        or not cfg.allow_xdr_writeback
    ):
        return await reject("rollback_scope_denied")
    existing = await db.scalar(
        select(orm.Action).where(
            orm.Action.source_action_id == action_id, orm.Action.action_category == "rollback"
        )
    )
    if existing:
        return RollbackResult(
            action_id=action_id,
            rollback_action_id=existing.action_id,
            rollback_tool=existing.tool_name,
            rolled_back=row.status == "rolled_back",
            warning=None if row.status == "rolled_back" else existing.status,
        )
    if row.tool_name in READ:
        return await reject("record_only")
    original = await port.latest_approval(db, row)
    if automated and (
        not original
        or original.decision != "auto_approve"
        or not original.detail.get("autonomy")
        or not row.auto_execute
        or actor != cfg.probe_autonomy_subject
        or not cfg.probe_autonomy_enabled
        or not await db.get(AutonomyWork, "reverse:" + row.event_id)
        or row.tool_name in RESTORE
        and not cfg.probe_autonomy_restore
        or did in values(cfg.probe_autonomy_exempt_devices)
    ):
        return await reject("manual_restore_required")
    box = await eligible_source(db, row, did)
    if not box or box.source_record_id != event.current_primary_source_record_id:
        return await reject("unverified_or_superseded_effect")
    recovery = inverse(row, box)
    if not recovery:
        return await reject("not_invertible")
    op, params = recovery
    manager = port.get_session_manager()
    scope = await port.reviewed_scope(db, did, op, params)
    if not all(scope.values()):
        return await reject("target_unavailable")
    fingerprint = hashlib.sha256(("probe-recovery:" + action_id).encode()).hexdigest()
    rb = orm.Action(
        action_id=new_action_id(),
        event_id=row.event_id,
        plan_revision=row.plan_revision,
        action_fingerprint=fingerprint,
        action_category="rollback",
        source_action_id=action_id,
        action_name=op,
        tool_name=op,
        action_level="l3",
        execution_phase="immediate",
        target_type=row.target_type,
        target=row.target,
        parameters=params,
        status="approved",
        auto_execute=automated,
        reason=reason,
        execution_owner="xdr_managed",
        disposition_source_ref=ref,
        provider_name=row.provider_name,
        idempotency_key=fingerprint,
        writeback_required=True,
        writeback_applicable=True,
        writeback_readiness="ready",
    )
    generation = 0
    if automated:
        now = datetime.now(UTC)
        online = len(
            {
                d.device_id
                for d in manager.list_sessions()
                if d.device_id in policy.devices
                and d.connected
                and d.heartbeat_received_at
                and timedelta(0) <= now - d.heartbeat_received_at <= timedelta(seconds=90)
            }
        )
        denial, generation = await reserve(
            db, tenant, did, rb.action_id, mutating=True, online=online
        )
        if denial:
            return await reject(denial)
    engine = service._approval_engine
    db.add(rb)
    row.rollback_status = "pending"
    await db.flush()
    decision = ApprovalDecision(
        decision=ApprovalDecisionKind.AUTO_APPROVE
        if automated
        else ApprovalDecisionKind.REQUIRE_APPROVAL,
        rule_applied="counterevidence" if automated else "operator_rollback",
        reason=reason,
    )
    record = await engine._upsert_record(db, action_from_orm(rb), decision, 1)
    detail = {
        "tier": tier(row.tool_name),
        "policy": cfg.probe_autonomy_version,
        "config": policy_hash(),
        "device": did,
        "tenant": tenant,
        "rule": decision.rule_applied,
        "confidence": event.confidence,
        "ai": {},
        "source": box.source_record_id,
        "scope": scope,
        "generation": generation,
        "manual_recovery": not automated,
    }
    record.detail = {**record.detail, "source_record_id": box.source_record_id}
    principal = bind(record, rb, detail, actor)
    record.timeout_at = None
    await record_decision(db, rb, record, detail)
    db.add(
        orm.EventAuditLog(
            event_id=row.event_id,
            operator=actor,
            reason=f"rollback {action_id} -> {rb.action_id} {reason}",
        )
    )
    await db.flush()
    await engine._enqueue_manual_draft(db, rb, record, principal, record.decided_at)
    return RollbackResult(
        action_id=action_id,
        rollback_action_id=rb.action_id,
        rollback_tool=op,
        warning="awaiting_verified_receipt",
    )
