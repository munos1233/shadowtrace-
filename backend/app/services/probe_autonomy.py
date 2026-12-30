"""审批与网关共用的端侧自治准入。模型不提供设备、身份、路径或命令参数。"""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.contracts import (
    get_endpoint_disposition_port,
    get_operation_catalog_port,
    get_telemetry_evidence_port,
)
from app.core.auth import Principal
from app.core.config import get_settings
from app.core.probe_access import (
    event_is_in_scope,
    policy_version,
    probe_access_policy,
    probe_action_digest,
)
from app.db import models as orm
from app.db.models.autonomy import AutonomyWork, FleetState
from app.db.session import get_session_factory
from app.models.decision_record import DecisionRecord, DecisionStage
from app.models.investigation_intent import PRIMARY_LINK_ROLE
from app.services.auto_investigate_policy import _normalized_snapshot
from app.services.auto_response_policy import AutoResponsePolicyService
from app.services.decision_record_service import (
    DecisionRecordService,
    _record_hash,
    _record_hash_payload,
)
from app.services.fleet_circuit_breaker import reserve

APP = "ADD_APP_RUNNING_CONTROL_RULE"
READ = {"GET_HOST_ISOLATION", "COLLECT_EVIDENCE"}
REVERSIBLE = {APP, "SET_DISABLE_POLICY", "SET_MUTE_POLICY", "UPDATE_WATCH_DIRS"}
RESTORE = {"ISOLATE_HOST", "QUARANTINE_FILE"}
STRONG = {"executable_hash_match", "canary_observed", "direct_kernel_observation"}


def values(csv: str) -> set[str]:
    return {v.strip() for v in csv.split(",") if v.strip()}


def principal(tenant: str) -> Principal:
    return Principal(
        subject=get_settings().probe_autonomy_subject,
        tenant_id=tenant,
        roles=["disposition_operator"],
    )


def tier(op: str) -> str:
    return get_operation_catalog_port().reversibility_map().get(op, "irreversible")


def policy_hash() -> str:
    cfg = get_settings()
    data = {
        k: v for k, v in cfg.model_dump().items() if k.startswith(("probe_autonomy_", "fleet_"))
    }
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()


def policy_gate(
    event: orm.SecurityEvent, row: orm.Action, evidence: dict[str, Any], device: Any
) -> str:
    cfg = get_settings()
    op = row.tool_name
    verdict = AutoResponsePolicyService(cfg).evaluate_probe(event, link_role=PRIMARY_LINK_ROLE)
    if not verdict.eligible:
        return verdict.reason
    if (
        row.action_level not in {"l0", "l1", "l2", "l3"}
        or tier(op) == "irreversible"
        or op not in values(cfg.probe_autonomy_operations)
        or row.action_category != "response"
        or row.execution_phase != "immediate"
        or row.superseded_by_revision
        or row.execution_owner != "xdr_managed"
    ):
        return "operation_requires_operator"
    if device.device_id in values(cfg.probe_autonomy_exempt_devices):
        return "exempt_asset"
    norm = _normalized_snapshot(event)
    if norm.get("audit_only") or norm.get("source_event_name") == "COLLECTOR_GAP":
        return "audit_only"
    params = row.parameters or {}
    if op in READ and tier(op) == "readonly":
        if (
            row.target != device.device_id
            or row.target_type != "host"
            or (params != ({"kind": "processes"} if op == "COLLECT_EVIDENCE" else {}))
        ):
            return "unbound_read"
        return ""
    risk = (event.event_context_snapshot or {}).get("risk_assessment") or {}
    if risk.get("evidence_limited") or risk.get("pending_counterevidence"):
        return "risk_evidence_limited"
    if str(datetime.now(UTC).hour) not in values(cfg.probe_autonomy_utc_hours):
        return "outside_change_window"
    if (
        evidence.get("complete") is not True
        or evidence.get("reason") not in STRONG
        or evidence.get("attribution") not in {"direct_process", "direct_file"}
        or evidence.get("pending_counterevidence")
        or norm.get("pending_counterevidence")
        or not cfg.probe_autonomy_min_confidence <= event.confidence <= 1
    ):
        return "strong_evidence_required"
    boot = norm.get("boot_id") or (evidence.get("application") or {}).get("boot_id")
    if not boot or boot != device.boot_id:
        return "stale_boot"
    live = (device.disposition_json or {}).get("live") or {}
    if op in RESTORE and tier(op) == "approval_required_restore":
        if not (
            evidence.get("reason") == "canary_observed"
            and norm.get("ioc_rule_id") == "ransomware_canary"
            and "canary_observed" in values(cfg.probe_autonomy_hard_rules)
        ):
            return "hard_rule_required"
        if op == "ISOLATE_HOST":
            caps = (device.disposition_json or {}).get("operationCapabilities") or {}
            if (
                row.target != device.device_id
                or (caps.get("network") or {}).get("state") != "released"
            ):
                return "unbound_or_already_isolated"
        if op == "QUARANTINE_FILE" and (
            not params or params != norm.get("staged_object") or row.target != params.get("path")
        ):
            return "unbound_staged_file"
        return ""
    if op not in REVERSIBLE or tier(op) != "auto_rollback":
        return "manual_recovery_only"
    if op == APP:
        controls = [
            c for c in live.get("runningControls", []) if c.get("userId") == params.get("userId")
        ]
        if (
            len(controls) != 1
            or not isinstance(controls[0].get("appIds"), list)
            or params.get("appId") in controls[0]["appIds"]
            or params.get("allowRunning", False) is not False
            or evidence.get("independent_process") is not True
        ):
            return "application_baseline_unknown"
    elif op == "UPDATE_WATCH_DIRS":
        roots = live.get("watchedRoots")
        if (
            params.get("mode") != "ADD"
            or params.get("dirs") != [row.target]
            or not isinstance(roots, list)
            or row.target in roots
            or row.target != norm.get("watch_directory")
            or row.target not in values(cfg.probe_autonomy_watch_roots)
        ):
            return "watch_baseline_unknown"
    else:
        sensor = params.get("callerType") or str(params.get("permissionName", "")).split(".")[-1]
        if (
            row.target != device.device_id
            or sensor not in {"CAMERA", "MICROPHONE"}
            or sensor != norm.get("sensor")
            or live.get(sensor.lower() + "Disabled") is not False
            or params.get("isMute" if op == "SET_MUTE_POLICY" else "isDisable") is not True
        ):
            return "privacy_baseline_unknown"
    return ""


async def bound_primary(db: AsyncSession, event: orm.SecurityEvent) -> bool:
    from sqlalchemy import select

    from app.models.investigation_intent import PROVISIONAL_LINK_ROLE

    link = orm.SourceEventLink
    roles = (
        await db.execute(
            select(link.source_record_id, link.role).where(
                link.event_id == event.event_id,
                link.role.in_((PRIMARY_LINK_ROLE, PROVISIONAL_LINK_ROLE)),
            )
        )
    ).all()
    if len(roles) != 1 or roles[0].source_record_id != event.current_primary_source_record_id:
        return False
    if roles[0].role == PRIMARY_LINK_ROLE:
        return True
    # OHOS 独立告警先于父案件入库，只有唯一、未迁移且双向绑定的原始告警可独立决策。
    ref = event.creation_source_ref or {}
    source = await db.get(orm.SourceObject, roles[0].source_record_id)
    norm = source.normalized if source else {}
    return bool(
        event.source_type == "ohos_probe"
        and ref.get("source_product") == "ohos_edr_probe"
        and ref.get("source_kind") == "alert"
        and source
        and norm
        and norm.get("hostname") == ref.get("connector_id")
        and (source.raw_payload or {}).get("deviceId") == ref.get("connector_id")
        and norm.get("boot_id")
        and norm["boot_id"] == _normalized_snapshot(event).get("boot_id")
        and all(
            ref.get(k) and getattr(source, k) == ref[k]
            for k in (
                "source_product",
                "source_tenant_id",
                "connector_id",
                "source_kind",
                "source_object_id",
            )
        )
    )


async def refuted(db: AsyncSession, event: orm.SecurityEvent, source: orm.SourceObject) -> bool:
    from app.services.readonly_review import source_readiness

    norm = source.normalized or {}
    port = get_telemetry_evidence_port()
    ready = await source_readiness(db, event)
    return bool(
        not await bound_primary(db, event)
        or norm.get("withdrawn")
        or port.withdrawn(port.current_frame(norm) or source.raw_payload)
        or norm.get("pending_counterevidence")
        or ready.conflict
        or (norm.get("source_event_name") == "PROC_EXEC" and port.projection_denial(norm))
    )


async def authorize(
    db: AsyncSession,
    event: orm.SecurityEvent,
    row: orm.Action,
    assessment: dict[str, Any],
    eligible: bool,
) -> tuple[str, dict[str, Any]]:
    from app.services.readonly_review import source_readiness

    cfg = get_settings()
    ref = event.creation_source_ref
    did = ref.get("connector_id", "")
    tenant = ref.get("source_tenant_id", "")
    norm = _normalized_snapshot(event)
    ev = norm.get("probe_policy_evidence") or {}
    detail = {
        "tier": tier(row.tool_name),
        "policy": cfg.probe_autonomy_version,
        "config": policy_hash(),
        "device": did,
        "tenant": tenant,
        "rule": str(ev.get("reason", ""))[:80],
        "confidence": event.confidence,
        "ai": {
            "engine": assessment.get("engine", "rule"),
            "conclusion": assessment.get("conclusion", "none"),
            "gaps": assessment.get("gaps", [])[:8],
        },
        "source": event.current_primary_source_record_id,
        "fact": assessment.get("fact"),
        "evidence_hash": evidence_hash(ev),
    }
    port = get_endpoint_disposition_port()
    access = probe_access_policy()
    who = principal(tenant)
    if (
        not eligible
        or not access
        or access.independent_review
        or not event_is_in_scope(ref, access, access.grants_for(who).respond)
        or not event_is_in_scope(row.disposition_source_ref, access, frozenset({did}))
        or (row.tool_name == "COLLECT_EVIDENCE" and not access.can(who, "evidence", did))
    ):
        return "grant_required", detail
    manager = port.get_session_manager()
    device = manager.get_session(did)
    if not device:
        return "no_device", detail
    denial = policy_gate(event, row, ev, device)
    if denial:
        return denial, detail
    source = (
        await db.get(orm.SourceObject, event.current_primary_source_record_id)
        if detail["source"]
        else None
    )
    if (
        not source
        or any(
            getattr(source, k) != ref.get(k)
            or ref.get(k) != (row.disposition_source_ref or {}).get(k)
            for k in (
                "source_product",
                "source_tenant_id",
                "connector_id",
                "source_kind",
                "source_object_id",
            )
        )
        or (await db.get(AutonomyWork, "reverse:" + row.event_id)) is not None
    ):
        return "source_changed", detail
    current = source.normalized or {}
    if any(
        current.get(key) != norm.get(key) for key in ("watch_directory", "staged_object", "sensor")
    ):
        return "source_target_changed", detail
    if await refuted(db, event, source):
        return "withdrawn", detail
    if row.tool_name not in READ:
        readiness = await source_readiness(db, event)
        if (
            readiness.conflict
            or (readiness.expected and not readiness.ready)
            or current.get("probe_policy_evidence") != ev
            or assessment.get("conclusion") in {"benign", "likely_benign"}
            or norm.get("representative_sources_ready") is False
        ):
            return "counterevidence_pending", detail
    catalog = get_operation_catalog_port()
    target = f"{row.target_type}:{row.target}"
    operations, ioc = catalog.command_body(
        row.tool_name, row.parameters or {}, target, generated_version="autonomy-preview"
    )
    denial = port.dispatch_rejection(
        event,
        row,
        SimpleNamespace(
            probe_command_id="autonomy-preview",
            probe_command_body={"operations": operations, "iocUpdate": ioc},
            command_payload={
                "operation_params": {
                    "entity_action_code": row.tool_name,
                    "canonical_target": target,
                }
            },
        ),
        device,
    )
    if denial:
        return str(denial), detail
    scope = await port.reviewed_scope(db, did, row.tool_name, row.parameters or {}, device)
    if not all(scope.values()) or access is not probe_access_policy():
        return "scope_changed", detail
    detail.update(boot=device.boot_id, scope=scope)
    now = datetime.now(UTC)
    online = len(
        {
            d.device_id
            for d in manager.list_sessions()
            if d.device_id in access.devices
            and d.connected
            and d.heartbeat_received_at
            and timedelta(0) <= now - d.heartbeat_received_at <= timedelta(seconds=90)
        }
    )
    reason, generation = await reserve(
        db, tenant, did, row.action_id, mutating=row.tool_name not in READ, online=online
    )
    detail["generation"] = generation
    return reason, detail


async def record_decision(
    db: AsyncSession, row: orm.Action, record: orm.ApprovalRecordORM, detail: dict[str, Any]
) -> None:
    code = (record.detail or {})["rule_applied"]
    decision = DecisionRecord(
        record_id="dec-" + uuid4().hex,
        event_id=row.event_id,
        actor=record.operator or "probe-policy",
        stage=DecisionStage.RESPONSE,
        selected={
            **detail,
            "action_id": row.action_id,
            "operation": row.tool_name,
            "decision": record.decision,
        },
        reason_codes=[code, detail["rule"]],
        decision_summary=f"{row.tool_name} / {detail['tier']} / {code}",
        rule_version=detail["policy"],
        confidence=detail["confidence"],
        idempotency_key="autonomy:" + record.approval_id,
        created_at=datetime.now(UTC),
    )
    decision.record_hash = _record_hash(_record_hash_payload(decision))
    svc = DecisionRecordService(get_session_factory())
    await svc.persist_in_session(db, decision)
    if record.decision == "auto_approve":
        await svc.assert_auto_disposition_allowed(row.event_id, session=db)


def bind(
    record: orm.ApprovalRecordORM, row: orm.Action, detail: dict[str, Any], actor: str
) -> Principal:
    scope = (record.detail or {}).get("reviewed_scope") or {}
    if (
        not all(scope.values())
        or scope != detail["scope"]
        or scope.get("revocation_version") != policy_version()
    ):
        raise ValueError("approval scope changed")
    now = datetime.now(UTC)
    record.decided_at = now
    record.operator = actor
    freeze = get_endpoint_disposition_port().approval_freeze(
        approved_at_ms=int(now.timestamp() * 1000),
        business_ttl_seconds=int(get_settings().approval_timeout_minutes) * 60,
        **scope,
    )
    freeze["approval_id"] = record.approval_id
    record.detail = {
        **(record.detail or {}),
        "autonomy": detail,
        "approval_freeze": freeze,
        "probe_action_sha256": probe_action_digest(row),
        "idempotency": {"operation": "approve", "payload_hash": probe_action_digest(row)},
    }
    return Principal(subject=actor, tenant_id=detail["tenant"])


async def still_allowed(db: AsyncSession, row: orm.Action, detail: dict[str, Any]) -> bool:
    cfg = get_settings()
    if cfg.block_live_action_execution or not cfg.allow_xdr_writeback:
        return False
    if detail.get("manual_recovery"):
        return True
    state = await db.get(FleetState, detail["tenant"], with_for_update=True)
    if (
        not state
        or state.reason
        or state.generation != detail["generation"]
        or policy_hash() != detail["config"]
        or not get_settings().probe_autonomy_enabled
    ):
        return False
    if row.action_category == "rollback":
        return True
    event = await db.get(orm.SecurityEvent, row.event_id)
    if (
        not event
        or event.closed_at
        or event.current_primary_source_record_id != detail["source"]
        or (await db.get(AutonomyWork, "reverse:" + row.event_id)) is not None
    ):
        return False
    source = await db.get(orm.SourceObject, detail["source"])
    if not source or await refuted(db, event, source):
        return False
    current = source.normalized or {}
    try:
        event = await effective_event(db, event, detail.get("fact"))
    except ValueError:
        return False
    if row.tool_name not in READ:
        from app.services.readonly_review import source_readiness

        readiness = await source_readiness(db, event)
        if (readiness.expected and not readiness.ready) or current.get(
            "representative_sources_ready"
        ) is False:
            return False
    ev = _normalized_snapshot(event).get("probe_policy_evidence", {})
    if any(
        current.get(k) != _normalized_snapshot(event).get(k)
        for k in ("watch_directory", "staged_object", "sensor")
    ):
        return False
    if current.get("withdrawn") or evidence_hash(ev) != detail.get("evidence_hash"):
        return False
    if row.tool_name not in READ and current.get("probe_policy_evidence") != ev:
        return False
    device = get_endpoint_disposition_port().get_session_manager().get_session(detail["device"])
    return bool(device and not policy_gate(event, row, ev, device))


def evidence_hash(evidence: dict[str, Any]) -> str:
    return hashlib.sha256(json.dumps(evidence, sort_keys=True).encode()).hexdigest()


async def effective_event(
    db: AsyncSession, event: orm.SecurityEvent, fact_id: str | None
) -> orm.SecurityEvent:
    """补证只生成瞬时决策视图，不覆盖冻结告警或旧观察。"""
    if not fact_id:
        return event
    fact = await db.get(orm.BehaviorObservation, fact_id)
    source = await db.get(orm.SourceObject, event.current_primary_source_record_id)
    if (
        not fact
        or not source
        or fact.action != "probe_readback"
        or fact.normalized_attributes.get("event_id") != event.event_id
        or fact.normalized_attributes.get("verified") is not True
        or fact.normalized_attributes.get("partial")
        or fact.provenance.get("source_record_id") != event.current_primary_source_record_id
        or fact.connector_id != source.connector_id
        or fact.source_tenant_id != source.source_tenant_id
    ):
        raise ValueError("unbound evidence")
    from sqlalchemy import select

    read = await db.scalar(
        select(orm.Action)
        .join(orm.DispositionOutbox, orm.Action.action_id == orm.DispositionOutbox.action_id)
        .where(
            orm.DispositionOutbox.probe_command_id == fact.normalized_attributes["command_id"],
            orm.DispositionOutbox.probe_device_id == fact.connector_id,
            orm.Action.event_id == event.event_id,
            orm.Action.tool_name.in_(READ),
            orm.Action.status == "success",
            orm.Action.effect_verification_status == "readback_verified",
        )
    )
    if not read:
        raise ValueError("readback no longer verified")
    norm = source.normalized or {}
    old = _normalized_snapshot(event)
    if (
        not old.get("boot_id")
        or old.get("boot_id") != norm.get("boot_id")
        or norm.get("withdrawn")
        or get_telemetry_evidence_port().projection_denial(norm)
    ):
        raise ValueError("source identity changed")
    view = orm.SecurityEvent(
        **{key: value for key, value in vars(event).items() if not key.startswith("_")}
    )
    view.raw_alert_snapshot = {**(event.raw_alert_snapshot or {}), "normalized": norm}
    return view
