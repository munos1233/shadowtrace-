"""Connector listing endpoint (exposes capability/health, never credentials)."""

from __future__ import annotations

import hashlib
import time
import uuid
from contextlib import nullcontext
from datetime import UTC, datetime
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Response
from sqlalchemy import and_, func, or_, select

from app.adapters.ohos_probe.coverage import coverage_view, epoch_ms, online_status
from app.adapters.ohos_probe.gap_accounting import recent_collector_gaps
from app.adapters.ohos_probe.observations import (
    INVENTORY,
    NETWORK,
    earlier_inventory_scan,
    inventory_delivery_health,
    inventory_health,
    network_view,
    read_observation,
)
from app.adapters.ohos_probe.operation_catalog import operation_catalog
from app.api.v1 import schemas as s
from app.core.auth import (
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_APPROVER,
    ROLE_DISPOSITION_OPERATOR,
    Principal,
    ReadPrincipal,
    require_roles,
)
from app.core.config import Settings, get_settings
from app.core.probe_access import probe_access_policy
from app.db.models import (
    DispositionOutbox,
    ProbeEvidenceDownloadAudit,
    ProbeUplinkReceipt,
    SecurityEvent,
)
from app.db.session import get_session_factory

router = APIRouter(tags=["connectors"])


@router.get("/connectors/{device_id}/collector-gaps")
async def probe_collector_gaps(device_id: str, principal: ReadPrincipal) -> dict[str, Any]:
    # 与其他设备读接口共用 enforce_probe_scope。没有当前心跳时仍可读取已入库的历史缺口。
    policy = probe_access_policy()
    if policy and not policy.can(principal, "read", device_id):
        raise HTTPException(status_code=404, detail="设备不可访问")
    tenant = policy.tenant_id if policy else principal.tenant_id or "ohos"
    async with get_session_factory()() as db:
        return await recent_collector_gaps(db, tenant, device_id)


@router.get("/connectors/{device_id}/collection-coverage")
async def probe_collection_coverage(device_id: str, principal: ReadPrincipal) -> dict[str, Any]:
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    session = get_ohos_probe_session_manager().get_session(device_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Probe device not found")
    return {
        "device_id": session.device_id,
        "connected": session.connected,
        "last_seen_at": session.last_seen_at.isoformat(),
        "boot_id": session.boot_id,
        "collection_coverage": session.collection_coverage,
        "coverage_view": coverage_view(
            session.collection_coverage,
            connected=session.connected,
            received_at_ms=session.collection_coverage_received_at_ms,
            now_ms=time.time_ns() // 1_000_000,
        ),
        "alert_ingest": session.alert_ingest_status(),
        # 旧心跳的 iocMatchedTotal 混有行为规则，不能作为独立 IOC 展示。
        "detection_counts": {
            "rules": session.stats_json["ruleMatchedTotal"],
            "indicators": session.stats_json["iocMatchedTotal"],
        }
        if "ruleMatchedTotal" in session.stats_json and "iocMatchedTotal" in session.stats_json
        else None,
    }


@router.get("/connectors", response_model=s.ConnectorsResponse)
async def list_connectors(
    principal: ReadPrincipal,
    response: Response,
    settings: Annotated[Settings, Depends(get_settings)],
) -> s.ConnectorsResponse:
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager
    from app.api.v1.dashboard_scope import mark_scope
    from app.services.business_scope import scope_for

    scope = scope_for(principal, settings)
    mark_scope(response, principal, scope)
    devices = scope[1] if scope else None
    if devices is not None and not devices:
        return s.ConnectorsResponse(items=[])
    policy = probe_access_policy()
    mock_allowed = (
        not policy
        and not settings.is_production()
        and (devices is None or "conn-mock-1" in devices)
    )
    items = (
        [
            s.ConnectorPublic(
                connector_id="conn-mock-1",
                source_product="mock_xdr",
                display_name="Mock XDR",
                device_type="xdr",
                status="online",
                capabilities={
                    "LOG_INGESTION": "SUPPORTED",
                    "QUERY": "SUPPORTED",
                    "EVENT_DISPOSITION": "SUPPORTED",
                    "ENTITY_RESPONSE": "SUPPORTED",
                },
            )
        ]
        if mock_allowed
        else []
    )
    # F1: surface live OpenHarmony probe sessions so the fleet view is real.
    for session in get_ohos_probe_session_manager().list_sessions():
        if policy and not policy.can(principal, "read", session.device_id):
            continue
        if devices is not None and session.device_id not in devices:
            continue
        # P1-12：在线判定综合 TCP/心跳/源级覆盖/积压/时钟，单次 coverage_view 复用，
        # 断开设备直接 offline 不做覆盖研判以省成本。
        if session.connected:
            health = online_status(
                coverage_view(
                    session.collection_coverage,
                    connected=True,
                    received_at_ms=session.collection_coverage_received_at_ms,
                    now_ms=time.time_ns() // 1_000_000,
                ),
                connected=True,
            )
        else:
            health = {"status": "offline", "reasons": ["tcp_disconnected"]}
        report = _command_report(session)
        items.append(
            s.ConnectorPublic(
                connector_id=session.device_id,
                source_product="ohos_probe",
                display_name=f"OpenHarmony Probe {session.device_id}",
                device_type="endpoint",
                status=health["status"],
                health=health["status"],
                health_reasons=health["reasons"],
                last_command_status=report["reported_status"],
                last_command_at_ms=report["reported_at_ms"],
                os_version=session.os_version or None,
                probe_build_version=session.probe_build_version or None,
                uptime_sec=session.uptime_sec if session.heartbeat_received_at else None,
                capabilities={
                    "LOG_INGESTION": "SUPPORTED",
                    "QUERY": "UNSUPPORTED",
                    "EVENT_DISPOSITION": "UNSUPPORTED",
                    "ENTITY_RESPONSE": ("SUPPORTED" if any(
                        reason is None for reason in operation_catalog(session)["operations"].values()
                    ) else "UNKNOWN"),
                },
                last_sync_at=session.last_seen_at,
            )
        )
    if policy:
        from app.core.probe_access import PROBE_PRODUCTS
        from app.db.models import ProbeObservation, SourceObject

        missing = policy.grants_for(principal).read - {item.connector_id for item in items}
        if missing:
            async with get_session_factory()() as db:
                from sqlalchemy import String, column, values

                # 每个已授权设备按索引取最新一行，避免离线列表聚合全部历史正文。
                devices = values(column("device", String), name="registered").data(
                    [(d,) for d in missing]
                )
                did = devices.c.device
                stamps = [
                    select(ProbeUplinkReceipt.committed_at)
                    .where(ProbeUplinkReceipt.device_id == did)
                    .order_by(ProbeUplinkReceipt.committed_at.desc())
                    .limit(1)
                    .correlate(devices)
                    .scalar_subquery()
                ]
                for product in PROBE_PRODUCTS:
                    stamps.append(
                        select(SourceObject.created_at)
                        .where(
                            SourceObject.source_tenant_id == policy.tenant_id,
                            SourceObject.source_product == product,
                            SourceObject.connector_id == did,
                        )
                        .order_by(SourceObject.created_at.desc())
                        .limit(1)
                        .correlate(devices)
                        .scalar_subquery()
                    )
                last = {
                    device: at
                    for device, at in await db.execute(
                        select(did, func.greatest(*stamps)).select_from(devices)
                    )
                    if at
                }
                observed = set()
                snapshot = ProbeObservation.state["snapshot"]
                for device, attempted, received in await db.execute(
                    select(
                        ProbeObservation.device_id,
                        snapshot["lastAttemptReceivedMs"],
                        snapshot["receivedAtMs"],
                    ).where(
                        ProbeObservation.device_id.in_(missing),
                        ProbeObservation.kind.in_((INVENTORY, NETWORK)),
                    )
                ):
                    observed.add(device)
                    for ms in (attempted, received):
                        if type(ms) is int and 0 < ms < 253402300799999:
                            at = datetime.fromtimestamp(ms / 1000, UTC)
                            last[device] = max(last.get(device, at), at)
            for device in sorted(missing):
                known = device in last or device in observed
                status = "offline" if known else "never_connected"
                items.append(
                    s.ConnectorPublic(
                        connector_id=device,
                        source_product="ohos_probe",
                        device_type="endpoint",
                        display_name=f"OpenHarmony Probe {device}",
                        status=status,
                        health=status,
                        health_reasons=["historical_only" if known else "no_contact_history"],
                        last_sync_at=last.get(device),
                        capabilities={"ENTITY_RESPONSE": "UNKNOWN"},
                    )
                )
    if policy != probe_access_policy():
        raise HTTPException(409, "设备授权已变更，请刷新")
    return s.ConnectorsResponse(items=items)


@router.get("/connectors/{device_id}/operations")
async def probe_operations(device_id: str, principal: ReadPrincipal, event_id: str | None = None) -> dict[str, Any]:
    from app.adapters.ohos_probe.operation_catalog import AUTO_ROLLBACK
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    policy = probe_access_policy()
    if policy is not None and not policy.can(principal, "read", device_id):
        raise HTTPException(404, "Probe device not found")
    device = get_ohos_probe_session_manager().get_session(device_id)
    if device is None:
        raise HTTPException(404, "Probe device not found")
    catalog = operation_catalog(device)
    may_approve = principal.has_any_role([ROLE_APPROVER, ROLE_ANALYST, ROLE_DISPOSITION_OPERATOR, ROLE_ADMIN]) and policy is not None and (
        policy.can(principal, "respond", device_id)
    )
    event = None
    if event_id is not None:
        from app.core.probe_access import event_is_in_scope
        from app.db import models as orm
        from app.db.session import get_session_factory
        from app.services.action_draft_service import manual_operation_hint

        async with get_session_factory()() as db:
            event = await db.get(orm.SecurityEvent, event_id)
            if event is None or policy is None or not event_is_in_scope(
                event.creation_source_ref, policy, frozenset({device_id})
            ):
                raise HTTPException(404, "Probe event not found")
    operations = []
    for op, reason in sorted(catalog["operations"].items()):
        hint: dict[str, Any] = {}
        if not may_approve or (op == "COLLECT_EVIDENCE" and not policy.can(principal, "evidence", device_id)):
            reason = reason or "probe_approval_required"
        elif not reason and event is not None:
            reason, hint = manual_operation_hint(op, event, device)
        operations.append({
            "op": op, "available": reason is None, "reason": reason,
            "suggested_parameters": hint, "manual_approval": True,
            "reversibility": catalog["reversibility"][op],
            "rollback_supported": catalog["reversibility"][op] == AUTO_ROLLBACK,
            "target_scope": "inbox_staged" if op in {
                "QUARANTINE_FILE", "RESTORE_QUARANTINED_FILE",
            } else None,
        })
    # P0-02：没有可用入口前目录仅显示"设备前提满足"，不呈现可发起按钮。
    entry_available = any(item["available"] for item in operations)
    return {
        "device_id": device_id, "network": catalog["network"], "app_users": catalog["app_users"],
        "endpoint_checks": catalog["endpoint_checks"], "evidence_inbox": catalog["evidence_inbox"],
        "app_user_source": catalog["app_user_source"], "privacy_targets": catalog["privacy_targets"],
        "operations": operations,
        "command_contract": catalog["command_contract"],
        "entry_available": entry_available,
        "display_hint": "actionable" if entry_available else "device_prerequisites_met",
    }


_INVENTORY_QUERY_GAPS = frozenset({
    "inventory_query_failed", "sam_unavailable", "bms_proxy_unavailable", "bms_query_failed",
    "bms_service_unavailable", "bms_interface_unavailable", "bms_ipc_disabled",
    "inventory_invalid_bundle", "inventory_bundle_cap", "inventory_page_blocked",
    "inventory_snapshot_write_failed", "governor_deferral_expired",
})


def _apply_inventory_gap(health: dict[str, Any], source: dict[str, Any]) -> None:
    """保留最近一次完整基线。查询失败只标记缺口，不能把空结果当成卸载。"""
    reason = str(source.get("lastGapReason") or "")[:96]
    attempt = source.get("lastGapToMs")
    success = source.get("lastSuccessfulCheckAtMs")
    if reason not in _INVENTORY_QUERY_GAPS or type(attempt) is not int or attempt <= 0:
        return
    if type(success) is int and success > attempt:
        return
    health["collectorGap"] = reason
    health["lastAttemptMs"] = attempt
    if type(success) is int and success > 0:
        health["lastSuccessMs"] = success
    code = source.get("lastGapErrorCode")
    if type(code) is int and code != 0:
        health["queryErrorCode"] = code
    # 从未完成扫描时保持 no_baseline；已有基线则改为 stale，不升成 current。
    if health.get("status") == "current":
        health["status"] = "stale"


def _inventory_diagnostics(health: dict, raw: dict) -> None:
    # 旧协议的代理错误无法定位到远程对象或接口转换，不补造结果。
    stage = raw.get("stage")
    if raw.get("ipcEnabled") is False:
        stage = "bms_ipc_disabled"
    if not isinstance(stage, str) or stage not in _INVENTORY_QUERY_GAPS | {"publishing", "queued"}:
        stage = health.get("collectorGap", "unknown")
    if stage in _INVENTORY_QUERY_GAPS:
        health["collectorGap"] = stage
        if health["status"] == "current":
            health["status"] = "stale"
    if stage == "publishing" and health["status"] in {"current", "no_baseline"}:
        health["status"] = "assembling"
    details = {"stage": stage, "scope": "unknown"}
    if type(raw.get("ipcEnabled")) is bool:
        details["ipcEnabled"] = raw["ipcEnabled"]
    for key, lower, upper in (
        ("attemptedAtMs", 1, 253402300799999), ("queryCode", -(2**31), 2**31 - 1),
        ("returned", 0, 513), ("pagesQueued", 0, 16), ("bundleLimit", 1, 512),
    ):
        if type(raw.get(key)) is int and lower <= raw[key] <= upper:
            details[key] = raw[key]
    health["diagnostics"] = details


@router.get("/connectors/{device_id}/inventory")
async def probe_inventory(device_id: str, principal: ReadPrincipal) -> dict[str, Any]:
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    session = get_ohos_probe_session_manager().get_session(device_id)
    observed = await read_observation(device_id, INVENTORY, attribute=None)
    if session is None and not observed:
        raise HTTPException(status_code=404, detail="Probe device not found")
    health = inventory_health(
        observed.get("sync", {}), session.last_inventory_scan_id if session else None,
        device_boot=getattr(session, "boot_id", ""),
    )
    if session is not None:
        health = inventory_delivery_health(
            health, getattr(session, "inventory_queue_deadline_ms", 0)
        )
        source = session.collection_coverage.get("sourceHealth")
        for name in ("sources", "BMS_INVENTORY"):
            source = source.get(name) if isinstance(source, dict) else None
        if isinstance(source, dict):
            _apply_inventory_gap(health, source)
    snapshot = observed.get("snapshot", {})
    # 重启后可能先收到完整页、后收到旧心跳。只忽略可证明早于发布的旧诊断。
    diagnostics = getattr(session, "inventory_diagnostics", {})
    attempted = diagnostics.get("attemptedAtMs") if isinstance(diagnostics, dict) else None
    observed_at = snapshot.get("timestampMs")
    if (
        session and snapshot.get("bootId") and snapshot["bootId"] == getattr(session, "boot_id", "")
        and earlier_inventory_scan(session.last_inventory_scan_id, snapshot.get("scanId"))
        and type(attempted) is int and type(observed_at) is int and attempted < observed_at
    ):
        diagnostics = {}
    _inventory_diagnostics(health, diagnostics)
    health["baselineComplete"] = (
        isinstance(snapshot.get("bundles"), dict) and bool(snapshot.get("scanId"))
    )
    from app.services.asset_identity import summarize_inventory_identity

    # 身份摘要在读路径生成，清单查询失败时仍保留上一份快照和明确的身份时效。
    identity = summarize_inventory_identity(snapshot, device_id, getattr(principal, "tenant_id", ""))
    if health.get("diagnostics") and health["baselineComplete"]:
        health["diagnostics"]["scope"] = identity["scope"]
    identity["observed_at_ms"] = snapshot.get("timestampMs") or snapshot.get("receivedAtMs")
    identity["stale"] = health.get("status") not in {"current"}
    return {
        "device_id": device_id,
        "software_inventory": snapshot,
        "inventory_health": health,
        "asset_identity": identity,
    }


@router.get("/connectors/{device_id}/audit-health")
async def probe_audit_health(
    device_id: str, principal: ReadPrincipal, response: Response,
) -> dict[str, Any]:
    """按授权范围显示账号、业务和上传审计源的最近成功与缺口。"""
    policy = probe_access_policy()
    response.headers["Cache-Control"] = "private, no-store"
    if policy and not policy.can(principal, "read", device_id):
        raise HTTPException(404, "Probe device not found")
    from app.ingestion.trusted_audit import source_health

    async with get_session_factory()() as db:
        result = await source_health(db, policy, device_id=device_id)
    if policy != probe_access_policy():
        raise HTTPException(403, "设备授权已变更")
    return {"device_id": device_id, **result}


@router.get("/connectors/{device_id}/net-snapshot")
async def probe_net_snapshot(device_id: str, principal: ReadPrincipal) -> dict[str, Any]:
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    session = get_ohos_probe_session_manager().get_session(device_id)
    snapshot = await read_observation(device_id, NETWORK)
    if session is None and not snapshot:
        raise HTTPException(status_code=404, detail="Probe device not found")
    return {
        "device_id": device_id,
        "net_snapshot": network_view(snapshot, session.boot_id if session else ""),
    }


async def _probe_receipt_views(
    device_id: str,
    *,
    command_id: str | None = None,
    event_id: str | None = None,
    for_review: bool = False,
    session_db=None,
    principal: Principal | None = None,
    page=None,
) -> list[dict[str, Any]]:
    from app.adapters.ohos_probe.network_evidence import network_snapshot
    from app.adapters.ohos_probe.receipt_consensus import group_receipts
    from app.adapters.ohos_probe.receipt_view import receipt_view
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager
    from app.db.models import ProbeObservation

    manager = get_ohos_probe_session_manager()
    session = manager.get_session(device_id)
    from app.services.receipt_page import read_commands

    initial = probe_access_policy()
    if principal and initial and not initial.can(principal, "read", device_id):
        raise HTTPException(403, "设备不可访问")
    async with (nullcontext(session_db) if session_db is not None else get_session_factory()()) as db:
        pending_query = select(DispositionOutbox).where(
            DispositionOutbox.probe_device_id == device_id,
            or_(
                DispositionOutbox.probe_dispatch_state.in_(("queued", "in_flight", "unknown")),
                and_(
                    DispositionOutbox.probe_dispatch_state == "settled",
                    DispositionOutbox.latest_writeback_status == "failed",
                    DispositionOutbox.probe_claimed_at.is_(None),
                ),
            ),
        )
        records, pending = await read_commands(
            db, device_id, pending_query, command_id, event_id, page, principal
        )
        groups = group_receipts(records)
        claims = {}
        epoch = None
        if groups:
            table = DispositionOutbox
            for cid, eid, boot, generation in await db.execute(select(
                table.probe_command_id, table.event_id,
                table.probe_command_body["claimBootId"].as_string(),
                table.probe_command_body["networkEpoch"],
            ).where(table.probe_device_id == device_id, table.probe_command_id.in_(groups))):
                if groups[cid].receipt.get("event_id") != eid:
                    groups[cid].conflict = True
                claims[cid] = {"claimBootId": boot, "networkEpoch": generation}
            if any(c["networkEpoch"] is not None for c in claims.values()):
                state = select(ProbeObservation.state).where(
                    ProbeObservation.device_id == device_id, ProbeObservation.kind == "ACTION_EPOCH"
                )
                # 办结时锁定同设备目标代次，后续派发不能插入核对与提交之间。
                if for_review and session_db is not None:
                    state = state.with_for_update(read=True)
                epoch = (await db.scalar(state) or {}).get("network")
        ids = {r.receipt.get("event_id") for r in records} | {r.event_id for r in pending}
        cases = dict((await db.execute(select(SecurityEvent.event_id, SecurityEvent.status).where(
            SecurityEvent.event_id.in_(ids), SecurityEvent.creation_source_ref["connector_id"].as_string() == device_id
        ))).all()) if any(ids) else {}
        artifact_commits: dict[str, int] = {}
        artifact_checks: dict[str, dict[str, dict[str, int]]] = {}
        reviewer_downloads: dict[tuple[str, str], int] = {}
        watch_commands = {
            r.command_id for r in records if r.receipt.get("verified") is True
            and any(isinstance(step, dict) and step.get("op") == "UPDATE_WATCH_DIRS"
                    for step in r.receipt.get("results") or [])
        }
        bindings = {}
        if watch_commands:
            table = DispositionOutbox
            for cid, eid, body in await db.execute(select(
                table.probe_command_id, table.event_id, table.probe_command_body
            ).where(table.probe_device_id == device_id, table.probe_command_id.in_(watch_commands))):
                if isinstance(body, dict) and isinstance(body.get("operations"), list):
                    bindings[cid, eid] = tuple(body["operations"][:64])
        collect_commands = {
            record.command_id for record in records if record.receipt.get("verified") is True
            and any(isinstance(step, dict) and step.get("op") == "COLLECT_EVIDENCE"
                    for step in record.receipt.get("results") or [])
        }
        if collect_commands:
            for key, committed in (await db.execute(select(
                ProbeUplinkReceipt.command_id, func.min(ProbeUplinkReceipt.committed_at),
            ).where(
                ProbeUplinkReceipt.device_id == device_id,
                ProbeUplinkReceipt.command_id.in_(collect_commands),
                ProbeUplinkReceipt.receipt["verified"].as_boolean().is_(True),
            ).group_by(ProbeUplinkReceipt.command_id))).all():
                artifact_commits[key] = int(committed.timestamp() * 1000)
            for key, artifact, state, checked_time in (await db.execute(select(
                ProbeEvidenceDownloadAudit.command_id, ProbeEvidenceDownloadAudit.artifact_id,
                ProbeEvidenceDownloadAudit.status, func.max(ProbeEvidenceDownloadAudit.created_at),
            ).where(
                ProbeEvidenceDownloadAudit.device_id == device_id,
                ProbeEvidenceDownloadAudit.command_id.in_(collect_commands),
                ProbeEvidenceDownloadAudit.status.in_(
                    ("sha256_verified", "artifact_unavailable_or_changed", "artifact_digest_mismatch"),
                ),
            ).group_by(ProbeEvidenceDownloadAudit.command_id, ProbeEvidenceDownloadAudit.artifact_id,
                       ProbeEvidenceDownloadAudit.status))).all():
                artifact_checks.setdefault(key, {}).setdefault(artifact, {})[state] = int(
                    checked_time.timestamp() * 1000
                )
            if for_review and principal is not None:
                audit = ProbeEvidenceDownloadAudit
                downloads = await db.execute(select(
                    audit.command_id, audit.artifact_id, func.max(audit.created_at)
                ).where(
                    audit.device_id == device_id, audit.command_id.in_(collect_commands),
                    audit.status == "sha256_verified", audit.principal == principal.subject,
                ).group_by(audit.command_id, audit.artifact_id))
                reviewer_downloads = {(key, artifact): int(at.timestamp() * 1000)
                                      for key, artifact, at in downloads}
    disposition = session.disposition_json if session else {}
    checks = disposition.get("latestReadbacks")
    now = time.time_ns() // 1_000_000
    network = network_snapshot(disposition.get("operationCapabilities"), now,
                               boot=session.boot_id if session else "", epoch=epoch, readbacks=checks)
    by_command = {cid: group.receipt for cid, group in groups.items()}
    for row in pending:
        blocked = row.probe_dispatch_state == "settled"
        ops = (row.probe_command_body or {}).get("operations") or []
        steps = [{"op": "COLLECT_EVIDENCE", "success": False, "readback_verified": False}] if any(
            isinstance(op, dict) and op.get("op") == "COLLECT_EVIDENCE" for op in ops
        ) else []
        by_command.setdefault(row.probe_command_id, {
            "command_id": row.probe_command_id, "device_id": device_id, "event_id": row.event_id,
            "timestamp_ms": int(row.created_at.timestamp() * 1000), "all_succeeded": False,
            "verified": False, "execution_status": "failed" if blocked else row.probe_dispatch_state,
            "verification_reason": row.last_error_code if blocked else "waiting_for_device_result",
            "results": steps,
        })
    policy = probe_access_policy()
    may_download = principal is not None and principal.has_any_role([ROLE_APPROVER]) and (
        policy is None or policy.can(principal, "evidence", device_id))
    heartbeat = session.heartbeat_received_at if session else None
    from app.adapters.ohos_probe.coverage import MAX_CLOCK_SKEW_MS, epoch_ms

    source_health = (session.collection_coverage or {}).get("sourceHealth") if session else None
    sampled = (
        epoch_ms(source_health.get("sampledAtMs")) if isinstance(source_health, dict) else None
    )
    received = session.collection_coverage_received_at_ms if session else None
    trusted_clock = not (sampled and received and abs(sampled - received) > MAX_CLOCK_SKEW_MS)
    fresh = heartbeat is not None and 0 <= now - int(heartbeat.timestamp() * 1000) <= 90_000
    live = manager.writable_connection(device_id) is not None
    ledger = manager.evidence_ledger
    # 非取证记录无需获取跨进程目录锁，取证时仍按原授权和保全状态核对。
    held = ledger.held_artifacts() if any(
        isinstance(step, dict) and step.get("op") == "COLLECT_EVIDENCE"
        for item in by_command.values() for step in item.get("results") or []
    ) else frozenset()
    lifecycle = {}
    if collect_commands and may_download and principal is not None:
        scope = frozenset({device_id})
        lifecycle = ledger.custody_views(device_id, principal.subject)
        held = {aid for aid, row in lifecycle.items() if row["legalHold"]}
        for proof in ledger.deletion_proofs(scope):
            lifecycle[proof["artifactId"]] = {"commandId":proof["command"], "state":"endpoint_removed_verified"}
    from app.adapters.ohos_probe.watch_readback import desired_roots, verified_roots

    snapshot = session.collection_coverage.get("fileWatch") if session and bindings else None
    roots = verified_roots(snapshot)
    desired = desired_roots(disposition.get("desired")) if bindings else None
    views = [
        receipt_view(
            item,
            checks if isinstance(checks, dict) else {},
            connected=live,
            now_ms=now,
            may_download=may_download,
            artifact_committed_ms=artifact_commits.get(key),
            artifact_checks=artifact_checks.get(key),
            readbacks_fresh=fresh,
            clock_trusted=trusted_clock,
            watch_operations=bindings.get((key, item.get("event_id")), ()),
            watch_snapshot=snapshot,
            watch_roots=roots,
            watch_desired=desired,
            network=network,
            binding=claims.get(key),
            consistency_conflict=key in groups and groups[key].conflict,
            held_artifacts=held,
            event_status=cases.get(item.get("event_id"), "unknown"),
            lifecycle=lifecycle,
        )
        for key, item in by_command.items()
    ]
    if for_review:
        # A later integrity failure invalidates an earlier human finding for
        # every reader, even when this reader cannot download the artifact.
        for view in views:
            checks_by_id = artifact_checks.get(view["command_id"], {})
            for step in view["results"]:
                if step.get("op") != "COLLECT_EVIDENCE":
                    continue
                evidence = step.get("evidence")
                artifact = evidence.get("artifactId") if isinstance(evidence, dict) else None
                artifact = artifact if isinstance(artifact, str) else ""
                checks_for_artifact = checks_by_id.get(artifact, {})
                failure = max(checks_for_artifact.get("artifact_digest_mismatch", 0),
                              checks_for_artifact.get("artifact_unavailable_or_changed", 0))
                verified = checks_for_artifact.get("sha256_verified", 0)
                step["review_integrity_conflict"] = bool(failure and failure >= verified)
                step["review_digest_verified"] = verified > failure
                step["review_own_download"] = may_download and (
                    reviewer_downloads.get((view["command_id"], artifact), 0) > failure
                )
    if principal and (initial != policy or initial != probe_access_policy()):
        raise HTTPException(409, "设备授权已变更，请刷新")
    if event_id is not None:
        views = [v for v in views if v.get("event_id") == event_id]
    if page is not None:
        order = {key: i for i, key in enumerate(page.pop("order"))}
        views.sort(key=lambda view: order[view["command_id"]])
    return views


def _reportable_command(command):
    return (
        isinstance(command, str)
        and 0 < len(command) <= 256
        and command.strip() == command
        and "\x00" not in command
    )


def _command_report(session):
    data = session.disposition_json
    command = data.get("lastCommandId")
    valid = _reportable_command(command)
    return {
        "source": "heartbeat",
        "reported_status": session.command_status if valid or command == "" else "unknown",
        "reported_at_ms": epoch_ms(data.get("lastCommandMs")) if valid else None,
        "archived": None,
        "execution_result": "unknown",
        "executed_at_ms": None,
        "review_status": "unknown",
        "checked_at_ms": None,
        "conflict": False,
    }


def _history_result(report, view):
    # 只投影同一命令的裁决；不能借当前网络状态证明另一条命令或暂存副本的效果。
    result = view["execution_result"]
    conflict = view.get("verification_reason") == "conflicting_receipts" or (
        report["reported_status"] in ("failed", "succeeded")
        and result in ("failed", "succeeded", "partial")
        and (report["reported_status"] == "succeeded") != (result == "succeeded")
    )
    report.update(
        execution_result=result,
        executed_at_ms=epoch_ms(view.get("timestamp_ms")),
        conflict=conflict,
    )
    if conflict or not view["execution_verified"]:
        return report
    checks = [row["latest_readback"] for row in view["results"]]
    states = {item["status"] for item in checks}
    if states == {"not_applicable"}:
        report["review_status"] = "not_applicable"
    elif view["current_effect_verified"]:
        times = [epoch_ms(item.get("checked_at_ms")) for item in checks]
        # 多步骤取最早的证明时间，不能以单个新鲜步骤覆盖其他步骤。
        if times and all(times):
            report.update(review_status="effective", checked_at_ms=min(times))
    elif len(states) == 1 and states <= {"stale", "superseded", "unverified"}:
        report["review_status"] = next(iter(states))
        if len(checks) == 1:
            report["checked_at_ms"] = epoch_ms(checks[0].get("checked_at_ms"))
    return report


@router.get("/connectors/{device_id}/last-command", response_model=s.CommandHistory)
async def last_command_history(
    device_id: str, principal: ReadPrincipal, response: Response
) -> dict[str, Any]:
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    response.headers["Cache-Control"] = "private, no-store"
    policy = probe_access_policy()
    manager = get_ohos_probe_session_manager()
    session = manager.get_session(device_id)
    if session is None or (policy and not policy.can(principal, "read", device_id)):
        raise HTTPException(404, "设备不可访问")
    report = _command_report(session)
    command = session.disposition_json.get("lastCommandId")
    if not _reportable_command(command):
        return report
    async with get_session_factory()() as db:
        await db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        archived = await db.scalar(
            select(ProbeUplinkReceipt.delivery_id)
            .where(
                ProbeUplinkReceipt.device_id == device_id,
                ProbeUplinkReceipt.command_id == command,
            )
            .limit(1)
        )
        views = (
            await _probe_receipt_views(
                device_id, command_id=command, principal=principal, session_db=db
            )
            if archived is not None
            else []
        )
    if policy != probe_access_policy():
        raise HTTPException(403, "设备授权已变更")
    if (
        session is not manager.get_session(device_id)
        or command != session.disposition_json.get("lastCommandId")
        or report != _command_report(session)
    ):
        raise HTTPException(409, "设备最近命令已变化")
    report["archived"] = archived is not None
    if (
        len(views) == 1
        and views[0].get("command_id") == command
        and views[0].get("device_id") == device_id
    ):
        return _history_result(report, views[0])
    return report


@router.get("/connectors/{device_id}/receipts")
async def probe_receipts(
    device_id: str,
    principal: ReadPrincipal,
    limit: Annotated[int, Query(ge=1, le=128)] = 128,
    cursor: Annotated[str | None, Query(min_length=1, max_length=2048)] = None,
) -> dict[str, Any]:
    page = {"limit": limit, "cursor": cursor}
    views = await _probe_receipt_views(device_id, principal=principal, page=page)
    return {"device_id": device_id, "receipts": views, **page}


@router.post("/connectors/{device_id}/receipts/{command_id}/artifacts/{artifact_id}/download")
async def download_probe_evidence(
    device_id: Annotated[str, Path(min_length=1, max_length=128)],
    command_id: Annotated[str, Path(min_length=1, max_length=128)],
    artifact_id: Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")],
    principal: Annotated[Principal, require_roles(ROLE_APPROVER)],
) -> Response:
    from app.adapters.ohos_probe.evidence_transfer import (
        MAX_ARTIFACT_BYTES,
        SHA256,
        EvidenceTransferError,
        evidence_download_eligibility,
    )
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    _require_evidence(principal, device_id)
    factory = get_session_factory()
    async with factory() as db:
        async with db.begin():
            archived = (await db.execute(
                select(ProbeUplinkReceipt.receipt, ProbeUplinkReceipt.committed_at).where(
                    ProbeUplinkReceipt.device_id == device_id, ProbeUplinkReceipt.command_id == command_id,
                    ProbeUplinkReceipt.receipt["verified"].as_boolean().is_(True),
                ).order_by(ProbeUplinkReceipt.committed_at, ProbeUplinkReceipt.delivery_id).limit(1)
            )).first()
            receipt = archived.receipt if archived else None
            evidence = None
            if isinstance(receipt, dict) and receipt.get("all_succeeded") is True and receipt.get("orphan") is False:
                for step in receipt.get("results") or []:
                    if (isinstance(step, dict) and step.get("op") == "COLLECT_EVIDENCE"
                            and step.get("success") is True and step.get("readback_verified") is True
                            and isinstance(step.get("evidence"), dict) and step["evidence"].get("artifactId") == artifact_id):
                        evidence = step["evidence"]
                        break
            if evidence is None:
                raise HTTPException(404, "Verified evidence artifact not found")
            from app.adapters.ohos_probe.receipt_consensus import command_consensus

            verdict = await command_consensus(db, device_id, command_id)
            if not verdict or verdict.conflict:
                raise HTTPException(409, "Conflicting evidence receipts")
            commit_ms = int(archived.committed_at.timestamp() * 1000)
            ledger = get_ohos_probe_session_manager().evidence_ledger
            if evidence_download_eligibility(
                commit_ms, time.time_ns() // 1_000_000, legal_hold=ledger.belongs_to(artifact_id, device_id) and ledger.is_held(artifact_id)
            ) == "expired":
                raise HTTPException(410, "Evidence download authorization expired")
            size, digest = evidence.get("bytes"), evidence.get("sha256")
            if type(size) is not int or not 0 <= size <= MAX_ARTIFACT_BYTES or not isinstance(digest, str) or not SHA256.fullmatch(digest):
                raise HTTPException(409, "Invalid archived artifact metadata")
            if not ledger.register(artifact_id, device_id, command_id, size, digest, commit_ms):
                raise HTTPException(410, "Evidence removed")
            audit_id = uuid.uuid4().hex
            db.add(ProbeEvidenceDownloadAudit(download_id=audit_id, device_id=device_id,
                                             command_id=command_id, artifact_id=artifact_id,
                                             principal=principal.subject, status="started"))
    failure: EvidenceTransferError | None = None
    try:
        data = await get_ohos_probe_session_manager().fetch_evidence(device_id, command_id, artifact_id, digest, size)
        if len(data) != size or hashlib.sha256(data).hexdigest() != digest:
            raise EvidenceTransferError("artifact_digest_mismatch")
    except EvidenceTransferError as exc:
        failure = exc
    async with factory() as db:
        async with db.begin():
            audit = await db.get(ProbeEvidenceDownloadAudit, audit_id)
            if audit is None:
                raise HTTPException(503, "Download audit unavailable")
            audit.status = str(failure) if failure else "sha256_verified"
    if failure:
        raise HTTPException(409 if str(failure) == "transfer_busy" else 502, str(failure))
    # P1-13：登记已验证制品（state=registered，交接未确认）。下载只是 SOC 取回字节，
    # 不等于客户端确认接管；交接须由独立 handoff 端点经客户端显式确认，不得在此自动完成。
    # 分块传输期间也可能撤权，交付前再次核对。
    _require_evidence(principal, device_id)
    try:
        available = evidence_download_eligibility(
            commit_ms, time.time_ns() // 1_000_000, legal_hold=ledger.is_held(artifact_id)
        ) != "expired" and ledger.mark_downloaded(artifact_id, principal.subject, audit_id)
    except EvidenceTransferError as exc:
        raise HTTPException(503, str(exc)) from exc
    if not available:
        raise HTTPException(410, "Evidence no longer available")
    return Response(content=data, media_type="application/octet-stream", headers={
        "Content-Disposition": f'attachment; filename="edr-evidence-{artifact_id}.bin"',
        "X-Evidence-Download-Id": audit_id,
        "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Evidence-SHA256": digest,
    })


def _require_evidence(principal, device_id):
    policy = probe_access_policy()
    if ((policy is None and get_settings().is_production()) or
            (policy is not None and not policy.can(principal, "evidence", device_id))):
        raise HTTPException(404, "Evidence unavailable")


@router.post("/connectors/{device_id}/evidence/{artifact_id}/legal-hold")
async def set_evidence_legal_hold(
    device_id: Annotated[str, Path(min_length=1, max_length=128)],
    artifact_id: Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")],
    principal: Annotated[Principal, require_roles(ROLE_APPROVER)],
    hold: bool = True,
) -> dict[str, Any]:
    """P1-13：保全例外——置位后过期不回收、下载窗口过期仍可取证。"""
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    ledger = get_ohos_probe_session_manager().evidence_ledger
    from app.adapters.ohos_probe.evidence_transfer import EvidenceTransferError
    _require_evidence(principal, device_id)
    try:
        updated = ledger.belongs_to(artifact_id, device_id) and ledger.set_legal_hold(artifact_id, hold)
    except EvidenceTransferError as exc:
        raise HTTPException(409 if "claimed" in str(exc) else 503, str(exc)) from exc
    if not updated:
        raise HTTPException(404, "Evidence artifact not registered")
    return {"artifact_id": artifact_id, "legal_hold": hold, "principal": principal.subject}


@router.post("/connectors/{device_id}/evidence/{artifact_id}/handoff")
async def confirm_evidence_handoff(
    device_id: Annotated[str, Path(min_length=1, max_length=128)],
    artifact_id: Annotated[str, Path(pattern=r"^[0-9a-f]{64}$")],
    principal: Annotated[Principal, require_roles(ROLE_APPROVER)],
    download_id: Annotated[str | None, Query(pattern=r"^[0-9a-f]{32}$")] = None,
) -> dict[str, Any]:
    """P1-13：客户端显式确认接管已下载制品（下载≠交接完成）。

    须核对对象归属（制品属该路由设备）与主体证据授权，再推进 handed_off；
    未登记/不归属/无授权一律拒绝，不得仅凭 artifact_id 更新账本。
    """
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    ledger = get_ohos_probe_session_manager().evidence_ledger
    _require_evidence(principal, device_id)
    if not ledger.belongs_to(artifact_id, device_id) or not ledger.confirm_handoff(
        artifact_id, principal.subject, download_id
    ):
        raise HTTPException(404, "Evidence artifact not registered")
    return {"artifact_id": artifact_id, "download_id": download_id,
            "handoff_confirmed": True, "principal": principal.subject}


@router.get("/connectors/evidence-manifest")
async def evidence_manifest(principal: ReadPrincipal) -> dict[str, Any]:
    """P1-13：签名制品清单 + 空间预警（只读，跨设备运营审计）。

    F1：配置授权清单时仅返回主体有读授权设备的制品（守卫已要求非空 read grants）。
    """
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    ledger = get_ohos_probe_session_manager().evidence_ledger
    try:
        policy = probe_access_policy()
    except (OSError, ValueError) as error:
        raise HTTPException(503, "Device policy unavailable") from error
    if policy is None and get_settings().is_production():
        raise HTTPException(503, "Device policy unavailable")
    devices = policy.grants_for(principal).read if policy is not None else None
    return {"manifest": ledger.signed_manifest(devices), "space": ledger.space_warning(devices),
            "deletion_proofs": ledger.deletion_proofs(devices)}


@router.get("/connectors/{device_id}/verification")
async def probe_verification(
    device_id: str,
    principal: ReadPrincipal,
    command_id: str | None = None,
    event_id: str | None = None,
) -> dict[str, Any]:
    receipts = await _probe_receipt_views(
        device_id, command_id=command_id, event_id=event_id, principal=principal,
    ) if command_id or event_id else []
    if not receipts:
        return {"status": "not_verified", "verified": False, "receipts": [], "reason": "no_receipt"}
    # 命令执行与案件状态独立。事件下存在多条命令时不能用某一条代替全部。
    single = len(receipts) == 1
    verified = single and receipts[0]["execution_verified"]
    return {"status": "verified" if verified else "not_verified", "verified": verified,
            "execution_verified": verified,
            "current_effect_verified": single and receipts[0]["current_effect_verified"],
            "event_status": receipts[0]["event_status"] if single or event_id else "unknown",
            "receipts": receipts, "reason": (receipts[0].get("verification_reason") or "unknown")
            if single else "multiple_commands_review_individually"}
