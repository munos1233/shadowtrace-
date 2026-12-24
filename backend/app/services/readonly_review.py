"""高风险但归因不足事件的只读复核。不进入强证据自动调查，不产生处置。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import get_settings
from app.db import models as orm
from app.services.auto_investigate_policy import _normalized_snapshot, is_ohos_probe_event

PURPOSE = "readonly_review"
WAIT_SECONDS = 30
CLAIM_SECONDS = 30
MAX_ATTEMPTS = 5
_STRONG = {"direct_kernel_observation", "executable_hash_match", "canary_observed"}
_WEAK = {
    "weak_attribution",
    "encoded_argument_only",
    "package_lifecycle_only",
    "ioc_without_verified_identity",
    "rule_without_verified_identity",
}
STATUS_LABELS = {
    "waiting_evidence": "等待代表来源",
    "pending_review": "待只读研判",
    "in_progress": "只读研判进行中",
    "adopted": "只读研判已完成",
    "rejected": "只读研判未采纳",
    "human_todo": "需人工复核",
    "manual_required": "未启用，需人工",
    "superseded": "已被新版本替代",
    "timeout": "超时转人工",
}


@dataclass(frozen=True)
class ReadonlyDecision:
    eligible: bool
    status: str
    reason: str
    object_key: str
    fingerprint: str
    snapshot: dict[str, Any]


@dataclass(frozen=True)
class SourceReadiness:
    expected: int
    arrived: int
    conflict: int
    ready: bool


def _digest(payload: dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


def _device(event: Any) -> tuple[str, str]:
    ref = event.creation_source_ref or {}
    if not isinstance(ref, dict):
        ref = {}
    tenant = str(ref.get("source_tenant_id") or "unknown")
    device = str(ref.get("connector_id") or "unknown")
    return tenant, device


def review_enabled(settings: Any | None = None) -> bool:
    current = settings or get_settings()
    return bool(getattr(current, "readonly_review_enabled", True))


def snapshot_ready(normalized: dict[str, Any]) -> bool | None:
    if "representative_sources_ready" not in normalized:
        return None
    return normalized.get("representative_sources_ready") is True


def evidence_fingerprint(event: Any, readiness: SourceReadiness | None = None) -> str:
    normalized = _normalized_snapshot(event)
    evidence = normalized.get("probe_policy_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    ready = readiness.ready if readiness is not None else snapshot_ready(normalized) is True
    facts = {
        "rule": normalized.get("ioc_rule_id") or normalized.get("rule_id"),
        "reason": evidence.get("reason"),
        "complete": evidence.get("complete") is True,
        "severity": str(getattr(event, "severity", "")).lower(),
        "objects": sorted(str(item) for item in (normalized.get("object_ids") or []) if item),
        "gaps": sorted(str(item) for item in (normalized.get("gaps") or []) if item),
        "withdrawn": bool(normalized.get("withdrawn") or evidence.get("withdrawn")),
        "verified_objects": int(
            normalized.get("verified_object_count") or evidence.get("verified_object_count") or 0
        ),
        "sources_ready": ready,
        "expected": readiness.expected if readiness is not None else None,
        "arrived": readiness.arrived if readiness is not None else None,
        "conflict": readiness.conflict if readiness is not None else None,
    }
    return _digest(facts)


def evaluate_readonly(
    event: Any,
    *,
    now: datetime | None = None,
    readiness: SourceReadiness | None = None,
    enabled: bool | None = None,
) -> ReadonlyDecision:
    tenant, device = _device(event)
    object_key = f"{device}:{getattr(event, 'event_id', '')}"
    fingerprint = evidence_fingerprint(event, readiness)
    snapshot = {
        "tenant_id": tenant,
        "device_id": device,
        "event_id": getattr(event, "event_id", None),
        "purpose": PURPOSE,
        "include_response_execution": False,
        "automatic_action_allowed": False,
    }
    if readiness is not None:
        snapshot.update(
            expected=readiness.expected,
            arrived=readiness.arrived,
            conflict=readiness.conflict,
            sources_ready=readiness.ready,
        )
    if not is_ohos_probe_event(event, source_product=None):
        return ReadonlyDecision(False, "skipped", "not_probe", object_key, fingerprint, snapshot)
    normalized = _normalized_snapshot(event)
    evidence = normalized.get("probe_policy_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    reason = str(evidence.get("reason") or "")
    severity = str(getattr(event, "severity", "")).lower()
    rule = str(normalized.get("ioc_rule_id") or normalized.get("rule_id") or "")
    if evidence.get("complete") is True and reason in _STRONG:
        return ReadonlyDecision(
            False, "skipped", "strong_path", object_key, fingerprint, snapshot
        )
    if reason in _WEAK or severity in {"low", "medium"}:
        return ReadonlyDecision(
            False, "clue", reason or "context", object_key, fingerprint, snapshot
        )
    combined = reason == "aggregate_without_attribution" and (
        "ransomware" in rule
        or normalized.get("source_event_name")
        in {"RANSOMWARE_ACTIVITY", "RANSOMWARE_CANARY_SIGNAL"}
        or str(normalized.get("source_layer") or "") == "RANSOMWARE_RULE"
        or not rule
    )
    if severity != "critical" or not combined:
        return ReadonlyDecision(
            False, "clue", reason or "insufficient_evidence", object_key, fingerprint, snapshot
        )
    if readiness is not None:
        ready = readiness.ready
    else:
        flag = snapshot_ready(normalized)
        ready = flag is True
    occurred = getattr(event, "occurred_at", None) or getattr(event, "created_at", None)
    current = now or datetime.now(UTC)
    if not ready:
        waited = True
        if isinstance(occurred, datetime):
            stamp = occurred if occurred.tzinfo else occurred.replace(tzinfo=UTC)
            waited = current - stamp >= timedelta(seconds=WAIT_SECONDS)
        status = "waiting_evidence" if not waited else "human_todo"
        return ReadonlyDecision(
            False, status, "representative_sources_pending", object_key, fingerprint, snapshot
        )
    snapshot["gaps"] = ["writer_unknown", "encryption_unconfirmed"]
    snapshot["alternatives"] = ["backup_or_upgrade", "organize_same_extension"]
    active = review_enabled() if enabled is None else enabled
    if not active:
        return ReadonlyDecision(
            False,
            "manual_required",
            "readonly_disabled",
            object_key,
            fingerprint,
            snapshot,
        )
    return ReadonlyDecision(
        True,
        "pending_review",
        "readonly_review:critical_aggregate",
        object_key,
        fingerprint,
        snapshot,
    )


def _representative_ids(source: orm.SourceObject | None) -> list[str]:
    if source is None or not isinstance(source.raw_payload, dict):
        return []
    payload = source.raw_payload.get("payload")
    values = payload.get("representativeIds") if isinstance(payload, dict) else None
    if not isinstance(values, list):
        return []
    return [item for item in values if isinstance(item, str) and item]


def _withdrawn(row: orm.SourceObject) -> bool:
    normalized = row.normalized if isinstance(row.normalized, dict) else {}
    return str(normalized.get("withdrawn") or "").lower() == "true" or row.current_state_version != 1


async def _primary_source(session: AsyncSession, event: Any) -> orm.SourceObject | None:
    record_id = getattr(event, "current_primary_source_record_id", None)
    if record_id:
        row = await session.get(orm.SourceObject, record_id)
        if row is not None:
            return row
    ref = getattr(event, "creation_source_ref", None) or {}
    if not isinstance(ref, dict):
        return None
    return await session.scalar(
        select(orm.SourceObject).where(
            orm.SourceObject.source_tenant_id == str(ref.get("source_tenant_id") or ""),
            orm.SourceObject.connector_id == str(ref.get("connector_id") or ""),
            orm.SourceObject.source_product == str(ref.get("source_product") or ""),
            orm.SourceObject.source_kind == str(ref.get("source_kind") or "alert"),
            orm.SourceObject.source_object_id == str(ref.get("source_object_id") or ""),
        )
    )


async def source_readiness(session: AsyncSession, event: Any) -> SourceReadiness:
    source = await _primary_source(session, event)
    ids = _representative_ids(source)
    if not ids:
        flag = snapshot_ready(_normalized_snapshot(event))
        ready = flag is True
        return SourceReadiness(0, 0, 0, ready)
    rows = {
        row.source_object_id: row
        for row in await session.scalars(
            select(orm.SourceObject).where(
                orm.SourceObject.source_tenant_id == source.source_tenant_id,
                orm.SourceObject.source_product == source.source_product,
                orm.SourceObject.connector_id == source.connector_id,
                orm.SourceObject.source_kind == source.source_kind,
                orm.SourceObject.source_object_id.in_(ids),
            )
        )
    }
    arrived = 0
    conflict = 0
    boot = ""
    if isinstance(source.raw_payload, dict):
        boot = str(source.raw_payload.get("bootId") or "")
    for item in ids:
        row = rows.get(item)
        if row is None:
            continue
        payload = row.raw_payload if isinstance(row.raw_payload, dict) else {}
        if _withdrawn(row) or (boot and payload.get("bootId") not in (None, "", boot)):
            conflict += 1
            continue
        arrived += 1
    ready = arrived == len(ids) and conflict == 0
    return SourceReadiness(len(ids), arrived, conflict, ready)


async def plan_readonly_review(
    session: AsyncSession, event: Any, *, now: datetime | None = None
) -> orm.ProbeReadonlyReview | None:
    readiness = await source_readiness(session, event)
    decision = evaluate_readonly(event, now=now, readiness=readiness)
    if decision.status in {"skipped", "clue"}:
        return None
    tenant, device = _device(event)
    existing = await session.scalar(
        select(orm.ProbeReadonlyReview).where(
            orm.ProbeReadonlyReview.source_tenant_id == tenant,
            orm.ProbeReadonlyReview.device_id == device,
            orm.ProbeReadonlyReview.object_key == decision.object_key,
            orm.ProbeReadonlyReview.purpose == PURPOSE,
            orm.ProbeReadonlyReview.evidence_fingerprint == decision.fingerprint,
        )
    )
    if existing is not None:
        if existing.status in {"waiting_evidence", "human_todo", "manual_required"} and (
            existing.status != decision.status or existing.reason != decision.reason
        ):
            existing.status = decision.status
            existing.reason = decision.reason
            existing.snapshot = decision.snapshot
        return existing
    latest = await session.scalar(
        select(orm.ProbeReadonlyReview)
        .where(
            orm.ProbeReadonlyReview.event_id == event.event_id,
            orm.ProbeReadonlyReview.purpose == PURPOSE,
        )
        .order_by(orm.ProbeReadonlyReview.version.desc())
    )
    version = 1 if latest is None else latest.version + 1
    if latest is not None and decision.fingerprint != latest.evidence_fingerprint:
        latest.status = "superseded"
        latest.claim_owner = None
        latest.claim_expires_at = None
    row = orm.ProbeReadonlyReview(
        review_id=f"ror-{uuid4().hex}",
        source_tenant_id=tenant,
        device_id=device,
        event_id=event.event_id,
        object_key=decision.object_key,
        purpose=PURPOSE,
        evidence_fingerprint=decision.fingerprint,
        version=version,
        status=decision.status,
        reason=decision.reason,
        snapshot=decision.snapshot,
        assessment=None,
        attempt_count=0,
    )
    session.add(row)
    return row


async def publish_readonly_result(
    session: AsyncSession,
    review_id: str,
    *,
    version: int,
    assessment: dict[str, Any],
) -> orm.ProbeReadonlyReview | None:
    row = await session.get(orm.ProbeReadonlyReview, review_id)
    if row is None or row.version != version or row.status == "superseded":
        return None
    current = await session.scalar(
        select(orm.ProbeReadonlyReview)
        .where(
            orm.ProbeReadonlyReview.event_id == row.event_id,
            orm.ProbeReadonlyReview.purpose == PURPOSE,
        )
        .order_by(orm.ProbeReadonlyReview.version.desc())
    )
    if current is None or current.review_id != review_id:
        return None
    event = await session.get(orm.SecurityEvent, row.event_id)
    if event is None or event.status == "closed" or event.closed_at is not None:
        return None
    readiness = await source_readiness(session, event)
    if not readiness.ready and _representative_ids(await _primary_source(session, event)):
        return None
    row.assessment = {
        **assessment,
        "automatic_action_allowed": False,
        "include_response_execution": False,
        "sources": {
            "expected": readiness.expected,
            "arrived": readiness.arrived,
            "conflict": readiness.conflict,
        },
    }
    row.status = "adopted" if assessment.get("valid") is True else "rejected"
    row.attempt_count = int(row.attempt_count or 0) + 1
    row.claim_owner = None
    row.claim_expires_at = None
    return row


def _assessment(event: orm.SecurityEvent, readiness: SourceReadiness) -> dict[str, Any]:
    complete = readiness.ready and readiness.conflict == 0
    return {
        "valid": complete,
        "conclusion": "suspicious" if complete else "insufficient",
        "automatic_action_allowed": False,
        "include_response_execution": False,
        "gaps": ["writer_unknown", "encryption_unconfirmed"],
        "alternatives": ["backup_or_upgrade", "organize_same_extension"],
        "event_status": event.status,
    }


async def consume_readonly_reviews(
    session: AsyncSession,
    *,
    now: datetime | None = None,
    owner: str = "readonly-worker",
    limit: int = 20,
    event_id: str | None = None,
) -> dict[str, int]:
    current = now or datetime.now(UTC)
    enabled = review_enabled()
    query = (
        select(orm.ProbeReadonlyReview)
        .where(
            orm.ProbeReadonlyReview.purpose == PURPOSE,
            orm.ProbeReadonlyReview.status.in_(
                (
                    "pending_review",
                    "waiting_evidence",
                    "in_progress",
                    "human_todo",
                    "manual_required",
                )
            ),
        )
        .order_by(orm.ProbeReadonlyReview.created_at, orm.ProbeReadonlyReview.review_id)
        .limit(limit)
        .with_for_update(skip_locked=True)
    )
    if event_id:
        query = query.where(orm.ProbeReadonlyReview.event_id == event_id)
    rows = list(await session.scalars(query))
    stats = {"claimed": 0, "completed": 0, "waiting": 0, "manual": 0, "retried": 0}
    for row in rows:
        event = await session.get(orm.SecurityEvent, row.event_id)
        if event is None:
            continue
        planned = await plan_readonly_review(session, event, now=current)
        if planned is None:
            continue
        if planned.review_id != row.review_id:
            row = planned
        if row.status in {"adopted", "rejected", "superseded"}:
            continue
        if not enabled:
            row.status = "manual_required"
            row.reason = "readonly_disabled"
            stats["manual"] += 1
            continue
        readiness = await source_readiness(session, event)
        if not readiness.ready:
            occurred = event.occurred_at or event.created_at or current
            stamp = occurred if occurred.tzinfo else occurred.replace(tzinfo=UTC)
            if current - stamp >= timedelta(seconds=WAIT_SECONDS):
                row.status = "human_todo"
                row.reason = "representative_sources_pending"
                stats["manual"] += 1
            else:
                row.status = "waiting_evidence"
                row.reason = "representative_sources_pending"
                stats["waiting"] += 1
            continue
        if row.status == "in_progress" and row.claim_expires_at and row.claim_expires_at > current:
            continue
        if int(row.attempt_count or 0) >= MAX_ATTEMPTS:
            row.status = "human_todo"
            row.reason = "readonly_attempts_exhausted"
            stats["manual"] += 1
            continue
        if row.status == "in_progress":
            stats["retried"] += 1
        row.status = "in_progress"
        row.claim_owner = owner
        row.claim_expires_at = current + timedelta(seconds=CLAIM_SECONDS)
        stats["claimed"] += 1
        published = await publish_readonly_result(
            session,
            row.review_id,
            version=row.version,
            assessment=_assessment(event, readiness),
        )
        if published is not None:
            stats["completed"] += 1
    return stats


async def citing_events(session: AsyncSession, source: orm.SourceObject) -> list[orm.SecurityEvent]:
    anchors = list(
        await session.scalars(
            select(orm.SourceObject).where(
                orm.SourceObject.source_tenant_id == source.source_tenant_id,
                orm.SourceObject.source_product == source.source_product,
                orm.SourceObject.connector_id == source.connector_id,
                orm.SourceObject.source_kind == source.source_kind,
                orm.SourceObject.raw_payload["source"]["eventName"].astext == "RANSOMWARE_ACTIVITY",
                orm.SourceObject.raw_payload[("payload", "representativeIds")].contains(
                    [source.source_object_id]
                ),
            )
        )
    )
    record_ids = [source.source_record_id, *[row.source_record_id for row in anchors]]
    event_ids = list(
        await session.scalars(
            select(orm.SourceEventLink.event_id).where(
                orm.SourceEventLink.source_record_id.in_(record_ids)
            )
        )
    )
    event_ids.extend(
        await session.scalars(
            select(orm.SecurityEvent.event_id).where(
                orm.SecurityEvent.current_primary_source_record_id.in_(record_ids)
            )
        )
    )
    if source.source_object_id:
        event_ids.extend(
            await session.scalars(
                select(orm.SecurityEvent.event_id).where(
                    orm.SecurityEvent.creation_source_ref["source_object_id"].astext
                    == source.source_object_id
                )
            )
        )
    if not event_ids:
        return []
    return list(
        await session.scalars(
            select(orm.SecurityEvent).where(orm.SecurityEvent.event_id.in_(set(event_ids)))
        )
    )


async def recheck_late_evidence(
    session: AsyncSession, source: orm.SourceObject, *, now: datetime | None = None
) -> dict[str, int]:
    from app.services.investigation_group import refresh_groups

    events = await citing_events(session, source)
    planned = 0
    for event in events:
        if not is_ohos_probe_event(event, source_product=None):
            continue
        if await plan_readonly_review(session, event, now=now) is not None:
            planned += 1
    tenant = source.source_tenant_id
    await refresh_groups(session, tenant, source.connector_id)
    consumed = await consume_readonly_reviews(
        session, now=now, event_id=None, owner="late-evidence"
    )
    return {"planned": planned, **consumed}


async def recheck_source_record(session_factory, source_record_id: str) -> dict[str, int] | None:
    async with session_factory() as session:
        async with session.begin():
            source = await session.get(orm.SourceObject, source_record_id)
            if source is None:
                return None
            product = (source.source_product or "").lower()
            if product not in {"ohos_edr_probe", "ohos_probe"}:
                return None
            return await recheck_late_evidence(session, source)


def replay_six(events: list[Any], *, old_policy, new_enabled: bool) -> dict[str, Any]:
    old = [old_policy.evaluate(event, link_role="primary", source_product="ohos_edr_probe")
           for event in events]
    plans = [evaluate_readonly(event) for event in events] if new_enabled else []
    return {
        "old_eligible": sum(item.eligible for item in old),
        "readonly_plans": [item for item in plans if item.eligible],
        "clues": [item for item in plans if item.status == "clue"],
        "actions": 0,
    }


def review_view(row: orm.ProbeReadonlyReview) -> dict[str, Any]:
    snapshot = row.snapshot if isinstance(row.snapshot, dict) else {}
    return {
        "review_id": row.review_id,
        "version": row.version,
        "status": row.status,
        "status_label": STATUS_LABELS.get(row.status, row.status),
        "reason": row.reason,
        "purpose": row.purpose,
        "evidence_fingerprint": row.evidence_fingerprint,
        "attempt_count": row.attempt_count,
        "assessment": row.assessment,
        "automatic_action_allowed": False,
        "expected": snapshot.get("expected"),
        "arrived": snapshot.get("arrived"),
        "conflict": snapshot.get("conflict"),
        "claim_owner": row.claim_owner,
    }
