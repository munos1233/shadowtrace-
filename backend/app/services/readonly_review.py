"""高风险但归因不足事件的只读复核。模型只建议受限补证，实际下发由独立策略和审批门决定。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.contracts import get_telemetry_evidence_port
from app.core.config import get_settings
from app.core.probe_access import PROBE_PRODUCTS
from app.db import models as orm
from app.services.auto_investigate_policy import _normalized_snapshot, is_ohos_probe_event

PURPOSE = "readonly_review"
WAIT_SECONDS = 30
CLAIM_SECONDS = 30
MAX_ATTEMPTS = 5
_FILE_REP_EVENTS = frozenset(
    {
        "FILE_CLOSE_WRITE",
        "FILE_MOVED_TO",
        "FILE_MOVED_FROM",
        "FILE_CREATE",
        "FILE_MODIFY",
        "FILE_DELETE",
        "FILE_ATTRIB",
        "FILE_WRITER_EVIDENCE",
    }
)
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


def _event_facts(event: Any, readiness: SourceReadiness | None = None) -> dict[str, Any]:
    normalized = _normalized_snapshot(event)
    evidence = normalized.get("probe_policy_evidence")
    evidence = evidence if isinstance(evidence, dict) else {}
    ready = readiness.ready if readiness is not None else snapshot_ready(normalized) is True
    return {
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
        "arrived": readiness.arrived if (readiness is not None and readiness.ready) else None,
        "conflict": readiness.conflict if readiness is not None else None,
    }


def evidence_fingerprint(event: Any, readiness: SourceReadiness | None = None) -> str:
    return _digest(_event_facts(event, readiness))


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
    proactive = (
        getattr(get_settings(), "probe_autonomy_enabled", False)
        and severity in {"high", "critical"}
        and reason
        in {
            "weak_attribution",
            "insufficient_evidence",
            "aggregate_without_attribution",
            "ioc_without_verified_identity",
            "rule_without_verified_identity",
        }
    )
    if (reason in _WEAK and not proactive) or severity in {"low", "medium"}:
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
    if not proactive and (severity != "critical" or not combined):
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


def _is_ransomware_anchor(source: orm.SourceObject, event: Any) -> bool:
    payload = source.raw_payload if isinstance(source.raw_payload, dict) else {}
    src_meta = payload.get("source") if isinstance(payload.get("source"), dict) else {}
    if str(src_meta.get("eventName") or "") == "RANSOMWARE_ACTIVITY":
        return True
    normalized = _normalized_snapshot(event)
    rule = str(normalized.get("ioc_rule_id") or normalized.get("rule_id") or "")
    return "ransomware" in rule or str(normalized.get("source_event_name") or "") == "RANSOMWARE_ACTIVITY"


async def source_readiness(session: AsyncSession, event: Any) -> SourceReadiness:
    source = await _primary_source(session, event)
    ids = _representative_ids(source)
    if source is None or not ids:
        flag = snapshot_ready(_normalized_snapshot(event))
        ready = flag is True or (
            getattr(get_settings(), "probe_autonomy_enabled", False)
            and flag is None
            and source is not None
            and not _withdrawn(source)
        )
        return SourceReadiness(0, 0, 0, ready)
    unique_ids = list(dict.fromkeys(ids))
    dup_conflicts = len(ids) - len(unique_ids)
    rows = {
        row.source_object_id: row
        for row in await session.scalars(
            select(orm.SourceObject).where(
                orm.SourceObject.source_tenant_id == source.source_tenant_id,
                orm.SourceObject.source_product == source.source_product,
                orm.SourceObject.connector_id == source.connector_id,
                orm.SourceObject.source_kind == source.source_kind,
                orm.SourceObject.source_object_id.in_(unique_ids),
            )
        )
    }
    arrived = 0
    conflict = dup_conflicts
    raw_anchor = source.raw_payload if isinstance(source.raw_payload, dict) else {}
    norm_anchor = source.normalized if isinstance(source.normalized, dict) else {}
    evidence_port = get_telemetry_evidence_port()
    normalized_boot_id = evidence_port.normalized_boot_id
    boot = normalized_boot_id(raw_anchor.get("bootId")) or normalized_boot_id(
        norm_anchor.get("boot_id")
    )
    check_file_type = _is_ransomware_anchor(source, event)
    for item in unique_ids:
        row = rows.get(item)
        if row is None:
            continue
        payload = row.raw_payload if isinstance(row.raw_payload, dict) else {}
        norm = row.normalized if isinstance(row.normalized, dict) else {}
        if _withdrawn(row):
            conflict += 1
            continue
        if boot:
            row_boot = normalized_boot_id(payload.get("bootId")) or normalized_boot_id(
                norm.get("boot_id")
            )
            if not row_boot or row_boot != boot:
                conflict += 1
                continue
        if check_file_type:
            src_meta = payload.get("source") if isinstance(payload.get("source"), dict) else {}
            ev_name = str(src_meta.get("eventName") or norm.get("source_event_name") or "")
            if ev_name not in _FILE_REP_EVENTS:
                conflict += 1
                continue
        arrived += 1
    ready = arrived == len(ids) and conflict == 0
    if (
        ready
        and boot
        and evidence_port.ransomware_window(source, {"connector_id": source.connector_id}, boot)
        is not None
    ):
        evidence = await evidence_port.inspect_ransomware_activity(
            session,
            {
                "source_tenant_id": source.source_tenant_id,
                "source_product": source.source_product,
                "connector_id": source.connector_id,
                "source_object_id": source.source_object_id,
            },
            boot,
        )
        anchor_window = next(
            (w for w in evidence.windows if w.event_id == source.source_object_id),
            evidence.windows[0] if evidence.windows else None,
        )
        if anchor_window is not None and anchor_window.reason == "combined":
            if "combination" in evidence.gaps or anchor_window.matched_objects < 3:
                conflict += max(1, 3 - anchor_window.matched_objects)
                ready = False
    return SourceReadiness(len(ids), arrived, conflict, ready)


async def _resolve_plan_context(
    session: AsyncSession, event: Any, *, now: datetime | None = None
) -> tuple[Any, str, list[str], SourceReadiness, ReadonlyDecision]:
    readiness = await source_readiness(session, event)
    decision = evaluate_readonly(event, now=now, readiness=readiness)
    fallback_key = decision.object_key
    object_key, member_ids = await _work_group_scope(session, event, fallback_key)
    if object_key == fallback_key or not member_ids or decision.status in {"skipped", "clue"}:
        return event, object_key, member_ids, readiness, decision

    group = await session.scalar(
        select(orm.ProbeInvestigationGroup).where(
            orm.ProbeInvestigationGroup.source_tenant_id == _device(event)[0],
            orm.ProbeInvestigationGroup.device_id == _device(event)[1],
            orm.ProbeInvestigationGroup.split.is_(False),
            orm.ProbeInvestigationGroup.group_id == object_key.rsplit(":group:", 1)[-1],
        )
    )
    members = list(
        await session.scalars(
            select(orm.SecurityEvent)
            .where(orm.SecurityEvent.event_id.in_(sorted(member_ids)))
            .order_by(orm.SecurityEvent.event_id)
        )
    )
    by_id = {m.event_id: m for m in members}
    if getattr(event, "event_id", None) and event.event_id not in by_id:
        by_id[event.event_id] = event
    critical_members: list[tuple[Any, SourceReadiness, ReadonlyDecision]] = []
    for mid in sorted(by_id):
        member = by_id[mid]
        if member.status == "closed" or member.closed_at is not None:
            continue
        m_readiness = (
            readiness if member.event_id == getattr(event, "event_id", None) else await source_readiness(session, member)
        )
        m_decision = evaluate_readonly(member, now=now, readiness=m_readiness)
        if m_decision.status not in {"skipped", "clue"}:
            critical_members.append((member, m_readiness, m_decision))
    if not critical_members:
        return event, object_key, member_ids, readiness, decision

    primary_id = group.primary_event_id if group is not None else None
    crit_by_id = {m.event_id: (m, r, d) for m, r, d in critical_members}
    if primary_id in crit_by_id:
        anchor_event, _ar, anchor_decision = crit_by_id[primary_id]
    else:
        critical_members_sorted = sorted(
            critical_members,
            key=lambda item: (
                item[0].occurred_at or item[0].created_at or datetime.min.replace(tzinfo=UTC),
                item[0].event_id,
            ),
        )
        anchor_event, _ar, anchor_decision = critical_members_sorted[0]

    combined_readiness = SourceReadiness(
        expected=sum(r.expected for _m, r, _d in critical_members),
        arrived=sum(r.arrived for _m, r, _d in critical_members),
        conflict=sum(r.conflict for _m, r, _d in critical_members),
        ready=all(r.ready for _m, r, _d in critical_members),
    )
    group_facts = {
        "group_object_key": object_key,
        "members": [
            {"event_id": m.event_id, "facts": _event_facts(m, r)}
            for m, r, _d in sorted(critical_members, key=lambda item: item[0].event_id)
        ],
        "sources_ready": combined_readiness.ready,
        "expected": combined_readiness.expected,
        "arrived": combined_readiness.arrived if combined_readiness.ready else None,
        "conflict": combined_readiness.conflict,
    }
    group_fp = _digest(group_facts)
    combined_decision = evaluate_readonly(anchor_event, now=now, readiness=combined_readiness)
    group_snapshot = {
        **combined_decision.snapshot,
        "expected": combined_readiness.expected,
        "arrived": combined_readiness.arrived,
        "conflict": combined_readiness.conflict,
        "sources_ready": combined_readiness.ready,
        "object_key": object_key,
    }
    final_decision = ReadonlyDecision(
        eligible=combined_decision.eligible,
        status=combined_decision.status,
        reason=combined_decision.reason,
        object_key=object_key,
        fingerprint=group_fp,
        snapshot=group_snapshot,
    )
    return anchor_event, object_key, member_ids, combined_readiness, final_decision


async def _retire_other_active_reviews(
    session: AsyncSession,
    *,
    tenant: str,
    device: str,
    object_key: str,
    keep_review_id: str | None,
    reason: str | None = None,
) -> None:
    conditions = [
        orm.ProbeReadonlyReview.source_tenant_id == tenant,
        orm.ProbeReadonlyReview.device_id == device,
        orm.ProbeReadonlyReview.object_key == object_key,
        orm.ProbeReadonlyReview.purpose == PURPOSE,
        orm.ProbeReadonlyReview.status != "superseded",
    ]
    if keep_review_id is not None:
        conditions.append(orm.ProbeReadonlyReview.review_id != keep_review_id)
    active_others = list(await session.scalars(select(orm.ProbeReadonlyReview).where(*conditions)))
    for other in active_others:
        other.status = "superseded"
        if reason is not None:
            other.reason = reason
        other.claim_owner = None
        other.claim_expires_at = None


async def plan_readonly_review(
    session: AsyncSession, event: Any, *, now: datetime | None = None
) -> orm.ProbeReadonlyReview | None:
    anchor_event, object_key, member_ids, _readiness, decision = await _resolve_plan_context(
        session, event, now=now
    )
    if decision.status == "waiting_evidence" and getattr(
        get_settings(), "probe_autonomy_enabled", False
    ):
        from app.services.autonomy_work import plan

        await plan(
            session, anchor_event, {"engine": "rule", "gaps": ["representative_sources_pending"]}
        )
    if decision.status in {"skipped", "clue"}:
        if decision.reason == "strong_path" and getattr(
            get_settings(), "probe_autonomy_enabled", False
        ):
            from app.services.autonomy_work import plan

            await plan(session, event)
        return None
    tenant, device = _device(anchor_event)
    fallback_key = f"{device}:{getattr(event, 'event_id', '')}"
    if object_key != fallback_key and member_ids:
        stale_singles = list(
            await session.scalars(
                select(orm.ProbeReadonlyReview).where(
                    orm.ProbeReadonlyReview.source_tenant_id == tenant,
                    orm.ProbeReadonlyReview.device_id == device,
                    orm.ProbeReadonlyReview.purpose == PURPOSE,
                    orm.ProbeReadonlyReview.event_id.in_(member_ids),
                    orm.ProbeReadonlyReview.object_key != object_key,
                    orm.ProbeReadonlyReview.status != "superseded",
                )
            )
        )
        for stale in stale_singles:
            stale.status = "superseded"
            stale.reason = "merged_into_group"
            stale.claim_owner = None
            stale.claim_expires_at = None
    existing = await session.scalar(
        select(orm.ProbeReadonlyReview).where(
            orm.ProbeReadonlyReview.source_tenant_id == tenant,
            orm.ProbeReadonlyReview.device_id == device,
            orm.ProbeReadonlyReview.object_key == object_key,
            orm.ProbeReadonlyReview.purpose == PURPOSE,
            orm.ProbeReadonlyReview.evidence_fingerprint == decision.fingerprint,
        )
    )
    max_version = int(
        await session.scalar(
            select(func.max(orm.ProbeReadonlyReview.version)).where(
                orm.ProbeReadonlyReview.source_tenant_id == tenant,
                orm.ProbeReadonlyReview.device_id == device,
                orm.ProbeReadonlyReview.object_key == object_key,
                orm.ProbeReadonlyReview.purpose == PURPOSE,
            )
        )
        or 0
    )
    if existing is not None:
        if existing.status == "superseded":
            await _retire_other_active_reviews(
                session,
                tenant=tenant,
                device=device,
                object_key=object_key,
                keep_review_id=existing.review_id,
            )
            existing.event_id = anchor_event.event_id
            existing.version = max_version + 1
            existing.status = decision.status
            existing.reason = decision.reason
            existing.snapshot = {**decision.snapshot, "object_key": object_key}
            existing.claim_owner = None
            existing.claim_expires_at = None
            return existing
        await _retire_other_active_reviews(
            session,
            tenant=tenant,
            device=device,
            object_key=object_key,
            keep_review_id=existing.review_id,
        )
        if existing.status in {"waiting_evidence", "human_todo", "manual_required"}:
            next_snapshot = {**decision.snapshot, "object_key": object_key}
            if (
                existing.event_id != anchor_event.event_id
                or existing.status != decision.status
                or existing.reason != decision.reason
                or existing.snapshot != next_snapshot
            ):
                existing.event_id = anchor_event.event_id
                existing.status = decision.status
                existing.reason = decision.reason
                existing.snapshot = next_snapshot
        return existing
    await _retire_other_active_reviews(
        session,
        tenant=tenant,
        device=device,
        object_key=object_key,
        keep_review_id=None,
    )
    row = orm.ProbeReadonlyReview(
        review_id=f"ror-{uuid4().hex}",
        source_tenant_id=tenant,
        device_id=device,
        event_id=anchor_event.event_id,
        object_key=object_key,
        purpose=PURPOSE,
        evidence_fingerprint=decision.fingerprint,
        version=max_version + 1,
        status=decision.status,
        reason=decision.reason,
        snapshot={**decision.snapshot, "object_key": object_key},
        assessment=None,
        attempt_count=0,
    )
    try:
        async with session.begin_nested():
            session.add(row)
            await session.flush()
    except IntegrityError:
        existing = await session.scalar(
            select(orm.ProbeReadonlyReview).where(
                orm.ProbeReadonlyReview.source_tenant_id == tenant,
                orm.ProbeReadonlyReview.device_id == device,
                orm.ProbeReadonlyReview.object_key == object_key,
                orm.ProbeReadonlyReview.purpose == PURPOSE,
                orm.ProbeReadonlyReview.evidence_fingerprint == decision.fingerprint,
            )
        )
        if existing is None:
            raise
        return existing
    return row


async def publish_readonly_result(
    session: AsyncSession,
    review_id: str,
    *,
    version: int,
    assessment: dict[str, Any],
    claim_token: str | None = None,
    now: datetime | None = None,
) -> orm.ProbeReadonlyReview | None:
    publish_now = now or datetime.now(UTC)
    row = await session.scalar(
        select(orm.ProbeReadonlyReview)
        .where(orm.ProbeReadonlyReview.review_id == review_id)
        .with_for_update()
    )
    if (
        row is None
        or row.version != version
        or row.status in {"superseded", "adopted", "rejected"}
    ):
        return None
    if claim_token is not None:
        if row.status != "in_progress" or row.claim_owner != claim_token:
            return None
        expires = row.claim_expires_at
        if expires is not None:
            exp_utc = expires if expires.tzinfo else expires.replace(tzinfo=UTC)
            if exp_utc <= publish_now:
                return None
    current = await session.scalar(
        select(orm.ProbeReadonlyReview)
        .where(
            orm.ProbeReadonlyReview.object_key == row.object_key,
            orm.ProbeReadonlyReview.purpose == PURPOSE,
            orm.ProbeReadonlyReview.status != "superseded",
        )
        .order_by(orm.ProbeReadonlyReview.version.desc())
    )
    if current is None or current.review_id != review_id:
        return None
    event = await session.get(orm.SecurityEvent, row.event_id)
    if event is None or event.status == "closed" or event.closed_at is not None:
        if claim_token is not None:
            row.status = "superseded"
            row.reason = "event_closed"
            row.claim_owner = None
            row.claim_expires_at = None
        return None
    if str(event.severity or "").lower() != "critical" and not (
        getattr(get_settings(), "probe_autonomy_enabled", False) and event.severity == "high"
    ):
        row.status = "superseded"
        row.reason = "event_ineligible"
        row.claim_owner = None
        row.claim_expires_at = None
        return None
    if _normalized_snapshot(event):
        _anchor, object_key, _members, readiness, decision = await _resolve_plan_context(
            session, event, now=publish_now
        )
        if decision.status in {"skipped", "clue"}:
            row.status = "superseded"
            row.reason = f"ineligible:{decision.reason}"
            row.claim_owner = None
            row.claim_expires_at = None
            return None
        if object_key != row.object_key or decision.fingerprint != row.evidence_fingerprint:
            return None
        if not readiness.ready and (
            readiness.expected > 0 or _representative_ids(await _primary_source(session, event))
        ):
            return None
    else:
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
    if row.status == "adopted" and getattr(get_settings(), "probe_autonomy_enabled", False):
        from app.services.autonomy_work import plan

        await plan(session, event, assessment)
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
        "engine": "local_readonly",
    }


async def _work_group_scope(
    session: AsyncSession, event: Any, fallback: str
) -> tuple[str, list[str]]:
    tenant, device = _device(event)
    event_id = str(getattr(event, "event_id", "") or "")
    if not event_id:
        return fallback, []
    group = await session.scalar(
        select(orm.ProbeInvestigationGroup).where(
            orm.ProbeInvestigationGroup.source_tenant_id == tenant,
            orm.ProbeInvestigationGroup.device_id == device,
            orm.ProbeInvestigationGroup.split.is_(False),
            orm.ProbeInvestigationGroup.member_event_ids.op("?")(event_id),
        )
    )
    if group is None:
        return fallback, [event_id]
    members = [str(item) for item in (group.member_event_ids or []) if item]
    return f"{device}:group:{group.group_id}", members or [event_id]


async def _work_object_key(session: AsyncSession, event: Any, fallback: str) -> str:
    key, _members = await _work_group_scope(session, event, fallback)
    return key


async def _model_assessment(
    event: orm.SecurityEvent, readiness: SourceReadiness
) -> dict[str, Any] | None:
    settings = get_settings()
    mode = str(getattr(settings, "llm_mode", "mock") or "mock").strip().lower()
    if mode == "mock":
        return None
    from app.api.v1.deps import _get_redis, _get_wm
    from app.core.llm.factory import get_llm_client
    from app.orchestration.convergence_guard import ConvergenceGuard
    from app.services.budget_service import BudgetService
    from app.services.probe_review import assess, snapshot

    timeline = await get_telemetry_evidence_port().read_timeline(event.event_id)
    if timeline is None or not timeline.entries:
        raise RuntimeError("probe_timeline_unavailable")
    current, _attestable = snapshot(timeline, [], str(_device(event)[1]), event.event_id)
    wm = await _get_wm()
    client = get_llm_client(
        settings=settings,
        require_usage=settings.llm_mode.strip().lower() != "mock",
        budget_service=BudgetService(redis=_get_redis(), settings=settings),
        convergence_guard=ConvergenceGuard(working_memory=wm.for_writer("ConvergenceGuard")),
    )
    try:
        result = await assess(event.event_id, current, None, client)
    finally:
        await client.aclose()
    from app.adapters.contracts import get_endpoint_disposition_port

    conclusion = str(result.get("conclusion") or "insufficient")
    return {
        "valid": readiness.ready and readiness.conflict == 0,
        "conclusion": conclusion,
        "automatic_action_allowed": False,
        "include_response_execution": False,
        "gaps": ["writer_unknown", "encryption_unconfirmed"],
        "alternatives": [str(result.get("alternative") or "backup_or_upgrade")],
        "event_status": event.status,
        "engine": "model",
        "request": get_endpoint_disposition_port().review_request(result),
        "model": result.get("model"),
        "explanation": result.get("explanation"),
        "next_check": result.get("next_check"),
        "references": result.get("references", []),
    }


def _claimable_queue_query(
    statuses: tuple[str, ...],
    take: int,
    *,
    current: datetime,
    event_id: str | None = None,
    group_key: str | None = None,
    cursor: tuple[datetime, str] | None = None,
):
    conditions = [orm.ProbeReadonlyReview.purpose == PURPOSE]
    if "in_progress" in statuses and "pending_review" in statuses:
        conditions.append(
            or_(
                orm.ProbeReadonlyReview.status == "pending_review",
                and_(
                    orm.ProbeReadonlyReview.status == "in_progress",
                    or_(
                        orm.ProbeReadonlyReview.claim_expires_at.is_(None),
                        orm.ProbeReadonlyReview.claim_expires_at <= current,
                    ),
                ),
            )
        )
    elif statuses == ("human_todo",):
        conditions.append(orm.ProbeReadonlyReview.status == "human_todo")
        conditions.append(orm.ProbeReadonlyReview.reason == "representative_sources_pending")
    else:
        conditions.append(orm.ProbeReadonlyReview.status.in_(statuses))
    if event_id:
        if group_key:
            conditions.append(
                or_(
                    orm.ProbeReadonlyReview.event_id == event_id,
                    orm.ProbeReadonlyReview.object_key == group_key,
                )
            )
        else:
            conditions.append(orm.ProbeReadonlyReview.event_id == event_id)
    if cursor is not None:
        cur_at, cur_id = cursor
        conditions.append(
            or_(
                orm.ProbeReadonlyReview.created_at > cur_at,
                and_(
                    orm.ProbeReadonlyReview.created_at == cur_at,
                    orm.ProbeReadonlyReview.review_id > cur_id,
                ),
            )
        )
    return (
        select(orm.ProbeReadonlyReview)
        .where(*conditions)
        .order_by(orm.ProbeReadonlyReview.created_at, orm.ProbeReadonlyReview.review_id)
        .limit(take)
        .with_for_update(skip_locked=True)
    )


def _snapshot_event(event: orm.SecurityEvent) -> SimpleNamespace:
    return SimpleNamespace(
        event_id=event.event_id,
        status=event.status,
        severity=event.severity,
        occurred_at=event.occurred_at,
        created_at=event.created_at,
        creation_source_ref=dict(event.creation_source_ref or {}),
        raw_alert_snapshot=dict(event.raw_alert_snapshot or {}),
        current_primary_source_record_id=event.current_primary_source_record_id,
    )


async def _claim_readonly_jobs(
    session: AsyncSession,
    *,
    current: datetime,
    owner: str,
    limit: int,
    event_id: str | None,
) -> tuple[list[tuple[str, int, str, Any, SourceReadiness]], dict[str, int]]:
    enabled = review_enabled()
    group_key: str | None = None
    if event_id:
        target_ev = await session.get(orm.SecurityEvent, event_id)
        if target_ev is not None:
            fallback = f"{_device(target_ev)[1]}:{target_ev.event_id}"
            resolved_key, _members = await _work_group_scope(session, target_ev, fallback)
            if resolved_key != fallback:
                group_key = resolved_key

    stats = {
        "claimed": 0,
        "completed": 0,
        "waiting": 0,
        "manual": 0,
        "retried": 0,
        "local_readonly": 0,
        "model": 0,
    }
    jobs: list[tuple[str, int, str, Any, SourceReadiness]] = []
    claimed_ids: set[str] = set()
    batch_size = max(1, limit)

    async def _process_row(row: orm.ProbeReadonlyReview, *, recovery: bool) -> None:
        nonlocal stats
        event = await session.get(orm.SecurityEvent, row.event_id)
        if event is None:
            row.status = "superseded"
            row.reason = "event_missing"
            row.claim_owner = None
            row.claim_expires_at = None
            return
        if event.status == "closed" or event.closed_at is not None:
            row.status = "superseded"
            row.reason = "event_closed"
            row.attempt_count = int(row.attempt_count or 0) + 1
            row.claim_owner = None
            row.claim_expires_at = None
            return
        if recovery:
            anchor_event, _obj_key, _members, readiness, decision = await _resolve_plan_context(
                session, event, now=current
            )
            if decision.status in {"skipped", "clue"}:
                row.status = "superseded"
                row.reason = "event_ineligible"
                row.claim_owner = None
                row.claim_expires_at = None
                return
            if not readiness.ready:
                return
            event = anchor_event
        planned = await plan_readonly_review(session, event, now=current)
        if planned is None:
            row.status = "superseded"
            row.reason = "event_ineligible"
            row.claim_owner = None
            row.claim_expires_at = None
            return
        if planned.review_id != row.review_id:
            row = planned
        if row.review_id in claimed_ids or row.status in {"adopted", "rejected", "superseded"}:
            return
        if not enabled:
            row.status = "manual_required"
            row.reason = "readonly_disabled"
            stats["manual"] += 1
            return
        anchor_event, _obj_key, _members, readiness, _decision = await _resolve_plan_context(
            session, event, now=current
        )
        if not readiness.ready:
            occurred = anchor_event.occurred_at or anchor_event.created_at or current
            stamp = occurred if occurred.tzinfo else occurred.replace(tzinfo=UTC)
            if current - stamp >= timedelta(seconds=WAIT_SECONDS):
                row.status = "human_todo"
                row.reason = "representative_sources_pending"
                stats["manual"] += 1
            else:
                row.status = "waiting_evidence"
                row.reason = "representative_sources_pending"
                stats["waiting"] += 1
            return
        if row.status == "in_progress" and row.claim_expires_at:
            exp_utc = row.claim_expires_at if row.claim_expires_at.tzinfo else row.claim_expires_at.replace(tzinfo=UTC)
            if exp_utc > current:
                return
        if int(row.attempt_count or 0) >= MAX_ATTEMPTS:
            row.status = "human_todo"
            row.reason = "readonly_attempts_exhausted"
            stats["manual"] += 1
            return
        if row.status == "in_progress":
            stats["retried"] += 1
        claim_token = f"{owner}:{uuid4().hex}"
        row.status = "in_progress"
        row.claim_owner = claim_token
        row.claim_expires_at = current + timedelta(seconds=CLAIM_SECONDS)
        claimed_ids.add(row.review_id)
        stats["claimed"] += 1
        jobs.append((row.review_id, row.version, claim_token, anchor_event, readiness))

    phases: tuple[tuple[tuple[str, ...], int, bool], ...] = (
        (("pending_review", "in_progress"), 25, False),
        (("waiting_evidence",), 25, False),
        (("human_todo",), 10, True),
    )
    for statuses, max_batches, is_recovery in phases:
        cursor: tuple[datetime, str] | None = None
        for _ in range(max_batches):
            if len(jobs) >= limit:
                break
            batch = list(
                await session.scalars(
                    _claimable_queue_query(
                        statuses,
                        batch_size,
                        current=current,
                        event_id=event_id,
                        group_key=group_key,
                        cursor=cursor,
                    )
                )
            )
            if not batch:
                break
            cursor = (batch[-1].created_at, batch[-1].review_id)
            for row in batch:
                if len(jobs) >= limit:
                    break
                await _process_row(row, recovery=is_recovery)
            if len(batch) < batch_size:
                break
    return jobs, stats


async def consume_readonly_reviews(
    session: AsyncSession,
    *,
    now: datetime | None = None,
    owner: str = "readonly-worker",
    limit: int = 20,
    event_id: str | None = None,
) -> dict[str, int]:
    current = now or datetime.now(UTC)
    jobs, stats = await _claim_readonly_jobs(
        session, current=current, owner=owner, limit=limit, event_id=event_id
    )
    for review_id, version, claim_token, event, readiness in jobs:
        assessment = _assessment(event, readiness)
        try:
            modeled = await _model_assessment(event, readiness)
        except Exception:
            row = await session.scalar(
                select(orm.ProbeReadonlyReview)
                .where(orm.ProbeReadonlyReview.review_id == review_id)
                .with_for_update()
            )
            if (
                row is None
                or row.version != version
                or row.status != "in_progress"
                or row.claim_owner != claim_token
            ):
                continue
            row.attempt_count = int(row.attempt_count or 0) + 1
            if int(row.attempt_count or 0) >= MAX_ATTEMPTS:
                row.status = "human_todo"
                row.reason = "readonly_model_failed"
                row.claim_owner = None
                row.claim_expires_at = None
                stats["manual"] += 1
                continue
            row.status = "pending_review"
            row.reason = "readonly_model_retry"
            row.claim_owner = None
            row.claim_expires_at = None
            stats["retried"] += 1
            continue
        if modeled is not None:
            assessment = modeled
            stats["model"] += 1
        else:
            stats["local_readonly"] += 1
        published = await publish_readonly_result(
            session,
            review_id,
            version=version,
            assessment=assessment,
            claim_token=claim_token,
            now=now,
        )
        if published is not None:
            stats["completed"] += 1
    return stats


async def consume_readonly_reviews_detached(
    session_factory: Any,
    *,
    now: datetime | None = None,
    owner: str = "readonly-worker",
    limit: int = 20,
    event_id: str | None = None,
) -> dict[str, int]:
    """短事务认领、释放行锁后再调用外部大模型，最后短事务发布结果。"""
    current = now or datetime.now(UTC)
    async with session_factory() as session, session.begin():
        raw_jobs, stats = await _claim_readonly_jobs(
            session, current=current, owner=owner, limit=limit, event_id=event_id
        )
        jobs = [
            (review_id, version, claim_token, _snapshot_event(event), readiness)
            for review_id, version, claim_token, event, readiness in raw_jobs
        ]
    for review_id, version, claim_token, event_snap, readiness in jobs:
        assessment = _assessment(event_snap, readiness)
        modeled: dict[str, Any] | None = None
        failed = False
        try:
            modeled = await _model_assessment(event_snap, readiness)
        except Exception:
            failed = True
        async with session_factory() as session, session.begin():
            if failed:
                row = await session.scalar(
                    select(orm.ProbeReadonlyReview)
                    .where(orm.ProbeReadonlyReview.review_id == review_id)
                    .with_for_update()
                )
                if (
                    row is None
                    or row.version != version
                    or row.status != "in_progress"
                    or row.claim_owner != claim_token
                ):
                    continue
                row.attempt_count = int(row.attempt_count or 0) + 1
                if int(row.attempt_count or 0) >= MAX_ATTEMPTS:
                    row.status = "human_todo"
                    row.reason = "readonly_model_failed"
                    row.claim_owner = None
                    row.claim_expires_at = None
                    stats["manual"] += 1
                else:
                    row.status = "pending_review"
                    row.reason = "readonly_model_retry"
                    row.claim_owner = None
                    row.claim_expires_at = None
                    stats["retried"] += 1
                continue
            if modeled is not None:
                assessment = modeled
                stats["model"] += 1
            else:
                stats["local_readonly"] += 1
            published = await publish_readonly_result(
                session,
                review_id,
                version=version,
                assessment=assessment,
                claim_token=claim_token,
                now=now,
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
        product_cond = (
            or_(
                orm.SecurityEvent.creation_source_ref["source_product"].astext.in_(PROBE_PRODUCTS),
                orm.SecurityEvent.creation_source_ref["source_product"].astext.is_(None),
            )
            if source.source_product in PROBE_PRODUCTS
            else orm.SecurityEvent.creation_source_ref["source_product"].astext
            == source.source_product
        )
        event_ids.extend(
            await session.scalars(
                select(orm.SecurityEvent.event_id).where(
                    orm.SecurityEvent.creation_source_ref["source_tenant_id"].astext
                    == source.source_tenant_id,
                    orm.SecurityEvent.creation_source_ref["connector_id"].astext
                    == source.connector_id,
                    product_cond,
                    orm.SecurityEvent.creation_source_ref["source_object_id"].astext
                    == source.source_object_id,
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


async def _prepare_late_evidence(
    session: AsyncSession, source: orm.SourceObject, *, now: datetime | None = None
) -> tuple[list[orm.SecurityEvent], int]:
    from app.services.investigation_group import refresh_groups

    await session.flush()
    events = await citing_events(session, source)
    if not events:
        return [], 0
    await refresh_groups(session, source.source_tenant_id, source.connector_id)
    planned = 0
    seen_targets: set[str] = set()
    targets: list[orm.SecurityEvent] = []
    for event in events:
        if not is_ohos_probe_event(event, source_product=None):
            continue
        if getattr(get_settings(), "probe_autonomy_enabled", False):
            from app.services.autonomy_work import source_updated

            await source_updated(session, event, source)
        row = await plan_readonly_review(session, event, now=now)
        if row is not None:
            planned += 1
            if row.object_key not in seen_targets:
                seen_targets.add(row.object_key)
                targets.append(event)
    await session.flush()
    return targets, planned


async def recheck_late_evidence(
    session: AsyncSession, source: orm.SourceObject, *, now: datetime | None = None
) -> dict[str, int]:
    events, planned = await _prepare_late_evidence(session, source, now=now)
    consumed = {
        "claimed": 0,
        "completed": 0,
        "waiting": 0,
        "manual": 0,
        "retried": 0,
        "local_readonly": 0,
        "model": 0,
    }
    for event in events:
        part = await consume_readonly_reviews(
            session, now=now, event_id=event.event_id, owner="late-evidence"
        )
        for key, value in part.items():
            consumed[key] = consumed.get(key, 0) + value
    return {"planned": planned, **consumed}


async def recheck_source_record(session_factory, source_record_id: str) -> dict[str, int] | None:
    async with session_factory() as session, session.begin():
        source = await session.get(orm.SourceObject, source_record_id)
        if source is None:
            return None
        product = (source.source_product or "").lower()
        if product not in PROBE_PRODUCTS:
            return None
        events, planned = await _prepare_late_evidence(session, source)
        event_ids = [event.event_id for event in events]
    consumed = {
        "claimed": 0,
        "completed": 0,
        "waiting": 0,
        "manual": 0,
        "retried": 0,
        "local_readonly": 0,
        "model": 0,
    }
    for eid in event_ids:
        part = await consume_readonly_reviews_detached(
            session_factory, event_id=eid, owner="late-evidence"
        )
        for key, value in part.items():
            consumed[key] = consumed.get(key, 0) + value
    return {"planned": planned, **consumed}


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
