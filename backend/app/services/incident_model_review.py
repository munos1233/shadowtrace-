"""跨域案件的人工只读研判。隔离模型调用、案件发布与处置三条路径。"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from uuid import uuid4

from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import defer

from app.core.auth import ROLE_ANALYST, ROLE_APPROVER, Principal
from app.core.config import Settings
from app.core.sanitization import redact_sensitive_text
from app.db import models as orm
from app.services import incident_assessment as assessment
from app.services import incident_work as work
from app.services.analysis_admission import WEAK_REASONS, model_issue, price_binding
from app.services.incident_review_evidence import (
    Admission,
    admit_incident,
    evidence_issue,
    project_incident,
)

Case = orm.CrossDomainIncident
Record = orm.IncidentModelReview
Factory = async_sessionmaker[AsyncSession]
LEASE_SECONDS = 140


def digest(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":")
    )
    return hashlib.sha256(encoded.encode()).hexdigest()


class IncidentReviewConflict(Exception):
    def __init__(self, reason: str = "changed") -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class ReviewSubject:
    kind: str
    incident: Case | None = None
    event_name: str | None = None
    evidence_reason: str | None = None
    subject_observation: str | None = None
    timing: str | None = None


def admit(subject: ReviewSubject) -> Admission:
    if (
        subject.event_name in {"PROC_FORK", "PROC_EXIT", "COLLECTOR_GAP"}
        or subject.kind == "telemetry"
    ):
        return Admission(False, "telemetry_only")
    if subject.kind == "security_event":
        weak = (
            subject.subject_observation in {"candidate", "fd_candidate", "audit_open_candidate"}
            or subject.timing == "live_lookup"
            or subject.evidence_reason in WEAK_REASONS
            or subject.evidence_reason is None
        )
        return Admission(False, "weak_attribution" if weak else "single_event")
    if subject.kind == "incident" and subject.incident is not None:
        return admit_incident(subject.incident)
    return Admission(
        False,
        {
            "pending": "pending_correlation",
            "candidate": "shadow_candidate",
            "baseline": "shared_context",
        }.get(subject.kind, "not_strong_case"),
    )


def case_version(incident: Case) -> str:
    return str(incident.publication_version)


def valid_reason(reason: str) -> str:
    reason = reason.strip()
    if (
        len(reason) > 500
        or sum(c.isalnum() for c in reason) < 4
        or "\x00" in reason
        or redact_sensitive_text(reason) != reason
    ):
        raise ValueError("请填写 4 至 500 个字符的审阅理由，勿提交凭据")
    return reason


def _model(settings: Settings) -> dict[str, Any]:
    return {
        "provider": settings.llm_mode.strip().lower(),
        "endpoint": digest(settings.llm_api_base_url.strip()),
        "environment": settings.app_env.strip().lower(),
        "primary": settings.llm_primary_model,
        "fallback": settings.llm_fallback_models,
        "prompt": assessment.PROMPT_KEY,
        "prices": price_binding(settings),
    }


def _review_view(row: Record) -> dict[str, Any]:
    if row.state != "completed" or not row.result or row.finished_at is None:
        raise IncidentReviewConflict()
    return {
        **row.result,
        "actor": row.actor,
        "reason": row.reason,
        "created_at": row.finished_at.isoformat(),
        "simulated": row.simulated,
        "evidence_fingerprint": row.evidence_fingerprint,
        "case_version": str(row.publication_version),
    }


@dataclass
class _Snapshot:
    view: dict[str, Any]
    now: datetime
    revision: int
    evidence: dict[str, Any]
    key: str = ""
    active: Record | None = None


async def _snapshot(
    db: AsyncSession,
    incident_id: str,
    principal: Principal,
    settings: Settings,
    *,
    lock: bool = False,
) -> _Snapshot:
    tenant = principal.tenant_id
    if (
        not tenant
        or not principal.subject.strip()
        or not principal.has_any_role([ROLE_ANALYST, ROLE_APPROVER])
    ):
        raise IncidentReviewConflict("not_found")
    from app.services.business_scope import scope_for

    scope = scope_for(principal, settings)
    grant = scope[1] if scope else None
    query = (
        select(Case)
        .options(defer(Case.weak_context))
        .where(
            Case.incident_id == incident_id,
            Case.source_tenant_id == tenant,
            work.permission(Case, tenant, grant),
        )
    )
    if lock:
        query = query.with_for_update()
    row = await db.scalar(query)
    if row is None:
        raise IncidentReviewConflict("not_found")
    # 领取、上报、解决与重开使用同一行锁和当前发布版。队列的人工提级不影响准入。
    latest = await db.scalar(
        select(work.Log)
        .where(
            work.Log.incident_id == incident_id,
            work.Log.source_tenant_id == tenant,
            work.Log.publication_version <= row.publication_version,
        )
        .order_by(work.Log.publication_version.desc(), work.Log.revision.desc())
        .limit(1)
    )
    current = latest if latest and latest.publication_version == row.publication_version else None
    owner = current.owner if current else row.work_owner
    resolved = bool(current and current.state == "resolved")
    assigned = bool(owner and owner != principal.subject)
    if latest and latest.state == "escalated":
        target = latest.details.get("assignee")
        assigned = bool(
            (target and target != principal.subject)
            or principal.subject == (latest.details.get("from_owner") or latest.actor)
        )
    now = (await db.execute(select(func.clock_timestamp()))).scalar_one()
    simulated = settings.llm_mode.strip().lower() == "mock"
    issue = await evidence_issue(db, row)
    view: dict[str, Any] = {
        "eligible": False,
        "can_confirm": False,
        "reason": issue,
        "called": False,
        "reused": False,
        "in_progress": False,
        "case_version": case_version(row),
        "publication_version": row.publication_version,
        "simulated": simulated,
        "fingerprint": None,
        "projection": None,
        "review": None,
    }
    snapshot = _Snapshot(view, now, current.revision if current else 0, {})
    if issue:
        return snapshot
    projection = project_incident(row)
    # 证据序号只指向参与计分的有序步骤。摘要额外绑定不可发送给模型的来源和版本。
    basis = {
        "observation_ids": row.baseline_state["scored_observation_ids"],
        "source_revisions": row.baseline_state["scored_source_revisions"],
        "rules": row.baseline_state["scored_rules"],
        "policy": row.baseline_state.get("policy_version"),
        "projection": projection,
    }
    fingerprint = digest(
        [
            tenant,
            incident_id,
            row.publication_version,
            row.identity_key,
            row.identity_scope,
            row.sequence_hashes,
            row.risk_score,
            row.risk_level,
            row.timeline,
            basis,
            _model(settings),
        ]
    )
    snapshot.key = digest(["review-v2", tenant, incident_id, row.publication_version, fingerprint])
    snapshot.evidence = basis
    view.update(fingerprint=fingerprint, projection=projection)
    active = await db.scalar(
        select(Record).where(
            Record.dedupe_key == snapshot.key,
            Record.state != "failed",
            Record.incident_id == incident_id,
            Record.source_tenant_id == tenant,
            Record.publication_version == row.publication_version,
            Record.evidence_fingerprint == fingerprint,
        )
    )
    snapshot.active = active
    if active and active.state == "completed":
        view.update(eligible=True, review=_review_view(active))
    elif resolved or assigned:
        view.update(reason="resolved" if resolved else "assigned_elsewhere")
    elif model_issue(settings):
        view.update(reason="model_unavailable")
    elif active and active.lease_until > now:
        view.update(eligible=True, in_progress=True)
    else:
        view.update(eligible=True, can_confirm=work.investigator(principal, settings))
    return snapshot


async def describe_incident(
    factory: Factory, incident_id: str, principal: Principal, settings: Settings
) -> dict[str, Any]:
    async with factory() as db, db.begin():
        await db.connection(execution_options={"isolation_level": "REPEATABLE READ"})
        return (await _snapshot(db, incident_id, principal, settings)).view


def check_preview(view: dict[str, Any], version: str, fingerprint: str) -> None:
    if (
        not view["eligible"]
        or view["case_version"] != version
        or view["fingerprint"] != fingerprint
    ):
        raise IncidentReviewConflict()
    if view["in_progress"]:
        raise IncidentReviewConflict("running")
    if not view["can_confirm"] and not view["review"]:
        raise IncidentReviewConflict("forbidden")


async def _fail(factory: Factory, review_id: str, code: str) -> None:
    # 独立事务释放本次占位。若已落库或被新请求接替，迟到的异常不得覆盖它。
    async with factory() as db, db.begin():
        await db.execute(
            update(Record)
            .where(Record.review_id == review_id, Record.state == "running")
            .values(state="failed", finished_at=func.clock_timestamp(), error_code=code)
        )


async def review_incident(
    factory: Factory,
    incident_id: str,
    principal: Principal,
    settings: Settings,
    *,
    fingerprint: str,
    expected_version: str,
    reason: str,
) -> dict[str, Any]:
    reason = valid_reason(reason)
    if not work.investigator(principal, settings):
        raise IncidentReviewConflict("forbidden")
    async with factory() as db, db.begin():
        basis = await _snapshot(db, incident_id, principal, settings, lock=True)
        check_preview(basis.view, expected_version, fingerprint)
        if basis.view["review"]:
            return {**basis.view, "reused": True}
        if basis.active:
            # 仅过期且未完成的尝试可由人重新发起，保留前次审阅轨迹。
            basis.active.state = "failed"
            basis.active.error_code = "lease_expired"
            basis.active.finished_at = basis.now
            await db.flush()
        review_id = uuid4().hex
        db.add(
            Record(
                review_id=review_id,
                source_tenant_id=principal.tenant_id,
                incident_id=incident_id,
                publication_version=basis.view["publication_version"],
                evidence_fingerprint=fingerprint,
                dedupe_key=basis.key,
                actor=principal.subject,
                reason=reason,
                evidence=basis.evidence,
                simulated=basis.view["simulated"],
                state="running",
                lease_until=basis.now + timedelta(seconds=LEASE_SECONDS),
            )
        )
    # 外部等待不占用数据库连接或案件行锁。
    try:
        async with asyncio.timeout(100):
            client = await assessment.build_client(factory, settings)
            try:
                result = await assessment.assess(incident_id, basis.view["projection"], client)
            finally:
                await client.aclose()
        if result["simulated"] is not basis.view["simulated"]:
            raise ValueError("model_mode_mismatch")
        async with factory() as db, db.begin():
            fresh = await _snapshot(db, incident_id, principal, settings, lock=True)
            attempt = fresh.active
            if (
                fresh.key != basis.key
                or fresh.revision != basis.revision
                or not fresh.view["in_progress"]
                or attempt is None
                or attempt.review_id != review_id
                or attempt.actor != principal.subject
                or not work.investigator(principal, settings)
            ):
                raise IncidentReviewConflict()
            attempt.state = "completed"
            attempt.finished_at = fresh.now
            attempt.result = result
            return {
                **fresh.view,
                "called": True,
                "in_progress": False,
                "can_confirm": False,
                "review": _review_view(attempt),
            }
    except BaseException as exc:
        await asyncio.shield(
            _fail(
                factory,
                review_id,
                "evidence_changed" if isinstance(exc, IncidentReviewConflict) else "model_failed",
            )
        )
        raise
