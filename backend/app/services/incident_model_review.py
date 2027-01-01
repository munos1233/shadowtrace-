"""Manual model reading of a P1-4 strong case. No intents, dispositions, or event changes."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.contracts import get_telemetry_evidence_port
from app.core.auth import ROLE_ANALYST, Principal
from app.core.llm.base import LLMMessage
from app.core.probe_access import probe_access_policy
from app.db import models as orm
from app.services.incident_publication import current_evidence
from app.services.probe_fact_links import OBJECT_WINDOW
from app.services.probe_incident_assembler import normalize_file_path
from app.services.probe_review import Assessment, digest

_WRITE_ACTIONS = {"create", "modify", "close_write"}
_STEP_GAP = timedelta(seconds=60)
_PID_MAX = 2**31 - 1
_TICK_MAX = 2**63 - 1
_HEX = set("0123456789abcdef")
_STRENGTH = {"generation": "trusted_generation", "process": "same_process"}
_FORBIDDEN_KEYS = frozenset({
    "device_id", "device", "file_path", "object_path", "path", "exe_path", "boot_id",
    "remote", "remote_ip", "dst_ip", "cmdline", "command", "user", "username",
    "raw", "payload", "raw_payload", "source_id", "source_object_id", "pid",
    "entity_refs", "entities",
})
_WEAK_REASONS = frozenset({
    "weak_attribution",
    "exec_attempt_only",
    "identity_conflict",
    "insufficient_evidence",
    "evidence_unavailable",
    "encoded_argument_only",
    "package_lifecycle_only",
    "aggregate_without_attribution",
    "ioc_without_verified_identity",
    "rule_without_verified_identity",
})
_PROMPT = (
    "你是防御性案件证据复核员。只根据所给步骤序号、动作类别、相对时间、主体强度和缺失步骤作答。"
    "父子关系和时间接近不是因果。重复信号不是独立证据。缺失不能当成未发生。"
    "network 为 connect_confirmed 时，只表示已证实的非回环连接，不能写成数据外传。"
    "network 为 connect_unverified 时，表示外联未证实，不能写成数据外传。"
    "separate_writer 只证明同一文件版本由其他进程写入，不能视为同一行为人或处置授权。"
    "不得建议自动处置，不得编造路径、地址、身份、命令或原文。"
    "仅输出 JSON：conclusion 为 insufficient、suspicious 或 likely_benign；"
    "explanation、alternative、next_check 为中文说明；"
    "references 为引用的步骤序号整数数组。"
)


class IncidentReviewConflict(Exception):
    """Evidence or permission changed before the result could be stored."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class ReviewSubject:
    """A record offered to the model gate. Only a strong incident can pass."""

    kind: str
    incident: orm.ProbeIncident | None = None
    event_name: str | None = None
    evidence_reason: str | None = None
    subject_observation: str | None = None
    timing: str | None = None


@dataclass(frozen=True)
class Admission:
    eligible: bool
    reason: str | None
    network: str | None = None


def admit(subject: ReviewSubject) -> Admission:
    """Decide whether a record may be sent to the model. Failure never calls it."""
    if (
        subject.event_name in {"PROC_FORK", "PROC_EXIT", "COLLECTOR_GAP"}
        or subject.kind == "telemetry"
    ):
        return Admission(False, "telemetry_only")
    if subject.kind == "pending":
        return Admission(False, "pending_correlation")
    if subject.kind == "candidate":
        return Admission(False, "shadow_candidate")
    if subject.kind == "baseline":
        return Admission(False, "shared_context")
    if subject.kind == "security_event":
        weak = (
            subject.subject_observation in get_telemetry_evidence_port().writer_candidates()
            or subject.timing == "live_lookup"
            or subject.evidence_reason in _WEAK_REASONS
            or subject.evidence_reason is None
        )
        return Admission(False, "weak_attribution" if weak else "single_event")
    if subject.kind != "incident" or subject.incident is None:
        return Admission(False, "not_strong_case")
    return admit_incident(subject.incident)


def admit_incident(incident: orm.ProbeIncident) -> Admission:
    if getattr(incident, "recheck_pending", False):
        return Admission(False, "pending_correlation")
    steps = list(incident.timeline or [])
    if any(step.get("subject_code") == "candidate" for step in steps):
        return Admission(False, "pending_correlation")
    if incident.evidence_strength == "cooccurrence":
        return Admission(False, "order_unconfirmed")
    separate = incident.evidence_strength == "object_linked"
    write_code = "object_write" if separate else "process_write"
    writes = [step for step in steps if step.get("relation_code") == write_code]
    execs = [step for step in steps if step.get("relation_code") == "execution"]
    connects = [step for step in steps if step.get("relation_code") == "connection"]
    missing = [step for step in steps if step.get("relation_code") == "missing_connection"]
    known = {write_code, "execution", "connection", "missing_connection"}
    path = (
        incident.file_path if normalize_file_path(incident.file_path) == incident.file_path else ""
    )
    strong = (
        bool(path)
        and _boot(incident.boot_id)
        and _bounded(incident.pid, _PID_MAX)
        and _bounded(incident.start_ticks, _TICK_MAX)
        and _bounded(incident.exec_gen, _TICK_MAX)
        and len(writes) == 1
        and len(execs) == 1
        and all(step.get("relation_code") in known for step in steps)
        and len(incident.missing_steps or []) == len(missing)
    )
    write_ok = (
        strong
        and _step_ok(writes[0], path, "file_write")
        and _within(
            writes[0],
            execs[0],
            OBJECT_WINDOW if execs[0].get("object_status") == "same_version" else _STEP_GAP,
        )
    )
    exec_ok = (
        strong
        and _step_ok(execs[0], path, "execute")
        and execs[0].get("subject_code") == "generation"
        and execs[0].get("execution_status") == "observed"
        and execs[0].get("identity_status") in ("generation", "independent")
        and execs[0].get("object_status") in ("path_only", "same_version")
        and execs[0].get("order_status") == "ordered"
    )
    if (
        write_ok
        and exec_ok
        and len(connects) == 1
        and not missing
        and (
            incident.evidence_strength == "connect_confirmed"
            or (
                separate
                and writes[0].get("matching_digest") is True
                and writes[0].get("writer_confirmed") is True
                and writes[0].get("subject_code") == "generation"
                and writes[0].get("file_identity_source") == "kernel_object"
                and execs[0].get("object_status") == "same_version"
            )
        )
    ):
        connect_ok = _step_ok(connects[0], path, "connect") and _within(execs[0], connects[0])
        if connect_ok and connects[0].get("subject_code") == "generation":
            return Admission(True, None, "connect_confirmed")
    missing_ok = (
        len(missing) == 1
        and not connects
        and missing[0].get("source_id") is None
    )
    if write_ok and exec_ok and missing_ok and incident.evidence_strength == "connect_unverified":
        return Admission(True, None, "connect_unverified")
    if incident.evidence_strength == "connect_unverified" or missing:
        return Admission(False, "connect_unverified")
    return Admission(False, "not_strong_case")


def project_incident(incident: orm.ProbeIncident) -> dict[str, Any]:
    """Closed projection. Paths, devices, addresses and raw payloads stay out."""
    decision = admit_incident(incident)
    if not decision.eligible or decision.network is None:
        raise ValueError("only a strong case can be projected")
    origin = _origin(incident.timeline)
    steps = []
    for index, step in enumerate(incident.timeline, start=1):
        category = _category(step)
        observed = step.get("observed_at")
        projected = {
            "index": index,
            "category": category,
            "seconds": None
            if not observed or origin is None
            else round((_moment(observed) - origin).total_seconds(), 3),
            "subject_strength": _STRENGTH.get(step.get("subject_code")),
            "missing": category == "missing",
        }
        if step.get("relation_code") == "object_write":
            projected["subject_strength"] = "separate_writer"
        if category in {"connect", "missing"}:
            projected["network"] = decision.network
        steps.append(projected)
    projection = {
        "steps": steps,
        "network": decision.network,
        "missing_steps": list(incident.missing_steps or []),
        "gaps": ["connect_unverified"] if decision.network == "connect_unverified" else [],
        "human_judgement_counts": {"supports": 0, "contradicts": 0, "inconclusive": 0},
    }
    if incident.evidence_strength == "object_linked":
        projection["gaps"].append("same_actor_unconfirmed")
    _reject_sensitive(projection)
    return projection


def case_version(incident: orm.ProbeIncident) -> str:
    body = {
        "identity": incident.identity_key,
        "strength": incident.evidence_strength,
        "missing": list(incident.missing_steps or []),
        "steps": [
            {
                "source_id": step.get("source_id"),
                **({
                    k: step.get(k) for k in (
                        "relation_code", "subject_code", "execution_status", "identity_status",
                        "object_status", "order_status",
                    )
                } if "relation_code" in step else {"relation": step.get("relation")}),
                "action": step.get("action"),
                "strength": step.get("subject_code", step.get("subject_strength")),
                "at": step.get("observed_at"),
            }
            for step in incident.timeline or []
        ],
    }
    # 首次升级保留原研判摘要。撤回再成立即使步骤完全相同也必须重新确认。
    if (incident.publication_version or 1) > 1:
        body["publication_version"] = incident.publication_version
    return digest(body)


def can_confirm(principal: Principal, incident: orm.ProbeIncident) -> bool:
    from app.core.config import get_settings
    from app.services import incident_work as work

    if not principal.has_any_role([ROLE_ANALYST]) or not work.investigator(principal, get_settings()):
        return False
    policy = probe_access_policy()
    if policy is None:
        return True
    if principal.tenant_id != policy.tenant_id:
        return False
    return policy.can(principal, "investigate", incident.device_id)


def _review_view(row: orm.ProbeIncidentReview) -> dict[str, Any]:
    return {
        "model_name": row.model_name,
        "conclusion": row.conclusion,
        "references": list(row.step_references or []),
        "evidence_fingerprint": row.evidence_fingerprint,
        "case_version": row.case_version,
    }


async def open_model_request(
    factory: async_sessionmaker[AsyncSession],
    subject: ReviewSubject,
    principal: Principal,
    client: Any,
    *,
    fingerprint: str | None = None,
) -> dict[str, Any]:
    """Call the model only after admission and an explicit fingerprint match."""
    decision = admit(subject)
    if not decision.eligible or subject.incident is None:
        return {
            "eligible": False,
            "reason": decision.reason,
            "can_confirm": False,
            "called": False,
            "review": None,
        }
    return await review_incident(
        factory,
        subject.incident.incident_id,
        principal,
        client,
        fingerprint=fingerprint,
    )


async def review_incident(
    factory: async_sessionmaker[AsyncSession],
    incident_id: str,
    principal: Principal,
    client: Any,
    *,
    fingerprint: str | None = None,
    expected_version: str | None = None,
) -> dict[str, Any]:
    incident = await _load(factory, incident_id)
    if incident is None:
        return {
            "eligible": False,
            "reason": "not_strong_case",
            "can_confirm": False,
            "called": False,
            "review": None,
        }
    decision = admit_incident(incident)
    allowed = can_confirm(principal, incident)
    if not decision.eligible:
        return {
            "eligible": False,
            "reason": decision.reason,
            "can_confirm": False,
            "called": False,
            "network": None,
            "fingerprint": None,
            "review": None,
        }
    projection = project_incident(incident)
    current = digest(projection)
    version = case_version(incident)
    if expected_version is not None and expected_version != version:
        raise IncidentReviewConflict("stale")
    if fingerprint is not None and fingerprint != current:
        raise IncidentReviewConflict("stale")
    existing = await _existing(factory, incident_id, current, version)
    if existing is not None:
        return {
            "eligible": True,
            "reason": None,
            "can_confirm": allowed,
            "called": False,
            "reused": True,
            "network": decision.network,
            "fingerprint": current,
            "review": _review_view(existing),
        }
    if fingerprint is not None and fingerprint != current:
        raise IncidentReviewConflict("stale")
    if not allowed:
        return {
            "eligible": True,
            "reason": None,
            "can_confirm": False,
            "called": False,
            "network": decision.network,
            "fingerprint": current,
            "review": None,
        }
    if fingerprint is None:
        raise IncidentReviewConflict("confirmation_required")
    result = await _assess(incident.incident_id, projection, client)
    fresh = await _load(factory, incident_id)
    if (
        fresh is None
        or not can_confirm(principal, fresh)
        or admit_incident(fresh).network != decision.network
        or digest(project_incident(fresh)) != current
        or case_version(fresh) != version
    ):
        raise IncidentReviewConflict("changed")
    saved = await _save(factory, fresh, result, current, version, principal)
    return {
        "eligible": True,
        "reason": None,
        "can_confirm": True,
        "called": True,
        "reused": False,
        "network": decision.network,
        "fingerprint": current,
        "review": saved,
    }


async def describe_incident(
    factory: async_sessionmaker[AsyncSession],
    incident_id: str,
    principal: Principal,
) -> dict[str, Any]:
    incident = await _load(factory, incident_id)
    if incident is None:
        return {
            "eligible": False,
            "reason": "not_strong_case",
            "can_confirm": False,
            "review": None,
        }
    decision = admit_incident(incident)
    allowed = can_confirm(principal, incident) if decision.eligible else False
    if not decision.eligible:
        return {
            "eligible": False,
            "reason": decision.reason,
            "can_confirm": False,
            "network": None,
            "review": None,
        }
    projection = project_incident(incident)
    current = digest(projection)
    try:
        existing = await _existing(factory, incident_id, current, case_version(incident))
    except IncidentReviewConflict:
        return {
            "eligible": False,
            "reason": "evidence_changed",
            "can_confirm": False,
            "review": None,
        }
    return {
        "eligible": True,
        "reason": None,
        "can_confirm": allowed and existing is None,
        "network": decision.network,
        "fingerprint": current,
        "case_version": case_version(incident),
        "review": None if existing is None else _review_view(existing),
    }


async def _assess(incident_id: str, projection: dict[str, Any], client: Any) -> dict[str, Any]:
    _reject_sensitive(projection)
    response = await client.chat(
        [
            LLMMessage(role="system", content=_PROMPT),
            LLMMessage(
                role="user", content=json.dumps(projection, ensure_ascii=False, sort_keys=True)
            ),
        ],
        event_id=incident_id,
        agent_name="incident_model_review",
        prompt_key="incident_model_review_v1",
        temperature=0.1,
        max_tokens=2048,
        response_model=Assessment,
        timeout=min(55, getattr(client, "timeout_seconds", 55)),
    )
    from app.core.guardrails import OutputGuard

    parsed = (
        response.parsed
        if isinstance(response.parsed, Assessment)
        else Assessment.model_validate(response.parsed)
    )
    guarded = await OutputGuard().validate(
        "incident_model_review", parsed, {"event_id": incident_id}
    )
    result = Assessment.model_validate(guarded.sanitized_output).model_dump()
    refs = sorted(set(result["references"]))
    last = len(projection["steps"])
    if not refs or refs[0] < 1 or refs[-1] > last:
        raise ValueError("unknown evidence reference")
    text = " ".join(result[key] for key in ("explanation", "alternative", "next_check"))
    if "数据外传" in text or "自动处置" in text:
        raise ValueError("forbidden model conclusion")
    result["references"] = refs
    result["model"] = response.model_name
    return result


async def _save(
    factory: async_sessionmaker[AsyncSession],
    incident: orm.ProbeIncident,
    result: dict[str, Any],
    fingerprint: str,
    version: str,
    principal: Principal,
) -> dict[str, Any]:
    async with factory() as session, session.begin():
        initial = await session.get(orm.ProbeIncident, incident.incident_id)
        if initial is None or case_version(initial) != version:
            raise IncidentReviewConflict("changed")
        # 模型调用结束才锁行。覆盖会话缓存，等待发布后必须验证锁内读到的最新版本。
        current = await session.scalar(
            _current(incident.incident_id)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
        if (
            current is None or case_version(current) != version
            or not admit_incident(current).eligible or not can_confirm(principal, current)
            or digest(project_incident(current)) != fingerprint
        ):
            raise IncidentReviewConflict("changed")
        existing = await session.scalar(
            select(orm.ProbeIncidentReview).where(
                orm.ProbeIncidentReview.incident_id == incident.incident_id,
                orm.ProbeIncidentReview.evidence_fingerprint == fingerprint,
                orm.ProbeIncidentReview.case_version == version,
            )
        )
        if existing is not None:
            return _review_view(existing)
        row = orm.ProbeIncidentReview(
            review_id="pirev-" + digest(f"{incident.incident_id}|{version}|{fingerprint}")[:16],
            incident_id=incident.incident_id,
            case_version=version,
            evidence_fingerprint=fingerprint,
            model_name=result["model"],
            conclusion=result["conclusion"],
            step_references=result["references"],
            principal=principal.subject,
        )
        session.add(row)
        await session.flush()
        return _review_view(row)


async def _existing(
    factory: async_sessionmaker[AsyncSession],
    incident_id: str,
    fingerprint: str,
    version: str,
) -> orm.ProbeIncidentReview | None:
    case, review = orm.ProbeIncident, orm.ProbeIncidentReview
    async with factory() as session:
        row = (await session.execute(
            _current(incident_id).add_columns(review).outerjoin(
                review,
                (review.incident_id == case.incident_id)
                & (review.evidence_fingerprint == fingerprint)
                & (review.case_version == version),
            )
        )).one_or_none()
        if row is None or case_version(row[0]) != version:
            raise IncidentReviewConflict("changed")
        return row[1]


def _current(incident_id: str):
    case = orm.ProbeIncident
    return select(case).where(
        case.incident_id == incident_id, current_evidence(case.observation_ids)
    )


async def _load(
    factory: async_sessionmaker[AsyncSession], incident_id: str
) -> orm.ProbeIncident | None:
    async with factory() as session:
        row = await session.scalar(_current(incident_id))
        if row is not None:
            session.expunge(row)
        return row


def _step_ok(step: dict[str, Any], path: str, category: str) -> bool:
    return (
        step.get("object_path") == path
        and _category(step) == category
        and step.get("subject_code") in _STRENGTH
        and bool(step.get("observed_at"))
    )


def _within(earlier: dict[str, Any], later: dict[str, Any], gap=_STEP_GAP) -> bool:
    start, end = _moment(earlier.get("observed_at")), _moment(later.get("observed_at"))
    if start is None or end is None:
        return False
    return timedelta(0) < end - start <= gap


def _category(step: dict[str, Any]) -> str:
    relation = step.get("relation_code")
    action = step.get("action")
    if relation == "missing_connection":
        return "missing"
    if relation in ("process_write", "object_write") and action in _WRITE_ACTIONS:
        return "file_write"
    if relation == "execution" and action == "execute":
        return "execute"
    if relation == "connection" and action == "connect":
        return "connect"
    return "other"


def _origin(steps: list[dict[str, Any]]) -> datetime | None:
    moments = [_moment(step.get("observed_at")) for step in steps]
    present = [moment for moment in moments if moment is not None]
    return min(present) if present else None


def _moment(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    moment = datetime.fromisoformat(value)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC)


def _boot(value: str) -> bool:
    parts = value.split("-") if isinstance(value, str) else []
    return (
        len(parts) == 5
        and [len(part) for part in parts] == [8, 4, 4, 4, 12]
        and all(char in _HEX for part in parts for char in part)
    )


def _bounded(value: Any, upper: int) -> bool:
    return type(value) is int and not isinstance(value, bool) and 1 <= value <= upper


def _reject_sensitive(value: Any) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _FORBIDDEN_KEYS:
                raise ValueError("sensitive field")
            _reject_sensitive(item)
        return
    if isinstance(value, list):
        for item in value:
            _reject_sensitive(item)
        return
    if isinstance(value, str) and (
        value.startswith("/") or re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", value) or "RAW-" in value
    ):
        raise ValueError("sensitive value")
