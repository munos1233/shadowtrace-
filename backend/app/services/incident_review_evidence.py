"""只读案件复核的入场条件、最小投影和发布后证据校验。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.db import models as orm
from app.detection.sequences.releases import (
    ACCOUNT_EXFIL_SEQUENCE_ID,
    ALL_SEQUENCES,
    GEO_SENSITIVE_SEQUENCE_ID,
)
from app.detection.sequences.risk import HISTORY_DAYS
from app.ingestion.audit_sources import ACCOUNT_AUDIT, BUSINESS_AUDIT, UPLOAD_AUDIT
from app.services import cross_context
from app.services.cross_context import active, sequence_scope
from app.services.incident_publication import current_evidence

MAX_STEPS = 64
_PRODUCTS = {
    "login": ACCOUNT_AUDIT,
    "anomalous_login": ACCOUNT_AUDIT,
    "privilege_change": ACCOUNT_AUDIT,
    "sensitive_access": BUSINESS_AUDIT,
    "bulk_read": BUSINESS_AUDIT,
    "egress": UPLOAD_AUDIT,
}
CATEGORIES = frozenset(_PRODUCTS)
GAPS = frozenset(
    {
        "content_link_unconfirmed",
        "cumulative_read_may_repeat",
        "resource_cooccurrence_only",
        "transfer_scope_incomplete",
        "estimated_upload",
        "privilege_direction_unknown",
        "privilege_unproven",
        "destination_needs_review",
        "baseline_cold_start",
    }
)


@dataclass(frozen=True)
class Admission:
    eligible: bool
    reason: str | None
    network: str | None = None


@dataclass(frozen=True)
class _Fact:
    observation: str
    source: str
    revision: int
    issuer: str
    action: str
    at: datetime
    product: str


class _Denied(ValueError):
    pass


def _matches_rules(case: orm.CrossDomainIncident, facts: list[_Fact]) -> bool:
    # 与 case_risk._chains 一致。两条短规则可在同一签发分区共用一次异常登录。
    rules = case.baseline_state["scored_rules"]
    if not isinstance(rules, list) or not 1 <= len(rules) <= 2:
        return False
    releases = [ALL_SEQUENCES[k] for k in rules]
    for release in releases:
        if (
            release.sequence_id not in case.sequence_ids
            or release.sequence_hash not in case.sequence_hashes
        ):
            return False
    steps = releases[0].sequence_steps
    if len(rules) == 2:
        if rules != [GEO_SENSITIVE_SEQUENCE_ID, ACCOUNT_EXFIL_SEQUENCE_ID]:
            return False
        steps = (*steps, releases[1].sequence_steps[-1])
    # 累计窗口可展开多条实际引用。只有同类读取或上传允许重复。
    classes = [f.product for f in facts]
    for product, window, counter in (
        (BUSINESS_AUDIT, "read_window", "read_count"),
        (UPLOAD_AUDIT, "upload_window", "upload_count"),
    ):
        count = classes.count(product)
        if count > 1 or window in case.baseline_state:
            if case.baseline_state[window][counter] != count:
                return False
    actual = []
    for i, fact in enumerate(facts):
        if i and classes[i] != ACCOUNT_AUDIT and classes[i - 1] == classes[i]:
            if fact.at < facts[i - 1].at:
                return False
            continue
        if i and not timedelta(0) < fact.at - facts[i - 1].at <= timedelta(
            seconds=releases[0].max_step_gap_seconds
        ):
            return False
        actual.append(fact.action)
    return (
        len(actual) == len(steps)
        and all(
            action in str(step["action"]).split("|")
            for action, step in zip(actual, steps, strict=True)
        )
        and facts[-1].at - facts[0].at <= timedelta(seconds=releases[0].max_window_seconds)
    )


def _has_volume(action: str, detail: dict[str, Any]) -> bool:
    if action == "egress":
        return (
            detail.get("volume_kind") != "retry"
            and not detail.get("review_reason")
            and any(
                type(n) is int and n > 1
                for n in (detail.get("upload_bytes"), detail.get("object_count"))
            )
        )
    if _PRODUCTS[action] == BUSINESS_AUDIT:
        return type(detail.get("quantity")) is int and detail["quantity"] > 0
    return True


def _facts(case: orm.CrossDomainIncident) -> list[_Fact]:
    if (
        not isinstance(case, orm.CrossDomainIncident)
        or not case.timeline
        or not case.baseline_state
    ):
        raise _Denied("not_strong_case")
    # 人工上报会提高 work_floor，只能改变队列优先级。
    if (
        type(case.risk_score) is not int
        or not 75 <= case.risk_score <= 100
        or case.risk_level not in ("high", "critical")
    ):
        raise _Denied("low_risk")
    scope = case.identity_scope
    if (
        not case.source_tenant_id
        or not case.account_id
        or not case.session_id
        or not scope
        or scope.get("strength") != "trusted_partition"
        or not scope.get("trusted_device_fingerprint")
        or not str(scope.get("authority")).startswith(("issuer/", "realm/"))
        or not scope["authority"].partition("/")[2]
        or "trusted_audit_partition" not in case.risk_reasons
    ):
        raise _Denied("untrusted_evidence")

    ids = case.baseline_state["scored_observation_ids"]
    revisions = case.baseline_state["scored_source_revisions"]
    if not isinstance(ids, list) or not isinstance(revisions, list) or len(ids) < 2:
        raise _Denied("not_strong_case")
    if len(ids) > MAX_STEPS:
        raise _Denied("evidence_limit")
    selected = set(ids)
    if (
        len(selected) != len(ids)
        or len(ids) != len(revisions)
        or not selected.issubset(case.observation_ids)
        or case.baseline_state.get("unique_facts") != len(ids)
    ):
        raise _Denied("evidence_unavailable")

    # 不把整个时间线送入模型，弱线索和单独的端侧连接不能填补业务证据。
    lookup = {}
    for step in case.timeline:
        key = step.get("source_id")
        if key in selected:
            if key in lookup:
                raise _Denied("evidence_unavailable")
            lookup[key] = step
    facts = []
    for key, version in zip(ids, revisions, strict=True):
        row = lookup[key]
        detail = row["evidence"]
        source = row["source_object_id"]
        action = row["action"]
        issuer = detail["audit_issuer"]
        moment = datetime.fromisoformat(row["observed_at"])
        if (
            not isinstance(key, str)
            or not key
            or type(version) is not int
            or version < 1
            or not isinstance(source, str)
            or not source.startswith("audit-")
            or moment.utcoffset() is None
            or row["relation"] != "同一会话"
            or action not in _PRODUCTS
            or row["source_class"] != _PRODUCTS[action]
            or not isinstance(issuer, str)
            or not issuer
            or (
                scope["authority"].startswith("issuer/")
                and scope["authority"] != "issuer/" + issuer
            )
            or detail.get("device_fingerprint") != scope["trusted_device_fingerprint"]
            or detail.get("result") != "success"
            or detail.get("audit_exception")
            or not _has_volume(action, detail)
        ):
            raise _Denied("untrusted_evidence")
        facts.append(_Fact(key, source, version, issuer, action, moment, row["source_class"]))
    sources = {f.source for f in facts}
    if len(sources) != len(ids) or not sources.issubset(case.source_object_ids):
        raise _Denied("evidence_unavailable")
    if not _matches_rules(case, facts):
        raise _Denied("order_unconfirmed")
    return facts


def _checked(incident: orm.CrossDomainIncident) -> list[_Fact] | Admission:
    try:
        return _facts(incident)
    except _Denied as exc:
        return Admission(False, str(exc))
    except (TypeError, KeyError, AttributeError, ValueError, OverflowError):
        # 旧快照缺证明或记录不完整时，保留人工阅读路径。
        return Admission(False, "evidence_unavailable")


def admit_incident(incident: orm.CrossDomainIncident) -> Admission:
    result = _checked(incident)
    return result if isinstance(result, Admission) else Admission(True, None)


def project_incident(incident: orm.CrossDomainIncident) -> dict[str, Any]:
    facts = _facts(incident)
    gaps = GAPS.intersection(incident.risk_reasons)
    if facts[-1].action == "egress" and any(_PRODUCTS[f.action] == BUSINESS_AUDIT for f in facts):
        gaps = gaps | {"content_link_unconfirmed"}
    return {
        "steps": [
            {
                "index": index,
                "category": fact.action,
                "seconds": (fact.at - facts[0].at).total_seconds(),
            }
            for index, fact in enumerate(facts, start=1)
        ],
        "gaps": sorted(gaps),
    }


def _partition(
    row: Any, case: orm.CrossDomainIncident, *, history_before: datetime | None = None
) -> Any:
    attrs = row.normalized_attributes
    scope = case.identity_scope
    session = and_(
        attrs["session_id"].astext == case.session_id,
        attrs["session_instance"].astext == scope.get("session_instance"),
    )
    if history_before:
        # 端侧补证可能早于首个登录。覆盖最早案件证据至实际计分起点的基线窗口。
        session = or_(
            session,
            and_(
                row.source_product == BUSINESS_AUDIT,
                row.action.in_(("sensitive_access", "bulk_read")),
                row.observed_at >= case.first_seen - timedelta(days=HISTORY_DAYS),
                row.observed_at < history_before,
            ),
        )
    return and_(
        row.source_tenant_id == case.source_tenant_id,
        sequence_scope(row, "signed-audit/" + scope["authority"]),
        attrs["account_id"].astext == case.account_id,
        attrs["trusted_device_fingerprint"].astext == scope["trusted_device_fingerprint"],
        session,
    )


async def _bindings_current(db: AsyncSession, incident: orm.CrossDomainIncident) -> bool:
    # 另一个账号的冲突声明、换设备或换会话不一定替代原始业务步骤，却会撤回端侧加分。
    # 使用与发布端相同的绑定证明，不能拿同设备的弱线索代替，也不读取或复制弱上下文。
    bound = {
        step["source_id"] for step in incident.timeline if step.get("relation") == "端侧同会话"
    }
    if bool(bound) != ("bound_endpoint" in incident.risk_reasons):
        return False
    if not bound and not any(
        step.get("relation") == "同一会话"
        and step.get("evidence", {}).get("binding_status") == "attested"
        for step in incident.timeline
    ):
        return True
    window = await cross_context.published_window(db, incident)
    strong = cross_context.context_query(window, strong=True)
    if strong is None:
        return not bound
    ids = strong.with_only_columns(orm.BehaviorObservation.observation_id).order_by(None)
    return set(await db.scalars(ids.limit(len(bound) + 1))) == bound


async def evidence_issue(db: AsyncSession, incident: orm.CrossDomainIncident) -> str | None:
    """预览、模型调用前和保存前重验。只读，不抢占 worker 的就绪行。"""
    facts = _checked(incident)
    if isinstance(facts, Admission):
        return facts.reason
    row = orm.BehaviorObservation
    source = aliased(orm.SourceObject)
    # 查验所有引用仍然有效，并对参与评分的每一个观察核对原始签发来源和当前版次。
    case = orm.CrossDomainIncident
    live = select(case.incident_id).where(
        case.incident_id == incident.incident_id,
        case.source_tenant_id == incident.source_tenant_id,
        case.publication_version == incident.publication_version,
        current_evidence(case.observation_ids),
    )
    if not await db.scalar(live):
        return "pending_correlation"
    attrs = row.normalized_attributes
    proof = (
        select(
            row.observation_id,
            row.source_object_id,
            row.source_revision,
            attrs["audit_issuer"].astext,
            row.action,
            row.observed_at,
            row.source_product,
        )
        .join(source, source.source_record_id == row.provenance["source_record_id"].astext)
        .where(
            row.observation_id.in_([f.observation for f in facts]),
            _partition(row, incident),
            active(row),
            row.provenance["scope_binding_unverified"].astext == "false",
            attrs["withdrawn"].astext.is_distinct_from("true"),
            attrs["audit_exception"].astext.is_(None),
            attrs["result"].astext == "success",
            source.source_tenant_id == incident.source_tenant_id,
            source.source_record_id == row.source_object_id,
            source.source_object_id == row.source_object_id,
            source.source_product == row.source_product,
            source.source_kind == row.source_kind,
            source.source_object_type == row.source_object_type,
            source.connector_id == row.connector_id,
            source.current_state_version == row.source_revision,
            source.current_concurrency_token == row.provenance["source_concurrency_token"].astext,
        )
    )
    if {_Fact(*record) for record in await db.execute(proof)} != set(facts):
        return "evidence_unavailable"
    try:
        if not await _bindings_current(db, incident):
            return "pending_correlation"
    except (TypeError, KeyError, AttributeError, ValueError, OverflowError):
        return "evidence_unavailable"
    # current_evidence 处理既有引用被替代。新引用尚未发布时，也不能复用旧建议。
    queue = orm.CorrelationEntry
    previous = aliased(row)
    pending = (
        select(1)
        .select_from(queue)
        .join(row, queue.observation_id == row.observation_id)
        .outerjoin(previous, previous.observation_id == row.supersedes_observation_id)
        .where(
            queue.source_tenant_id == incident.source_tenant_id,
            queue.ready_at.is_not(None),
            row.observed_at <= func.now(),
            or_(
                _partition(row, incident, history_before=facts[0].at),
                _partition(previous, incident, history_before=facts[0].at),
            ),
        )
        .limit(1)
    )
    if await db.scalar(pending):
        return "pending_correlation"
    return None
