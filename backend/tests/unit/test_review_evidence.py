"""案件复核只使用实际计分的受信证据。由发行样例走真实归一化、成案和评分逻辑。"""

import json
from dataclasses import astuple
from datetime import datetime, timedelta
from typing import Any

import pytest
from sqlalchemy.dialects.postgresql import dialect

from app.audit_export.producer import adapt, parse_event
from app.db import models as orm
from app.ingestion.trusted_audit import _normalized
from app.services import case_risk, cross_domain_case
from app.services import incident_review_evidence as review
from app.services.behavior_observation_resolver import build_behavior_observation
from tests.unit.test_core_release import events


def _case(*, keep=(0, 1, 2), restricted=False, split=False):
    rows = events("strong-session")
    if restricted:
        rows[1].update(returned_rows=2000, classification="restricted", task_id="backup1")
        rows[2].update(task_id="backup1")
    if split:
        read = rows[1]
        read["returned_rows"] = 600
        later = datetime.fromisoformat(read["completed_at"]) + timedelta(seconds=5)
        rows.insert(2, read | {"event_id": "more-read", "completed_at": later.isoformat()})
    observations = []
    for i in keep:
        record = adapt(parse_event(json.dumps(rows[i]).encode()))
        key = "audit-" + record.object_id
        raw = orm.SourceObject(
            source_tenant_id=record.tenant_id,
            source_product=record.product,
            connector_id="ta-" + record.product,
            source_kind="log",
            source_record_id=key,
            source_object_id=key,
            source_object_type="trusted-audit-v1",
            source_updated_at=record.occurred_at,
            ingested_at=record.occurred_at,
            normalized=_normalized("suite", record),
            current_state_version=1,
            current_concurrency_token="digest",
        )
        observations.append(build_behavior_observation(row=raw, detection_scope_id="test-scope"))

    matches = cross_domain_case._matches(observations)
    score, level, reasons, baseline = case_risk.project(matches)
    return orm.CrossDomainIncident(
        incident_id="case-1",
        source_tenant_id="lab",
        account_id="account1",
        session_id="strong-session",
        identity_scope=cross_domain_case._identity_scope(matches[0], observations),
        risk_score=score,
        risk_level=level,
        risk_reasons=reasons,
        baseline_state=baseline,
        timeline=[cross_domain_case._step(o, "同一会话") for o in observations],
        sequence_ids=[m["release"].sequence_id for m in matches],
        sequence_hashes=[m["release"].sequence_hash for m in matches],
        observation_ids=[o.observation_id for o in observations],
        source_object_ids=[o.source_ref.source_object_id for o in observations],
        publication_version=1,
        first_seen=observations[0].observed_at,
        last_seen=observations[-1].observed_at,
    )


def test_review_replays_current_score_not_priority_floor():
    for keep, score in (((0, 2), 69), ((0, 1, 2), 77), ((0, 1), 44)):
        case = _case(keep=keep)
        assert case.risk_score == score
        case.work_floor = "critical"
        assert review.admit_incident(case) == review.Admission(
            score == 77, None if score == 77 else "low_risk"
        )
    strong = _case(restricted=True)
    assert strong.risk_score == 92
    assert review.admit_incident(strong).eligible
    isolated = orm.CrossDomainIncident(
        risk_level="critical", risk_score=92, timeline=[strong.timeline[2]]
    )
    assert review.admit_incident(isolated).reason == "not_strong_case"


def test_projection_uses_ordered_scored_steps_and_closed_gap_vocabulary():
    case = _case()
    case.timeline.reverse()
    case.timeline.append(
        {
            "source_id": "weak",
            "statement": "sensitive text",
            "relation": "同一设备",
            "action": "connect",
            "evidence": {"token": "secret"},
        }
    )
    case.risk_reasons.append("custom-claim")
    projection = review.project_incident(case)
    assert projection == {
        "steps": [
            {"index": 1, "category": "anomalous_login", "seconds": 0.0},
            {"index": 2, "category": "sensitive_access", "seconds": 20.0},
            {"index": 3, "category": "egress", "seconds": 40.0},
        ],
        "gaps": [
            "baseline_cold_start",
            "content_link_unconfirmed",
            "transfer_scope_incomplete",
        ],
    }
    assert set(projection["gaps"]) <= review.GAPS
    assert {step["category"] for step in projection["steps"]} <= review.CATEGORIES


def test_cumulative_window_preserves_all_scored_references():
    case = _case(keep=(0, 1, 2, 3), restricted=True, split=True)
    assert case.risk_score == 92
    assert review.admit_incident(case).eligible
    projection = review.project_incident(case)
    assert "cumulative_read_may_repeat" in projection["gaps"]
    assert [step["seconds"] for step in projection["steps"]] == [0, 20, 25, 40]
    case.baseline_state["read_window"]["read_count"] = 1
    assert not review.admit_incident(case).eligible


@pytest.mark.parametrize(
    "fields",
    [
        {"audit_issuer": "other"},
        {"device_fingerprint": "other"},
        {"result": "failure"},
        {"audit_exception": "backup"},
        {"upload_bytes": 1},
        {"volume_kind": "retry"},
    ],
)
def test_invalid_proof_never_reaches_model(fields):
    case = _case()
    case.timeline[2]["evidence"].update(fields)
    assert review.admit_incident(case).reason == "untrusted_evidence"
    with pytest.raises(ValueError):
        review.project_incident(case)


def test_context_cannot_complete_case_or_impersonate_a_scored_fact():
    case = _case()
    case.timeline[1]["relation"] = "同一设备"
    assert review.admit_incident(case).reason == "untrusted_evidence"
    case = _case()
    case.timeline[1]["observed_at"] = case.timeline[0]["observed_at"]
    assert review.admit_incident(case).reason == "order_unconfirmed"
    case = _case()
    case.timeline.append(case.timeline[2].copy())
    assert review.admit_incident(case).reason == "evidence_unavailable"
    case = _case()
    case.baseline_state["scored_source_revisions"][0] = False
    assert review.admit_incident(case).reason == "untrusted_evidence"
    case = _case()
    case.baseline_state["scored_observation_ids"] *= review.MAX_STEPS
    assert review.admit_incident(case).reason == "evidence_limit"
    case = _case()
    case.sequence_hashes = []
    assert review.admit_incident(case).reason == "order_unconfirmed"


class _Proof:
    """仅编译查询。跨组件测试另在隔离 PostgreSQL 上实际执行。"""

    def __init__(self, case, *, live=True, pending=False):
        self.proofs = [astuple(step) for step in review._facts(case)]
        self._scalar_results = iter((case.incident_id if live else None, 1 if pending else None))

    async def scalar(self, query: Any):
        query.compile(dialect=dialect())
        return next(self._scalar_results)

    async def execute(self, query: Any):
        query.compile(dialect=dialect())
        return self.proofs


@pytest.mark.asyncio
async def test_changed_revision_missing_source_or_unpublished_blocks_review():
    case = _case()
    assert await review.evidence_issue(_Proof(case), case) is None
    for db in (_Proof(case, live=False), _Proof(case, pending=True)):
        assert await review.evidence_issue(db, case) == "pending_correlation"
    missing = _Proof(case)
    missing.proofs.pop()
    assert await review.evidence_issue(missing, case) == "evidence_unavailable"
    replaced = _Proof(case)
    row = replaced.proofs[0]
    replaced.proofs[0] = (*row[:2], row[2] + 1, *row[3:])
    assert await review.evidence_issue(replaced, case) == "evidence_unavailable"


@pytest.mark.asyncio
async def test_bound_endpoint_bonus_requires_current_signed_session():
    case = _case()
    case.risk_reasons.append("bound_endpoint")
    case.timeline.append({"source_id": "endpoint", "relation": "端侧同会话"})
    case.observation_ids.append("endpoint")

    class _Unbound(_Proof):
        async def scalars(self, query: Any):
            query.compile(dialect=dialect())
            return []

    # 端侧观察仍在，签发绑定已失效。旧案件证据必须先由 worker 重算。
    assert await review.evidence_issue(_Unbound(case), case) == "pending_correlation"
