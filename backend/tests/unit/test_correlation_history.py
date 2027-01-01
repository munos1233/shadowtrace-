"""B3 存量重算回放。使用隔离数据库，试算与应用使用不同连接事务。"""

from collections import defaultdict
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import delete, func, select, text

from app.api.v1.incidents import get_incident_revisions
from app.core.errors import ValidationError
from app.db import backfill_correlation as job
from app.db import models as m
from app.detection.operators.event_sequence import _resolve_sequence_release
from app.detection.sequences.releases import (
    GEO_SENSITIVE_SEQUENCE_V1,
    GEO_SENSITIVE_SEQUENCE_V2,
    execution_policy,
)
from app.services import cross_domain_case as cross
from app.services import incident_publication as publication
from app.services import incident_work
from app.services.correlation_worker import _publish_sessions
from app.services.detection_rule_resolver import compile_rule_definition
from tests.unit.test_correlation_release_b3 import (
    b3_exporter as b3_exporter,
)
from tests.unit.test_correlation_release_b3 import events, published
from tests.unit.test_correlation_release_b3 import release_api as release_api

Case = m.CrossDomainIncident


def test_frozen_rules_keep_exact_steps_and_hash():
    for release in (GEO_SENSITIVE_SEQUENCE_V1, GEO_SENSITIVE_SEQUENCE_V2):
        rule = cross._rule(release, "lab")
        assert _resolve_sequence_release(compile_rule_definition(rule))[0] == release
        assert execution_policy(release)["version"] == 7
        criteria = rule.match_criteria
        with pytest.raises(ValidationError):
            compile_rule_definition(
                rule.model_copy(update={"match_criteria": {**criteria, "sequence_hash": "a" * 64}})
            )
    with pytest.raises(ValidationError):
        compile_rule_definition(
            rule.model_copy(
                update={
                    "match_criteria": {
                        **criteria,
                        "sequence_steps": list(GEO_SENSITIVE_SEQUENCE_V1.sequence_steps),
                    }
                }
            )
        )


async def _check_side_effects(db):
    for table in (m.Action, m.DispositionOutbox, m.InvestigationIntent, m.IncidentModelReview):
        assert await db.scalar(select(func.count()).select_from(table)) == 0


async def _legacy(db, row, score):
    current = await db.get(Case, row.incident_id)
    current.risk_score = score
    current.risk_level = "critical" if score >= 90 else "low"
    current.risk_reasons = ["legacy_estimate"]
    current.baseline_state = {**current.baseline_state, "policy_version": 3}


@pytest.mark.parametrize("score,decision", [(26, "upgraded"), (92, "downgraded"), (54, "revised")])
async def test_preview_review_and_archive(audit_db, b3_exporter, release_api, score, decision):
    login, read, _ = events("historic")
    read.update(classification="sensitive", bulk=True, returned_rows=1500)
    await b3_exporter(login, read)
    initial = await published(audit_db)
    assert initial.risk_score == 54
    async with audit_db() as db, db.begin():
        await _legacy(db, initial, score)
    assert (await job.correlation_page(audit_db, tenant="other"))["sessions"] == []
    preview = await job.correlation_page(audit_db, tenant="lab")
    assert preview["counts"] == {decision: 1}
    assert not preview["applied"]
    async with audit_db() as db, db.begin():
        assert (await db.get(Case, initial.incident_id)).risk_score == score
        assert not await db.scalar(select(m.IncidentRevision))
        for index, op in enumerate(["claim", "review", "resolve"]):
            await incident_work.transition(
                db,
                release_api[0],
                initial.incident_id,
                incident_work.Decision(
                    publication_version=1,
                    revision=index,
                    operation=op,
                    reason="旧证据已人工复核",
                    outcome="no_action" if op == "review" else None,
                ),
            )
    with pytest.raises(ValueError, match="试算"):
        await job.correlation_page(audit_db, tenant="lab", expected=preview["plan_sha256"])
    updated = await job.correlation_page(audit_db, tenant="lab")
    assert updated["invalidated_reviews"] == 1
    assert updated["sessions"][0]["items"][0]["work_state"] == "resolved"
    applied = await job.correlation_page(audit_db, tenant="lab", expected=updated["plan_sha256"])
    assert applied["applied"]
    result_page = await get_incident_revisions(initial.incident_id, release_api[0], audit_db)
    [record] = result_page["history"]
    assert record["current"] is False and record["work_state"] == "resolved"
    assert record["risk_score"] == score and record["policy_version"] == 3
    assert (
        record["risk_reasons"] == ["legacy_estimate"] and "risk_policy" in record["revision_causes"]
    )
    assert "timeline" not in record and "snapshot" not in record
    assert (await job.correlation_page(audit_db, tenant="lab"))["counts"] == {"unchanged": 1}
    with pytest.raises(ValueError):
        await job.correlation_page(audit_db, tenant="lab", expected=updated["plan_sha256"])
    async with audit_db() as db:
        stmt, *_ = incident_work.projection(Case, select(Case), "lab", None)
        result = (await db.execute(stmt)).one()
        assert result.work_state == "reopened" and result.work_revision is None
        assert (result[0].publication_version, result[0].risk_score) == (2, 54)
        assert result[0].baseline_state["policy_version"] == 4
        archive = (await db.scalars(select(m.IncidentRevision))).one()
        assert (archive.revision, archive.retired_by, archive.reason) == (1, 2, "replaced")
        assert archive.snapshot["risk_score"] == score
        assert "risk_policy" in archive.snapshot["revision_causes"]
        assert archive.snapshot["risk_reasons"] == ["legacy_estimate"]
        assert set(archive.snapshot["candidate_evidence"]) == set(initial.candidate_ids)
        assert await db.scalar(select(func.count()).select_from(m.IncidentWorkLog)) == 3
        await _check_side_effects(db)


async def test_missing_bulk_case_and_old_unknown_are_paged(audit_db, b3_exporter):
    # 缺案、误案和仍有效的案件必须同一游标覆盖。用旧包的误分类结果模拟历史判定。
    for name in ("a-first", "Z-second", "keep"):
        login, read, _ = events(name)
        read.update(classification="restricted", bulk=True, returned_rows=1500)
        await b3_exporter(login, read)
    from app.services.correlation_worker import drain_once

    while await drain_once(audit_db):
        pass
    async with audit_db() as db, db.begin():
        rows = {r.session_id: r for r in await db.scalars(select(Case))}
        assert len(rows) == 3
        missing = rows["a-first"]
        await db.execute(
            delete(m.CandidateDetection).where(
                m.CandidateDetection.candidate_detection_id.in_(missing.candidate_ids)
            )
        )
        await db.delete(missing)
        old = rows["Z-second"]
        await _legacy(db, old, 46)
        read = await db.scalar(
            select(m.BehaviorObservation).where(
                m.BehaviorObservation.observation_id.in_(old.observation_ids),
                m.BehaviorObservation.action == "bulk_read",
            )
        )
        read.normalized_attributes = {**read.normalized_attributes, "object_class": "unknown"}
    cursor = ("", "")
    seen = set()
    decisions = []
    while True:
        preview = await job.correlation_page(audit_db, tenant="lab", after=cursor, limit=1)
        assert len(preview["sessions"]) == 1
        scope = preview["sessions"][0]["scope"]
        assert scope not in seen
        seen.add(scope)
        result = await job.correlation_page(
            audit_db, tenant="lab", after=cursor, limit=1, expected=preview["plan_sha256"]
        )
        decisions.extend(result["counts"])
        cursor = result["next_after"]
        if cursor is None:
            break
    assert sorted(decisions) == ["created", "unchanged", "withdrawn"]
    async with audit_db() as db:
        rows = {r.session_id: r for r in await db.scalars(select(Case))}
        assert set(rows) == {"a-first", "keep"} and all(
            r.publication_version == 1 for r in rows.values()
        )
        assert rows["a-first"].risk_score == 59
        retired = (await db.scalars(select(m.IncidentRevision))).one()
        assert retired.reason == "withdrawn" and retired.snapshot["risk_score"] == 46
        assert retired.snapshot["revision_causes"] == ["no_current_match"]
        await _check_side_effects(db)


async def test_replay_blocks_conflicts_and_rolls_back(audit_db, b3_exporter, monkeypatch):
    login, read, _ = events("conflict")
    await b3_exporter(login, read)
    assert (await job.correlation_page(audit_db, tenant="lab"))["sessions"][0][
        "conflict"
    ] == "pending_correlation"
    initial = await published(audit_db)
    async with audit_db() as db, db.begin():
        await _legacy(db, initial, 26)
    preview = await job.correlation_page(audit_db, tenant="lab")
    async with audit_db() as db, db.begin():
        await db.execute(text("SELECT pg_advisory_xact_lock(3599, 53)"))
        with pytest.raises(ValueError, match="关联消费"):
            await job.correlation_page(audit_db, tenant="lab", expected=preview["plan_sha256"])
    with monkeypatch.context() as scoped:

        async def incomplete(*args):
            await _publish_sessions(*args)
            row = await args[0].scalar(select(Case))
            row.publication_version += 1

        scoped.setattr(job, "_publish_sessions", incomplete)
        with pytest.raises(publication.StaleSnapshot):
            await job.correlation_page(audit_db, tenant="lab", expected=preview["plan_sha256"])
    async with audit_db() as db, db.begin():
        row = await db.get(Case, initial.incident_id)
        assert (row.risk_score, row.publication_version) == (26, 1)
        assert not await db.scalar(select(m.IncidentRevision))
        row.candidate_ids = [*row.candidate_ids, "missing"]
    conflict = await job.correlation_page(audit_db, tenant="lab")
    assert conflict["conflicts"] == 1
    assert conflict["sessions"][0]["conflict"] == "missing_candidate_proof"
    with pytest.raises(ValueError, match="冲突"):
        await job.correlation_page(audit_db, tenant="lab", expected=conflict["plan_sha256"])
    async with audit_db() as db, db.begin():
        row = await db.get(Case, initial.incident_id)
        row.observation_ids = [*row.observation_ids, "missing"]
    assert (await job.correlation_page(audit_db, tenant="lab"))["sessions"][0][
        "conflict"
    ] == "missing_evidence"


async def test_unrelated_endpoint_delta_preserves_live_partition(audit_db, b3_exporter):
    login, read, _ = events("device-delta")
    await b3_exporter(login, read)
    before = await published(audit_db)
    async with audit_db() as db, db.begin():
        probe = SimpleNamespace(
            observed_at=datetime.now(UTC), normalized_attributes={"device_id": "different-device"}
        )
        await _publish_sessions(
            db, "lab", [("account1", "device-delta")], [probe], set(), defaultdict(int)
        )
    current = await published(audit_db)
    assert (current.incident_id, current.publication_version) == (before.incident_id, 1)


async def test_preview_requires_complete_rule_proofs(audit_db, b3_exporter):
    # 缺引用、仅一部分候选、规则摘要损坏都不能用新版规则猜出旧版解释。
    login, read, upload = events("proof-set")
    read.update(classification="restricted", bulk=False, returned_rows=1500)
    await b3_exporter(login, read, upload)
    initial = await published(audit_db)
    assert len(initial.sequence_ids) > 1
    preview = await job.correlation_page(audit_db, tenant="lab")
    assert not preview["conflicts"]
    for ids, hashes in [
        ([], initial.sequence_hashes),
        (initial.candidate_ids[:1], initial.sequence_hashes),
        (initial.candidate_ids, ["0" * 64]),
    ]:
        async with audit_db() as db, db.begin():
            row = await db.get(Case, initial.incident_id)
            row.candidate_ids, row.sequence_hashes = ids, hashes
        report = await job.correlation_page(audit_db, tenant="lab")
        assert report["conflicts"] == 1
        assert report["sessions"][0]["conflict"] == "missing_candidate_proof"
        for stamp in [preview["plan_sha256"], report["plan_sha256"]]:
            with pytest.raises(ValueError, match="冲突"):
                await job.correlation_page(audit_db, tenant="lab", expected=stamp)
        async with audit_db() as db:
            assert not await db.scalar(select(m.IncidentRevision))
            assert (await db.get(Case, initial.incident_id)).publication_version == 1
            await _check_side_effects(db)
