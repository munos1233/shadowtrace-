"""B3 独立回放。真实签发和 HTTP 接入，只向 audit_db 分配的隔离模式写入。"""

import json
import secrets
from copy import deepcopy
from datetime import datetime, timedelta
from itertools import permutations

import httpx
import pytest
from sqlalchemy import func, select

from app.audit_export.producer import AuditExporter, ExportConfig, parse_event
from app.db import models as m
from app.main import app
from app.services.correlation_worker import drain_once
from app.services.incident_review_evidence import evidence_issue
from tests.unit.test_core_release import events
from tests.unit.test_core_release import release_api as release_api


@pytest.fixture
async def b3_exporter(release_api, monkeypatch, tmp_path, request):
    cfg = dict(
        key_hex=secrets.token_hex(32),
        tenant_id="lab",
        devices=["station"],
        products=["account_audit", "business_audit", "upload_audit"],
    )
    issuers = {"fixture": cfg}
    if getattr(request, "param", None) == "multiple":
        cfg["audit_realm"] = "east"
        for name, realm in (("relay", "east"), ("foreign", "west")):
            issuers[name] = dict(
                cfg, key_hex=secrets.token_hex(32), products=["upload_audit"], audit_realm=realm
            )
    grant = tmp_path / "b3-authorities.json"
    grant.write_text(json.dumps(issuers))
    monkeypatch.setenv("SOC_TRUSTED_AUDIT_FILE", str(grant))
    origin = "https://local.test"
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=origin) as local:
        clients = {}
        for name, authority in issuers.items():
            exporter = AuditExporter(ExportConfig(**authority, issuer=name, origin=origin))
            await exporter._client.aclose()
            exporter._client = local
            clients[name] = exporter

        async def send(*rows, duplicate=False, issuer="fixture"):
            for row in rows:
                ack = await clients[issuer].send(parse_event(json.dumps(row).encode()))
                assert ack["duplicate"] is duplicate

        yield send


def withdraw(row, action="egress"):
    return dict(
        session=row["session"],
        kind="withdraw",
        event_id=row["event_id"],
        completed_at=row["completed_at"],
        revision=row["revision"] + 1,
        previous_action=action,
    )


async def published(audit_db):
    for _ in range(5):
        if not await drain_once(audit_db):
            break
    else:
        pytest.fail("审计关联队列未排空")
    async with audit_db() as db:
        for table in (m.Action, m.InvestigationIntent, m.DispositionOutbox):
            assert await db.scalar(select(func.count()).select_from(table)) == 0
        return (await db.scalars(select(m.CrossDomainIncident))).one_or_none()


def _at(row, seconds):
    moment = datetime.fromisoformat(row["completed_at"])
    return (moment + timedelta(seconds=seconds)).isoformat()


@pytest.mark.parametrize(
    "classification,bulk,two,three",
    [
        ("restricted", False, 59, 92),
        ("restricted", True, 59, 92),
        ("sensitive", True, 54, 87),
        ("unknown", False, None, 69),
        ("ordinary", False, None, 69),
        ("unknown", True, None, 69),
        ("ordinary", True, None, 69),
    ],
)
async def test_signed_classification_and_withdrawal(
    audit_db, b3_exporter, classification, bulk, two, three
):
    login, read, upload = events("class-check")
    read.update(classification=classification, bulk=bulk, returned_rows=1500)
    await b3_exporter(login, read)
    initial = await published(audit_db)
    if two is None:
        assert initial is None
    else:
        assert initial.risk_score == two
        assert "large_read" in initial.risk_reasons
        assert f"{classification}_object" in initial.risk_reasons
    await b3_exporter(upload)
    full = await published(audit_db)
    assert full.risk_score == three
    if two is None:
        assert full.baseline_state["scored_rules"] == ["account-exfil-v1"]
    else:
        assert full.incident_id == initial.incident_id
        async with audit_db() as db:
            assert await evidence_issue(db, full) is None

    await b3_exporter(withdraw(upload))
    await b3_exporter(withdraw(upload), duplicate=True)
    restored = await published(audit_db)
    if two is None:
        assert restored is None
    else:
        assert restored.incident_id == initial.incident_id
        assert restored.risk_score == two
        assert restored.publication_version == 3
        assert (
            restored.baseline_state["scored_observation_ids"]
            == initial.baseline_state["scored_observation_ids"]
        )
    async with audit_db() as db:
        old = await db.get(m.IncidentRevision, ("lab", full.incident_id, full.publication_version))
        assert old.snapshot["risk_score"] == three
        assert old.snapshot["risk_reasons"] == full.risk_reasons
        assert set(old.snapshot["candidate_evidence"]) == set(full.candidate_ids)
        assert await db.scalar(select(func.count()).select_from(m.BehaviorObservation)) == 4


@pytest.mark.parametrize("order", list(permutations(range(3))))
async def test_signed_arrival_orders_and_reclassification(audit_db, b3_exporter, order):
    rows = events("arrival")
    rows[1].update(classification="restricted", returned_rows=1500, bulk=True)
    for index in order:
        await b3_exporter(rows[index])
        full = await published(audit_db)
    assert full.risk_score == 92
    await b3_exporter(*rows, duplicate=True)
    replay = await published(audit_db)
    assert (replay.incident_id, replay.publication_version, replay.candidate_ids) == (
        full.incident_id,
        full.publication_version,
        full.candidate_ids,
    )
    # 同一读取对象更正后，原证据必须退出计分。外发本身仍成立。
    for revision, (kind, score) in enumerate(
        [("unknown", 69), ("ordinary", 69), ("sensitive", 87)], start=2
    ):
        await b3_exporter(dict(rows[1], classification=kind, revision=revision))
        revised = await published(audit_db)
        assert (revised.incident_id, revised.risk_score) == (full.incident_id, score)
        assert "restricted_object" not in revised.risk_reasons
        versions = revised.baseline_state["scored_source_revisions"]
        assert versions == ([1, revision, 1] if kind == "sensitive" else [1, 1])


async def test_independent_tiny_transfer_cannot_replace_strong_path(audit_db, b3_exporter):
    login, _, upload = events("selection")

    def transfer(size, seconds):
        item = deepcopy(upload)
        key = f"transfer{seconds}"
        item.update(
            event_id=key,
            transfer_id=key,
            sent_bytes=size,
            completed_at=_at(login, seconds),
            destination_trust="trusted",
            destination_new=False,
        )
        item["receipt"].update(transfer_id=key, committed_bytes=size)
        return item

    strong, tiny = transfer(1_000_000, 41), transfer(10, 40)
    await b3_exporter(login, strong)
    initial = await published(audit_db)
    assert (initial.risk_score, initial.risk_level) == (48, "medium")
    await b3_exporter(tiny)
    late = await published(audit_db)
    assert (late.risk_score, late.risk_level) == (48, "medium")
    assert "trusted_minimal_transfer" not in late.risk_reasons
    assert (
        late.baseline_state["scored_observation_ids"]
        == initial.baseline_state["scored_observation_ids"]
    )
    await b3_exporter(withdraw(strong))
    reduced = await published(audit_db)
    assert (reduced.risk_score, reduced.risk_level) == (26, "low")
    assert "trusted_minimal_transfer" in reduced.risk_reasons


async def test_taskless_read_and_late_interleaved_logins(audit_db, b3_exporter):
    login, read, upload = events("selection")

    def attempt(offset, task):
        return dict(login, event_id=f"lg{offset}", completed_at=_at(login, offset), task_id=task)

    await b3_exporter(attempt(1, "a"), read, dict(upload, task_id="a"))
    for extra in [(), (attempt(0, "c"), attempt(2, "b")), (attempt(3, "a"),)]:
        await b3_exporter(*extra)
        row = await published(audit_db)
        assert (row.risk_score, row.risk_level) == (77, "high")
        assert "sensitive-untrusted-upload-v1" in row.sequence_ids
        assert "transfer_scope_incomplete" in row.risk_reasons
        assert row.baseline_state["review_only"]
        selected = row.baseline_state["scored_observation_ids"]
        facts = {item["source_id"]: item["evidence"] for item in row.timeline}
        assert len(selected) == 3
        assert facts[selected[0]]["task_alias"] == facts[selected[2]]["task_alias"]
        assert not facts[selected[1]].get("task_alias")
    # 明确归属另一任务是反证。不得用另一条短链把 B 的读取拼接给 A。
    await b3_exporter(dict(read, task_id="b", revision=2))
    corrected = await published(audit_db)
    assert corrected.risk_score == 69
    assert "sensitive-untrusted-upload-v1" not in corrected.sequence_ids
    assert corrected.baseline_state["scored_rules"] == ["account-exfil-v1"]


@pytest.mark.parametrize(
    "mode,second_part",
    [(None, None), ("snapshot", None), ("delta", "one"), ("delta", "two")],
)
async def test_receipt_replay_and_true_fragments(audit_db, b3_exporter, mode, second_part):
    login, read, upload = events("operations")
    login["task_id"] = read["task_id"] = upload["task_id"] = "a"
    read.update(classification="restricted", bulk=False, returned_rows=1500)
    upload["sent_bytes"] = upload["receipt"]["committed_bytes"] = 550_000
    if mode:
        upload["volume_kind"] = upload["receipt"]["volume_kind"] = mode
    if mode == "delta":
        upload["part_id"] = upload["receipt"]["part_id"] = "one"
    await b3_exporter(login, read, upload)
    first = await published(audit_db)
    assert (first.risk_score, first.risk_level) == (85, "high")
    await b3_exporter(upload, duplicate=True)
    second = deepcopy(upload)
    second.update(event_id="other", completed_at=_at(upload, 1))
    if second_part:
        second["part_id"] = second["receipt"]["part_id"] = second_part
    await b3_exporter(second)
    result = await published(audit_db)
    async with audit_db() as db:
        refs = (
            await db.scalars(
                select(m.BehaviorObservation).where(m.BehaviorObservation.action == "egress")
            )
        ).all()
        assert len(refs) == 2
        assert {r.normalized_attributes["volume_kind"] for r in refs} == {mode or "snapshot"}
        assert len({r.normalized_attributes["transfer_alias"] for r in refs}) == 1
        assert await evidence_issue(db, result) is None
    if second_part == "two":
        assert (result.risk_score, result.risk_level) == (92, "critical")
        window = result.baseline_state["upload_window"]
        assert (window["upload_count"], window["reported_bytes"]) == (2, 1_100_000)
        assert not window["estimated"]
        assert "large_upload" in result.risk_reasons
    else:
        assert (result.risk_score, result.risk_level) == (85, "high")
        assert "large_upload" not in result.risk_reasons
        assert "estimated_upload" not in result.risk_reasons
        assert len(result.baseline_state["scored_observation_ids"]) == 3
        assert result.publication_version == first.publication_version
        assert result.context_version > first.context_version
        async with audit_db() as db:
            background = await db.scalar(select(m.IncidentBackground.observation_id))
            assert background in {r.observation_id for r in refs} - set(result.observation_ids)
            assert not await db.scalar(select(m.IncidentRevision))
    await b3_exporter(withdraw(second))
    assert (await published(audit_db)).risk_score == 85


async def test_missing_receipt_cannot_confirm_egress(audit_db, b3_exporter):
    login, read, upload = events("operations")
    read.update(classification="restricted", returned_rows=1500)
    upload.pop("receipt")
    await b3_exporter(login, read, upload)
    row = await published(audit_db)
    assert row.risk_score == 59
    assert "egress_confirmed" not in row.risk_reasons
    assert "large_upload" not in row.risk_reasons


@pytest.mark.parametrize("b3_exporter", ["multiple"], indirect=True)
async def test_multiple_signed_sources_share_only_one_realm_meter(audit_db, b3_exporter):
    login, read, first = events("receivers")
    login["task_id"] = read["task_id"] = first["task_id"] = "a"
    read.update(classification="restricted", returned_rows=1500)
    first["sent_bytes"] = first["receipt"]["committed_bytes"] = 550_000
    first["volume_kind"] = first["receipt"]["volume_kind"] = "delta"
    first["part_id"] = first["receipt"]["part_id"] = "p1"
    await b3_exporter(login, read, first)
    assert (await published(audit_db)).risk_score == 85
    # 两个签发端的来源记录独立。同域同传输同分片的计量只能有一份。
    await b3_exporter(first, issuer="relay")
    await b3_exporter(first, issuer="relay", duplicate=True)
    assert (await published(audit_db)).risk_score == 85
    second = deepcopy(first)
    second.update(event_id="other", completed_at=_at(first, 1))
    second["part_id"] = second["receipt"]["part_id"] = "p2"
    await b3_exporter(second, issuer="foreign")
    assert (await published(audit_db)).risk_score == 85
    await b3_exporter(second, issuer="relay")
    combined = await published(audit_db)
    assert combined.risk_score == 92
    assert combined.baseline_state["upload_window"]["upload_count"] == 2
    assert combined.baseline_state["upload_window"]["reported_bytes"] == 1_100_000
    async with audit_db() as db:
        assert await evidence_issue(db, combined) is None
        assert await db.scalar(select(func.count()).select_from(m.BehaviorObservation)) == 6
    await b3_exporter(withdraw(second), issuer="relay")
    assert (await published(audit_db)).risk_score == 85


@pytest.mark.parametrize("assigned", [False, True])
async def test_same_endpoint_direct_and_fragment_proofs(audit_db, b3_exporter, assigned):
    login, read, upload = events("same-endpoint")
    login.update(anomalous=False, new_device=False)
    read.update(classification="restricted", bulk=False, returned_rows=1500)
    if assigned:
        for event in (login, read, upload):
            event["task_id"] = "same-task"
    small = deepcopy(upload)
    small.update(event_id="first", completed_at=_at(upload, -10))
    for part, key, size in [(small, "a", 1), (upload, "b", 1048575)]:
        part.update(volume_kind="delta", part_id=key, sent_bytes=size)
        part["receipt"].update(volume_kind="delta", part_id=key, committed_bytes=size)
    await b3_exporter(login, read, small, upload)
    case = await published(audit_db)
    assert case is not None
    async with audit_db() as db:
        candidates = list(
            await db.scalars(
                select(m.CandidateDetection).where(
                    m.CandidateDetection.candidate_detection_id.in_(case.candidate_ids),
                    m.CandidateDetection.rule_id == "untrusted-transfer-v1",
                )
            )
        )
        assert len(candidates) == 2
        assert len({tuple(row.provenance["ordered_observation_ids"]) for row in candidates}) == 1
        ends = [row.provenance["sequence_step_matches"][-1] for row in candidates]
        assert sum("upload_window" in step for step in ends) == 1
        window = next(step["upload_window"] for step in ends if "upload_window" in step)
        assert len(window["refs"]) == 2 and window["estimated"] is not assigned
        # 调查计量不授予模型准入。未分配任务只得 69 分，完整分片中的 1 B 仍属待核线索。
        assert case.risk_score == (76 if assigned else 69)
        assert await evidence_issue(db, case) == ("untrusted_evidence" if assigned else "low_risk")
    tail = next(
        step["evidence"] for step in case.timeline if step["source_id"] == ends[0]["observation_id"]
    )
    assert ("upload_window" in tail) == assigned
    assert ("large_upload" in case.risk_reasons) == assigned
    assert len(case.baseline_state["scored_observation_ids"]) == (4 if assigned else 3)
    await b3_exporter(withdraw(small))
    current = await published(audit_db)
    assert "large_upload" not in current.risk_reasons
    async with audit_db() as db:
        archive = await db.scalar(
            select(m.IncidentRevision).where(m.IncidentRevision.incident_id == case.incident_id)
        )
        assert set(archive.snapshot["candidate_evidence"]) == set(case.candidate_ids)
