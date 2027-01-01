"""双板复审反例。走签发审计入库、分页影子、当前案件、修订归档和历史重放。"""

from datetime import timedelta
from importlib import import_module
from itertools import product
from random import Random
from types import SimpleNamespace

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import select

from app.audit_export.contract import Record
from app.audit_export.producer import adapt
from app.db import models as m
from app.detection.operators.base import OperatorExecutionContext
from app.detection.operators.event_sequence import EventSequenceOperator
from app.detection.sequences.releases import CUMULATIVE_TRANSFER
from app.ingestion import trusted_audit
from app.ingestion.audit_sources import audit_entity_refs, project_audit_source
from app.services import case_risk
from app.services import cross_domain_case as cross
from app.services.detection_rule_resolver import build_candidate_detection
from app.services.incident_publication import current_candidate
from tests.unit import test_business_audit_export as producer
from tests.unit import test_ordered_evidence as signed
from tests.unit.test_behavior_coverage import audit_db as audit_db
from tests.unit.test_behavior_coverage import cases, install, send

MIB = 1 << 20
TASK = "export-invoice"


class Observation(SimpleNamespace):
    def model_copy(self, *, update):
        return Observation(**(vars(self) | update))


def fact(key, second, *, attest=False, **changes):
    if key.startswith("r"):
        body = dict(
            product="business_audit",
            action="sensitive_access",
            read_object="invoice",
            task_id=TASK,
            quantity=50000,
            object_class="restricted",
        )
    elif key.startswith("u"):
        body = dict(
            product="upload_audit",
            action="egress",
            destination="dest",
            task_id=TASK,
            destination_trust="new",
            upload_bytes=MIB // 2,
        )
    else:
        body = dict(product="account_audit", action="login", new_device=False)
    fields = dict(
        tenant_id="lab",
        session_id="same",
        account="alice",
        device="A",
        version=1,
        session_instance="present",
        object_id=key,
        result="success",
        occurred_at=signed.START + timedelta(seconds=second),
    )
    record = Record(**(fields | body | changes))
    auth = SimpleNamespace(attest_authorization_use=attest)
    attrs = project_audit_source(
        record.product, trusted_audit._normalized("main", record, auth), verified=True
    )
    return Observation(
        observation_id=key,
        observed_at=record.occurred_at,
        source_tenant_id=record.tenant_id,
        action=attrs.get("action"),
        category=attrs.get("category"),
        normalized_attributes=attrs,
        entity_refs=audit_entity_refs(attrs),
        source_ref=SimpleNamespace(
            source_product=record.product, source_revision=record.version, source_object_id=key
        ),
    )


def verdict(*rows):
    matches = cross._matches(list(rows))
    return case_risk.project(matches) if matches else None


@pytest.mark.parametrize("n", [1, 2, 8])
@pytest.mark.parametrize("trust,expected", [("new", 74), ("unknown", 62), ("untrusted", 76)])
def test_signed_volume_equivalence(n, trust, expected):
    uploads = [
        fact(
            f"u{i}",
            20 + i * 4,
            upload_bytes=MIB // n,
            destination_trust=trust,
            **({"volume_kind": "delta", "transfer_ref": "tr", "part_id": f"p{i}"} if n > 1 else {}),
        )
        for i in range(n)
    ]
    login, read = fact("login", 0), fact("read", 10)
    result = verdict(login, read, *uploads)
    assert result and result[0] == expected
    assert result == verdict(*reversed(uploads), read, login)
    assert result[3]["unique_facts"] == n + 2
    assert verdict(login, read, *uploads, *uploads) == result
    if n > 1:
        undeclared = [
            fact(f"u{i}", 20 + i * 4, upload_bytes=MIB // n, destination_trust=trust)
            for i in range(n)
        ]
        unconfirmed = verdict(login, read, *undeclared)
        if trust == "untrusted":
            assert unconfirmed is None or unconfirmed[0] < expected
        else:
            assert unconfirmed is None


def test_interleaving_against_exhaustive_windows():
    # 穷举只做小样本裁判。线上使用有序窗口和按任务建立的索引。
    rng = Random(827)

    def reference(reads, uploads):
        for task, dest, resource in product("AB", "XY", "rs"):
            inputs = [(at, n) for at, t, r, n in reads if t == task and r == resource]
            outputs = [(at, n) for at, t, d, n in uploads if t == task and d == dest]
            for (first, _), (end, _) in product(outputs, repeat=2):
                if not 0 <= end - first <= 1800:
                    continue
                if sum(n for at, n in outputs if first <= at <= end) < MIB:
                    continue
                if any(n >= 1000 and at < first for at, n in inputs):
                    return True
                if sum(n for at, n in inputs if end - 1800 <= at < first) >= 1000:
                    return True
        return False

    for _ in range(128):
        reads = [
            (
                rng.choice((5, 50, 200, 450, 750, 1800)),
                rng.choice("AB"),
                rng.choice("rs"),
                rng.choice([250, 500, 999, 1000]),
            )
            for _ in range(10)
        ]
        uploads = [
            (
                rng.choice((10, 50, 100, 450, 1000, 1800, 1805, 2050, 2420)),
                rng.choice("AB"),
                rng.choice("XY"),
                rng.choice([1, 5, MIB // 4, MIB // 2, MIB - 1]),
            )
            for _ in range(10)
        ]
        events = [fact("login", 0)]
        events.extend(
            fact(f"r{i}", at, task_id=t, read_object=r, quantity=n)
            for i, (at, t, r, n) in enumerate(reads)
        )
        events.extend(
            fact(
                f"u{i}",
                at,
                task_id=t,
                destination=d,
                upload_bytes=n,
                volume_kind="delta",
                transfer_ref=f"tr-{t}-{d}",
                part_id=f"p{i}",
            )
            for i, (at, t, d, n) in enumerate(uploads)
        )
        rng.shuffle(events)
        result = verdict(*events)
        assert bool(result) == reference(reads, uploads)
        if result:
            assert result[0] == 74
            ids = result[3]["scored_observation_ids"]
            assert len(ids) == len(set(ids)) == result[3]["unique_facts"]
            assert (
                len(
                    {
                        e.normalized_attributes["task_alias"]
                        for e in events
                        if e.observation_id in ids[1:]
                    }
                )
                == 1
            )


def test_one_byte_is_only_a_tail():
    login, read = fact("login", 0), fact("read", 10)
    tiny = fact("u0", 20, upload_bytes=1, volume_kind="delta", transfer_ref="tr", part_id="p0")
    assert verdict(login, read, tiny) is None
    for t in (19, 21):
        result = verdict(
            login,
            read,
            fact(
                "u1",
                t,
                upload_bytes=MIB - 1,
                volume_kind="delta",
                transfer_ref="tr",
                part_id="p1",
            ),
            tiny,
        )
        assert result and result[0] == 74
        assert result[3]["upload_window"]["reported_bytes"] == MIB
    assert tiny.action == "egress_review"


def test_overlap_expiry_and_retries():
    login, read = fact("login", 0), fact("read", 10)
    part_a = dict(volume_kind="delta", transfer_ref="t0", part_id="a")
    part_b = dict(volume_kind="delta", transfer_ref="t0", part_id="b")
    assert not verdict(login, read, fact("u0", 10, **part_a), fact("u1", 11, **part_b))
    assert not verdict(login, read, fact("u0", 11, **part_a), fact("u1", 1812, **part_b))
    assert verdict(login, read, fact("u0", 11, **part_a), fact("u1", 1811, **part_b))[0] == 74
    meta = dict(transfer_ref="x", volume_kind="delta", part_id="a")
    first, duplicate = fact("u0", 11, **meta), fact("u1", 12, **meta)
    assert not verdict(login, read, first, duplicate)
    assert not verdict(
        login, read, first, fact("u2", 13, **dict(meta, part_id="b", transfer_ref="z"))
    )
    assert not verdict(
        login, read, first, fact("u2", 13, **dict(meta, part_id="b", volume_kind="retry"))
    )
    real = fact("u3", 14, **dict(meta, part_id="b"))
    result = verdict(login, read, first, duplicate, real)
    assert result[3]["scored_observation_ids"] == ["login", "read", "u0", "u3"]
    assert not result[3]["upload_window"]["estimated"]


def test_scope_conflict_and_stronger_alternative():
    login, read = fact("login", 0, action="anomalous_login", new_device=True), fact("read", 10)
    conflict = fact("u0", 12, task_id="other", upload_bytes=MIB)
    assert verdict(login, read, conflict)[3]["unique_facts"] == 2
    result = verdict(
        login,
        read,
        conflict,
        fact("u1", 13, volume_kind="delta", transfer_ref="tr", part_id="p1"),
        fact("u2", 14, volume_kind="delta", transfer_ref="tr", part_id="p2"),
    )
    assert result[0] == 90
    assert result[3]["scored_observation_ids"] == ["login", "read", "u1", "u2"]


def test_paged_shadow_uses_every_revision_and_same_proof_as_live():
    release = CUMULATIVE_TRANSFER
    rule = signed.shadow._rule(release, scope="signed-audit/issuer/main", max_scan=2)
    package = signed.shadow._package("signed", [rule])
    base = [fact("login", 0), fact("r1", 3, quantity=500), fact("r2", 7, quantity=500)]

    def compute(first):
        rows = [
            *base,
            first,
            fact("u1", 15, volume_kind="delta", transfer_ref="tr", part_id="p1"),
        ]
        engine = EventSequenceOperator()
        for i in range(0, len(rows), 2):
            context = OperatorExecutionContext("lab", rows[-1].observed_at, rows[i : i + 2], [])
            matches = engine.evaluate(rule, context, more_pages=i + 2 < len(rows))
        online = cross._matches(rows)
        assert len(matches) == len(online)
        if not online:
            return None
        (hit,) = matches
        observations = online[0]["observations"]
        steps = hit.sequence_provenance["sequence_step_matches"]
        for n, name in [(1, "read_window"), (2, "upload_window")]:
            assert steps[n][name] == cross._step(observations[n], "同一会话")["evidence"][name]
        candidate = build_candidate_detection(
            source_tenant_id="lab",
            detection_scope_id=rule.detection_scope_id,
            package=package,
            rule=rule,
            cutoff_at=context.cutoff_at,
            group_key=hit.group_key,
            matched_value=hit.matched_value,
            provenance=cross.CandidateDetectionProvenance(
                observation_ids=hit.observation_ids, **hit.sequence_provenance
            ),
        )
        return candidate.candidate_detection_id

    part0 = dict(volume_kind="delta", transfer_ref="tr", part_id="p0")
    previous = compute(fact("u0", 11, **part0))
    assert previous and previous == compute(fact("u0", 11, **part0))
    assert previous != compute(fact("u0", 11, version=2, **part0))
    assert not compute(fact("u0", 11, version=2, result="denied", **part0))
    assert not compute(fact("u0", 11, version=2, task_id="other", **part0))


def test_old_session_only_preserves_context_without_adding_resources():
    rows = [
        fact("login", 0, new_device=True),
        fact("r1", 2, task_id=None, quantity=400),
        fact("r2", 3, task_id=None, read_object="other", quantity=600),
        fact("u0", 5, task_id=None, upload_bytes=MIB),
    ]
    score, _, reasons, baseline = verdict(*rows)
    assert score == 70 and "large_read" not in reasons
    assert "resource_cooccurrence_only" in reasons and baseline["review_only"]
    assert baseline["read_window"]["reported_quantity"] == 600
    assert baseline["read_window"]["distinct_resources"] == 2


def test_unrelated_task_is_background_and_cannot_replace_a_read():
    rows = [
        fact("login", 0),
        fact("r", 1, quantity=1000),
        fact("u0", 3, volume_kind="delta", transfer_ref="tr", part_id="p0"),
        fact("r-other", 4, task_id="other"),
        fact("u-other", 5, task_id="other", upload_bytes=3),
        fact("u1", 6, volume_kind="delta", transfer_ref="tr", part_id="p1"),
    ]
    matches = cross._matches(rows)
    assert case_risk.project(matches)[3]["scored_observation_ids"] == ["login", "r", "u0", "u1"]
    passive = set()
    chosen = cross._business_steps(rows, matches, "lab", "alice", "same", passive)
    assert {r.observation_id for r in chosen} == {"login", "r", "u0", "u1"}
    assert passive == {"r-other", "u-other"}


def test_snapshot_delta_conflict_and_retry_are_not_new_transfers():
    login, read = fact("login", 0), fact("read", 10)
    meta = dict(volume_kind="snapshot", transfer_ref="tr")
    assert not verdict(login, read, fact("u0", 11, **meta), fact("u1", 13, **meta))
    assert (
        verdict(login, read, fact("u0", 11, **meta), fact("u1", 13, upload_bytes=MIB, **meta))[0]
        == 74
    )
    assert not verdict(
        login,
        read,
        fact("u0", 9, **meta, upload_bytes=MIB),
        fact("u1", 13, **meta, upload_bytes=MIB),
    )
    part = dict(volume_kind="delta", transfer_ref="tr", part_id="p")
    assert not verdict(
        login, read, fact("u0", 11, **part), fact("u1", 13, **part, upload_bytes=MIB)
    )
    assert not verdict(
        login, read, fact("u1", 13, **dict(part, volume_kind="retry"), upload_bytes=MIB)
    )


def test_receipt_binds_transfer_mode_and_part():
    meta = dict(volume_kind="delta", part_id="private-part-7")
    receipt = producer.RECEIPT | meta
    row = producer.UPLOAD | meta
    signed_row = adapt(producer.event(dict(row, receipt=receipt)))
    assert signed_row.result == "success"
    assert signed_row.part_id and signed_row.transfer_ref
    assert meta["part_id"] not in signed_row.model_dump_json()
    for changed in [dict(part_id="other"), dict(volume_kind="retry")]:
        with pytest.raises(ValueError):
            adapt(producer.event(dict(row, receipt=receipt | changed)))
    for bad in [dict(volume_kind="snapshot"), dict(part_id=None)]:
        with pytest.raises(ValueError):
            adapt(producer.event(dict(row | bad, receipt=receipt | bad)))


async def start(factory, *, anomaly=False, quantity=50000):
    await send(
        factory, "login", 0, action="anomalous_login" if anomaly else "login", new_device=anomaly
    )
    await send(factory, "read", 10, task_id=TASK, quantity=quantity)


async def upload(factory, n, size, **changes):
    args = dict(task_id=TASK, upload_bytes=size) | changes
    return await send(factory, f"u{n}", 30 + n * 4, **args)


def migrate(conn):
    with Operations.context(MigrationContext.configure(conn)):
        migration = import_module("migrations.versions.0076_transfer_scope")
        migration.upgrade()
        migration.upgrade()


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "pieces,anomaly,score",
    [(1, False, 74), (2, False, 74), (8, False, 74), (1, True, 90), (2, True, 90)],
)
async def test_fragmentation_and_reverse_delivery(audit_db, pieces, anomaly, score):
    await install(audit_db)
    for i in reversed(range(pieces)):
        extra = (
            {"volume_kind": "delta", "transfer_ref": "tr", "part_id": f"p{i}"}
            if pieces > 1
            else {}
        )
        await upload(audit_db, i, MIB // pieces, **extra)
        assert await cases(audit_db) == []
    await start(audit_db, anomaly=anomaly)
    (case,) = await cases(audit_db)
    assert case.risk_score == score
    assert case.baseline_state["unique_facts"] == pieces + 2
    assert set(case.baseline_state["scored_observation_ids"]) == set(case.observation_ids)
    assert "estimated_upload" not in case.risk_reasons
    if pieces > 1:
        proof = case.timeline[-1]["evidence"]["upload_window"]
        assert not proof["estimated"] and proof["reported_bytes"] == MIB
        assert len(proof["refs"]) == pieces
    if pieces == 8:
        async with audit_db() as db, db.begin():
            await (await db.connection()).run_sync(migrate)
        await audit_db.kw["bind"].dispose()
        await cross.assemble_cross_domain(audit_db)
        (rebuilt,) = await cases(audit_db)
        assert rebuilt.baseline_state == case.baseline_state
        assert rebuilt.publication_version == case.publication_version


@pytest.mark.asyncio
async def test_two_sided_proof_replay_and_retraction(audit_db):
    await install(audit_db)
    await start(audit_db, quantity=500)
    await send(audit_db, "read2", 12, task_id=TASK, quantity=500)
    meta = dict(transfer_ref="job-ref", volume_kind="delta", part_id="p0")
    await upload(audit_db, 0, MIB // 2, **meta)
    assert (await upload(audit_db, 0, MIB // 2, **meta))["duplicate"]
    await upload(audit_db, 1, MIB // 2, **dict(meta, volume_kind="retry"))
    await upload(audit_db, 2, MIB // 2, **dict(meta, volume_kind="snapshot", part_id=None))
    await upload(audit_db, 3, MIB // 2, **dict(meta, volume_kind="snapshot", part_id=None))
    assert await cases(audit_db) == []
    await upload(audit_db, 4, MIB // 2, **dict(meta, part_id="p4"))
    (case,) = await cases(audit_db)
    assert case.risk_score == 74 and case.baseline_state["unique_facts"] == 5
    assert "estimated_upload" not in case.risk_reasons
    query = select(m.CandidateDetection).where(current_candidate())
    async with audit_db() as db:
        both = [c.provenance["sequence_step_matches"] for c in await db.scalars(query)]
    assert len(both) == 2
    for i, field in ((1, "read_window"), (2, "upload_window")):
        assert both[0][i][field] == both[1][i][field]
        assert len(both[0][i][field]["refs"]) == 2
    assert not both[0][2]["upload_window"]["estimated"]
    await audit_db.kw["bind"].dispose()
    await upload(audit_db, 0, MIB // 2, version=2, result="denied", **meta)
    async with audit_db() as db:
        assert not await db.scalar(query)
    assert await cases(audit_db) == []
    archive = (await signed.history(audit_db, case.incident_id, "A"))[0]
    frozen = next(iter(archive["candidate_evidence"].values()))["ordered_steps"]
    assert frozen[2]["upload_window"] == both[0][2]["upload_window"]
    assert frozen[1]["read_window"] == both[0][1]["read_window"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "change",
    [
        dict(destination="other"),
        dict(task_id="other"),
        dict(device="B"),
        dict(instance="other"),
        dict(result="denied"),
        dict(destination_trust="unknown"),
        dict(upload_bytes=MIB // 2 - 1),
        dict(upload_bytes=0, object_count=MIB),
        dict(transfer_ref="elsewhere", volume_kind="delta", part_id="p"),
    ],
)
async def test_no_cross_scope_bytes(audit_db, change):
    await start(audit_db)
    await upload(audit_db, 0, MIB // 2)
    await upload(audit_db, 1, MIB // 2, **change)
    assert await cases(audit_db) == []


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "first,second,task,size,expected",
    [
        (1000, None, TASK, 2, []),
        (500, {}, TASK, 2, []),
        (500, {"read_object": "other"}, TASK, MIB, []),
        (500, {"task_id": "other"}, TASK, MIB, []),
        (500, {}, "other", MIB, []),
        (500, {"quantity": 499}, TASK, MIB, []),
        (500, {"result": "denied"}, TASK, MIB, []),
        (500, {}, TASK, MIB, [74]),
        (50000, None, "other", MIB, []),
    ],
)
async def test_read_equivalence(audit_db, first, second, task, size, expected):
    await install(audit_db)
    await start(audit_db, quantity=first)
    if second is not None:
        await send(audit_db, "read2", 12, **(dict(task_id=TASK, quantity=500) | second))
    await upload(audit_db, 0, size, task_id=task)
    assert [case.risk_score for case in await cases(audit_db)] == expected
    async with audit_db() as db:
        assert bool(
            await db.scalar(select(m.CandidateDetection).where(current_candidate()))
        ) == bool(expected)


@pytest.mark.asyncio
async def test_anomaly_retains_short_signals_but_cannot_join_wrong_task(audit_db):
    await start(audit_db, anomaly=True)
    await upload(audit_db, 0, MIB, task_id="other")
    (case,) = await cases(audit_db)
    assert case.risk_score < 90
    assert set(case.sequence_ids) == {"account-exfil-v1", "geo-sensitive-v1"}
    assert case.baseline_state["unique_facts"] == 2
    await upload(audit_db, 1, MIB // 2, volume_kind="delta", transfer_ref="tr", part_id="p1")
    await upload(audit_db, 2, MIB // 2, volume_kind="delta", transfer_ref="tr", part_id="p2")
    (repaired,) = await cases(audit_db)
    assert repaired.risk_score == 90 and repaired.baseline_state["unique_facts"] == 4
