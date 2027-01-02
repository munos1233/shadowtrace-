"""签发审计、增量队列、影子候选、历史重建、设备授权和证据版本联合回放。"""

from datetime import timedelta
from itertools import product
from random import Random
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy import delete, func, select, update

from app.api.v1 import incidents
from app.audit_export.contract import Record
from app.db import models as m
from app.detection.operators.event_sequence import selected_sequences
from app.detection.sequences.releases import SENSITIVE_UPLOAD_SEQUENCE_V1, SEQUENCES
from app.detection.sequences.risk import score_chain
from app.ingestion import trusted_audit
from app.services import case_risk
from app.services import cross_domain_case as cross
from app.services.incident_publication import current_candidate
from app.services.sequence_shadow_follow import catch_up_sequence_shadow
from tests.unit import test_cross_session_regression as sessions
from tests.unit import test_p1_3_sequence_shadow as shadow

audit_db = sessions.audit_db
START = sessions.START
SEQ = SENSITIVE_UPLOAD_SEQUENCE_V1


@pytest.mark.parametrize("rule", SEQUENCES.values(), ids=lambda r: r.sequence_id)
def test_selector_against_exhaustive_paths(rule):
    # 小规模穷举做裁判。线上不能枚举所有组合。覆盖同刻、跨日、重复和基线翻转。
    rng = Random(710)
    for _ in range(32):
        groups = []
        for level, step in enumerate(rule.sequence_steps):
            choices = []
            for n in range(4):
                t = rng.choice([0, 1, 5, 86400, 86401, 172801, rng.randrange(200000)])
                concrete = {**step, "action": rng.choice(step["action"].split("|"))}
                row = sessions.point(f"{level}-{n}", t, concrete)
                row.normalized_attributes = dict(
                    quantity=rng.choice([1, 500, 1000, 90000]),
                    object_class=rng.choice(["sensitive", "restricted"]),
                    result="success",
                    destination_trust=rng.choice(["new", "trusted"]),
                    upload_bytes=rng.choice([2, 100_000_000]),
                )
                choices.append(row)
            groups.append(choices)
        ordered = [
            chain
            for chain in product(*groups)
            if all(
                0 < (b.observed_at - a.observed_at).total_seconds() <= rule.max_step_gap_seconds
                for a, b in zip(chain, chain[1:], strict=False)
            )
            and (chain[-1].observed_at - chain[0].observed_at).total_seconds()
            <= rule.max_window_seconds
        ]
        rows = sum(groups, [])
        selected = list(selected_sequences(rows, rule))
        assert selected == list(selected_sequences([*reversed(rows), *rows], rule))
        assert all(
            tuple(path) in ordered and tuple(trigger) in ordered for path, trigger in selected
        )
        for prior in ([], [100, 100, 100], [900, 900, 900]):

            def score(chain, prior=prior):
                return score_chain(chain, rule, trusted=True, prior=prior)[0]

            assert max((score(c) for c in ordered), default=0) == max(
                (score(path) for path, _ in selected), default=0
            )


def test_strong_read_after_large_upload_cannot_supply_its_score():
    rows = []
    for key, index, sec, attrs in [
        ("login", 0, 0, {}),
        ("light", 1, 1, dict(quantity=1, object_class="sensitive")),
        ("early", 2, 2, dict(upload_bytes=100_000_000, destination_trust="new")),
        ("heavy", 1, 3, dict(quantity=50000, object_class="restricted")),
        ("late", 2, 4, dict(upload_bytes=2, destination_trust="new")),
    ]:
        row = sessions.point(key, sec, SEQ.sequence_steps[index])
        row.normalized_attributes = dict(attrs, result="success")
        rows.append(row)
    matches = []
    for rule in (SEQ, SEQUENCES["account-exfil-v1"], SEQUENCES["geo-sensitive-v1"]):
        for path, _ in selected_sequences(rows, rule):
            matches.append(dict(release=rule, observations=path, partition=("trusted",)))
    score, _, reasons, baseline = case_risk.project(matches)
    assert score == 83 and "large_upload" not in reasons
    assert baseline["scored_observation_ids"] == ["login", "heavy", "late"]


async def send(
    factory,
    key,
    second,
    *,
    version=1,
    instance="present",
    device="A",
    withdrawn=False,
    result="success",
    issuer="main",
    attest=False,
    **overrides,
):
    if key.startswith("r"):
        fields = dict(
            product="business_audit",
            action="sensitive_access",
            read_object="o",
            quantity=50000,
            object_class="restricted",
        )
    elif key.startswith("u"):
        fields = dict(
            product="upload_audit",
            action="egress",
            destination="new",
            upload_bytes=100_000_000,
            destination_trust="new",
        )
    else:
        fields = dict(
            product="account_audit", action="anomalous_login", new_device=True, baseline_samples=52
        )
    record = Record(
        tenant_id="lab",
        account="alice",
        session_id="same",
        session_instance=instance,
        device=device,
        version=version,
        object_id=key,
        occurred_at=START + timedelta(seconds=second),
        result=result,
        withdrawn=withdrawn,
        **(fields | overrides),
    )
    auth = SimpleNamespace(audit_realm=None, attest_authorization_use=attest)
    with (
        patch.object(trusted_audit, "authenticate", AsyncMock(return_value=(issuer, auth, record))),
        patch.object(trusted_audit, "_authority", return_value=auth),
        patch.object(trusted_audit, "_allow"),
        patch.object(trusted_audit, "wake_worker"),
    ):
        return await trusted_audit.ingest(None, factory)


async def state(factory, expected):
    async with factory() as db:
        case = (await db.scalars(select(m.CrossDomainIncident))).one()
        assert case.risk_score == expected
        rows = list(await db.scalars(select(m.CandidateDetection).where(current_candidate())))
        assert len(rows) == 6
        for rule in case.sequence_ids:
            both = [r.provenance for r in rows if r.rule_id == rule]
            assert len(both) == 2
            assert both[0]["ordered_observation_ids"] == both[1]["ordered_observation_ids"]
            a, b = [p["sequence_step_matches"][0] for p in both]
            assert a["execution_policy"] == b["execution_policy"]
            assert a["execution_policy"]["selection"] == "task-risk-frontier-v2"
            assert a["trigger_refs"] == b["trigger_refs"]
            if rule == SEQ.sequence_id:
                assert (
                    both[0]["ordered_observation_ids"]
                    == case.baseline_state["scored_observation_ids"]
                )
        return case


async def history(factory, incident, device):
    policy = SimpleNamespace(
        tenant_id="lab", grants_for=lambda _: SimpleNamespace(read=frozenset([device]))
    )
    with patch.object(incidents, "probe_access_policy", return_value=policy):
        return (
            await incidents.get_incident_revisions(
                incident,
                SimpleNamespace(
                    tenant_id="lab",
                    subject="reader",
                    roles=["analyst"],
                    device_ids=frozenset([device]),
                ),
                factory,
            )
        )["history"]


@pytest.mark.asyncio
@pytest.mark.parametrize("order", ["weaker_first", "stronger_first", "reverse"])
async def test_order_restart_correction_and_archive(audit_db, order):
    async with audit_db() as db, db.begin():
        db.add(
            shadow._package(
                "signed",
                [
                    shadow._rule(rule, scope="signed-audit/issuer/main", max_scan=2)
                    for rule in SEQUENCES.values()
                ],
            )
        )
    strong = [("r-big", 3, {}), ("u-big", 5, {})]
    weak = [
        ("r-small", 1, dict(quantity=1, object_class="sensitive")),
        ("u-small", 4, dict(upload_bytes=2)),
    ]
    login = [("login", 0, {})]
    batches = {
        "weaker_first": [login + weak, strong],
        "stronger_first": [login + strong, weak],
        "reverse": [(login + weak + strong)[::-1]],
    }
    for n, batch in enumerate(batches[order]):
        for key, ts, attrs in batch:
            await send(audit_db, key, ts, **attrs)
            assert (await send(audit_db, key, ts, **attrs))["duplicate"]
        if n and order == "weaker_first":
            # 模拟较早提交水位的迟到事务。持久队列仍须触发重新选证。
            async with audit_db() as db, db.begin():
                await db.execute(
                    update(m.SequenceShadowCursor).values(
                        consumed_ingested_at=START + timedelta(days=300)
                    )
                )
        await sessions.drain(audit_db)
        before = await state(audit_db, 68 if n == 0 and order == "weaker_first" else 90)
    assert before.risk_level == "critical" and before.baseline_state["unique_facts"] == 3
    assert len(before.observation_ids) == 5
    async with audit_db() as db, db.begin():
        await db.execute(delete(m.SequenceShadowCursor))
        await db.execute(
            delete(m.CandidateDetection).where(m.CandidateDetection.package_id == "signed")
        )
    await audit_db.kw["bind"].dispose()
    assert (await catch_up_sequence_shadow(audit_db))["candidates"] == 3
    await cross.assemble_cross_domain(audit_db)
    after = await state(audit_db, 90)
    assert (
        before.candidate_ids == after.candidate_ids
        and before.publication_version == after.publication_version
    )
    assert before.baseline_state == after.baseline_state
    await send(audit_db, "u-big", 5, version=2, withdrawn=True)
    await sessions.drain(audit_db)
    changed = await state(audit_db, 83)
    assert (
        "large_upload" not in changed.risk_reasons
        and changed.publication_version > before.publication_version
    )
    assert await history(audit_db, before.incident_id, "B") == []
    archived = (await history(audit_db, before.incident_id, "A"))[0]
    assert archived["risk_score"] == 90 and archived["unavailable_candidate_ids"] == []
    assert set(archived["candidate_evidence"]) == set(before.candidate_ids)
    proof = next(
        p for p in archived["candidate_evidence"].values() if p["rule_id"] == SEQ.sequence_id
    )
    assert [r["observation_id"] for r in proof["ordered_steps"]] == before.baseline_state[
        "scored_observation_ids"
    ]
    assert [r["source_revision"] for r in proof["ordered_steps"]] == [1, 1, 1]
    assert [r["observation_id"] for r in proof["trigger_refs"]][1:] != before.baseline_state[
        "scored_observation_ids"
    ][1:]
    async with audit_db() as db:
        assert not await db.scalar(
            select(m.CandidateDetection).where(
                m.CandidateDetection.candidate_detection_id.in_(
                    set(before.candidate_ids) - set(changed.candidate_ids)
                )
            )
        )
        assert not await db.scalar(select(func.count()).select_from(m.Action))
    await send(audit_db, "u-big", 5, version=3)
    await sessions.drain(audit_db)
    restored = await state(audit_db, 90)
    assert restored.candidate_ids != before.candidate_ids
    await cross.assemble_cross_domain(audit_db)
    assert archived in await history(audit_db, before.incident_id, "A")


@pytest.mark.asyncio
async def test_same_session_history_filters_and_late_revocation(audit_db):
    await send(audit_db, "login", 0)
    await send(audit_db, "read", 3)
    await send(audit_db, "upload", 5)
    await sessions.drain(audit_db)
    for n, extra in enumerate(
        [
            {},
            dict(instance=None),
            dict(device="B"),
            dict(issuer="other"),
            dict(result="denied"),
            dict(exception="authorized_backup"),
        ]
    ):
        await send(
            audit_db,
            f"r-other{n}",
            -60 - n,
            quantity=10,
            **({"instance": "other" if n else "present"} | extra),
        )
    for n in range(3):
        await send(audit_db, f"r-hist{n}", -90 - n, quantity=12, instance=f"other{n}")
    await sessions.drain(audit_db)

    async def check(samples, score):
        async with audit_db() as db:
            case = (await db.scalars(select(m.CrossDomainIncident))).one()
            assert case.baseline_state["read_samples"] == samples and case.risk_score == score

    await check(3, 97)
    await send(audit_db, "r-hist1", -91, version=2, instance="other1", withdrawn=True)
    await sessions.drain(audit_db)
    await check(2, 90)
    await cross.assemble_cross_domain(audit_db)
    await check(2, 90)


@pytest.mark.asyncio
async def test_policy_upgrade_rebuilds_idle_cases(audit_db):
    from importlib import import_module

    from alembic.migration import MigrationContext
    from alembic.operations import Operations

    async with audit_db() as db, db.begin():
        db.add(
            shadow._package(
                "signed",
                [
                    shadow._rule(rule, scope="signed-audit/issuer/main")
                    for rule in SEQUENCES.values()
                ],
            )
        )
    await send(audit_db, "login", 0)
    await send(audit_db, "r-light", 1, quantity=1, object_class="sensitive")
    await send(audit_db, "u-light", 3, upload_bytes=2)
    await sessions.drain(audit_db)
    old = await state(audit_db, 68)
    await send(audit_db, "r-large", 2)
    await send(audit_db, "u-large", 4)
    # 模拟旧程序水位已推进，没有待办。迁移本身不能发起处置。
    async with audit_db() as db, db.begin():
        await db.execute(delete(m.CorrelationEntry))
        await db.execute(
            update(m.SequenceShadowCursor).values(consumed_ingested_at=START + timedelta(days=300))
        )

    def migrate(conn):
        module = import_module("migrations.versions.0070_ordered_evidence")
        with Operations.context(MigrationContext.configure(conn)):
            module.upgrade()
            module.upgrade()

    async with audit_db.kw["bind"].begin() as conn:
        await conn.run_sync(migrate)
    async with audit_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.CorrelationEntry)) == 1
        assert not await db.scalar(
            select(m.SequenceShadowCursor).where(
                m.SequenceShadowCursor.consumed_ingested_at.is_not(None)
            )
        )
    await sessions.drain(audit_db)
    fresh = await state(audit_db, 90)
    assert (
        old.incident_id == fresh.incident_id
        and fresh.publication_version == old.publication_version + 1
    )
    retired = (await history(audit_db, fresh.incident_id, "A"))[0]
    assert retired["risk_score"] == 68 and set(retired["candidate_evidence"]) == set(
        old.candidate_ids
    )
    async with audit_db() as db:
        assert not await db.scalar(select(m.Action))
        assert not await db.scalar(select(m.DispositionOutbox))


@pytest.mark.asyncio
async def test_earlier_new_destination_does_not_displace_valid_untrusted_chain(audit_db):
    await send(audit_db, "login", 0)
    await send(audit_db, "r-read", 2)
    await send(audit_db, "u-large", 3, destination_trust="untrusted")
    await sessions.drain(audit_db)
    async with audit_db() as db:
        case = (await db.scalars(select(m.CrossDomainIncident))).one()
        assert case.risk_score == 92
        assert "untrusted_destination" in case.risk_reasons
        original = case.baseline_state["scored_observation_ids"]
    await send(audit_db, "u-light", 1, upload_bytes=2)
    await sessions.drain(audit_db)
    async with audit_db() as db:
        case = (await db.scalars(select(m.CrossDomainIncident))).one()
        assert case.risk_score == 92
        assert "untrusted_destination" in case.risk_reasons
        assert case.baseline_state["scored_observation_ids"] == original
        assert "new_destination" not in case.risk_reasons
        assert SEQ.sequence_id not in case.sequence_ids


@pytest.mark.asyncio
async def test_future_signed_step_not_published_by_neighbour_or_rebuild(audit_db):
    from datetime import UTC, datetime

    async with audit_db() as db, db.begin():
        db.add(shadow._package("signed", [shadow._rule(SEQ, scope="signed-audit/issuer/main")]))
    now = (datetime.now(UTC) - START).total_seconds()
    await send(audit_db, "login", now - 10)
    await send(audit_db, "r-early", now - 5)
    await send(audit_db, "u-future", now + 50)
    await sessions.worker.drain_once(audit_db)
    await cross.assemble_cross_domain(audit_db)
    async with audit_db() as db:
        case = (await db.scalars(select(m.CrossDomainIncident))).one()
        assert case.risk_score == 59 and case.sequence_ids == ["geo-sensitive-v1"]
        assert not await db.scalar(
            select(m.CandidateDetection).where(m.CandidateDetection.rule_id == SEQ.sequence_id)
        )
        assert await db.scalar(
            select(m.CorrelationEntry).where(m.CorrelationEntry.ready_at > func.now())
        )


@pytest.mark.asyncio
async def test_shared_rule_cursor_package_handoff_and_late_revision(audit_db):
    from app.services.sequence_shadow_follow import advance_shadow

    rule = shadow._rule(shadow.GEO)
    async with audit_db() as db, db.begin():
        for name in ("A", "B"):
            db.add(shadow._package(name, [rule]))
        login, read = shadow.GEO.sequence_steps
        db.add(shadow._observation("first", 0, login, user="a"))
        db.add(shadow._observation("read", 1, read, user="a"))

    async def run(expected, pending):
        async with audit_db() as db, db.begin():
            result = await advance_shadow(db, audit_db, START + timedelta(days=1), pending)
            assert result["candidates"] == expected and result["errors"] == 0
            return (await db.scalars(select(m.CandidateDetection))).one()

    first = await run(1, ("first", "read"))
    assert first.package_id == "A"
    async with audit_db() as db, db.begin():
        await db.execute(
            update(m.DetectionRulePackage)
            .where(m.DetectionRulePackage.package_id == "A")
            .values(runtime_state="disabled")
        )
    replay = await run(0, ("first", "read"))
    assert replay.candidate_detection_id == first.candidate_detection_id
    async with audit_db() as db, db.begin():
        bigger = shadow._observation("large", 2, read, user="a")
        bigger.normalized_attributes = {"quantity": 50000, "object_class": "restricted"}
        db.add(bigger)
    latest = await run(1, ("large",))
    assert latest.package_id == "B" and latest.provenance["ordered_observation_ids"] == [
        "first",
        "large",
    ]
    assert (
        latest.provenance["sequence_step_matches"][0]["trigger_refs"][-1]["observation_id"]
        == "read"
    )
    async with audit_db() as db, db.begin():
        changed = shadow._observation("changed", 3, read, user="a")
        changed.normalized_attributes = {"withdrawn": True}
        changed.supersedes_observation_id = "read"
        db.add(changed)
    after = await run(0, ("changed",))
    assert after.candidate_detection_id == latest.candidate_detection_id
    assert (
        after.provenance["sequence_step_matches"][0]["trigger_refs"][-1]["observation_id"]
        == "large"
    )
