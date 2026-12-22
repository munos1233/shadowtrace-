"""跨设备隔离、时间顺序、会话级重算与升级回放。"""

import importlib
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import func, select

from app.audit_export.contract import Record
from app.db import models as m
from app.detection.operators.event_sequence import find_ordered_sequence_matches
from app.detection.sequences.releases import ACCOUNT_EXFIL_SEQUENCE_V1 as PAIR
from app.detection.sequences.releases import IDENTITY_EXFIL_SEQUENCE_V1 as CHAIN
from app.ingestion import trusted_audit
from app.services import correlation_worker as worker
from app.services import cross_context
from app.services import cross_domain_case as cross
from app.services.sequence_shadow_follow import catch_up_sequence_shadow
from tests.unit import test_p1_3_sequence_shadow as sh
from tests.unit import test_p2_cross_domain as domain

shadow_db = sh.shadow_db
audit_db = domain.audit_db

START = datetime(2026, 12, 1, tzinfo=UTC)


def point(key, sec, step):
    return SimpleNamespace(
        observation_id=str(key),
        observed_at=START + timedelta(seconds=sec),
        action=step["action"],
        category=step["category"],
    )


def match(rule, rows, **kwargs):
    return find_ordered_sequence_matches(
        rows,
        [dict(s) for s in rule.sequence_steps],
        max_step_gap_seconds=rule.max_step_gap_seconds,
        **kwargs,
    )


@pytest.mark.parametrize("key", ["a", "z"])
def test_causality_and_span(key):
    login, upload = PAIR.sequence_steps
    a = point(key, 0, login)
    same = point("u", 0, upload)
    assert not match(PAIR, [same, a])
    assert not match(PAIR, [a, same])
    assert len(match(PAIR, [point("u", 0.001, upload), a, a])) == 1
    for hours, expected in [
        ([0, 23, 46, 69], 0),
        ([0, 12, 24, 36], 1),
        ([0, 24, 36, 48], 1),
        ([0, 24, 36, 48.001], 0),
        ([0, 25, 26, 27], 0),
    ]:
        rows = [
            point(i, t * 3600, step)
            for i, (t, step) in enumerate(zip(hours, CHAIN.sequence_steps, strict=True))
        ]
        assert len(match(CHAIN, rows[::-1])) == expected


def test_starts_and_late_middle_are_not_truncated():
    login, upload = PAIR.sequence_steps
    rows = [point(f"l{i}", i, login) for i in range(1024)]
    pending = []
    assert not match(PAIR, rows, remaining=pending)
    assert len(pending) <= 32
    assert match(PAIR, [*rows, point("only-last", 86400 + 1023, upload)])[0][0] == rows[-1]
    assert match(PAIR, [*rows, point("only-first", 1, upload)])[0][0] == rows[0]
    pairs = match(PAIR, rows + [point(f"u{i}", 3000 + i, upload) for i in range(1024)])
    assert len(pairs) == 1024
    assert len({row.observation_id for pair in pairs for row in pair}) == 2048
    a, b, c, d = CHAIN.sequence_steps
    rows = [
        point("l", 0, a),
        *[point(i, 1 + i, b) for i in range(2000)],
        point("new", 86000, b),
        point("r", 90000, c),
        point("u", 90001, d),
    ]
    assert match(CHAIN, rows)[0][1].observation_id == "new"


@pytest.mark.asyncio
async def test_shadow_many_disjoint_pairs_across_pages(shadow_db):
    async with shadow_db() as db, db.begin():
        db.add(sh._package("paged", [sh._rule(PAIR, max_scan=17)]))
        for i in range(160):
            db.add(sh._observation(f"s{i}", i, PAIR.sequence_steps[int(i >= 80)], user="a"))
    for expected in (80, 0):
        result = await catch_up_sequence_shadow(shadow_db, now=START + timedelta(days=1))
        assert result["candidates"] == expected


async def send(
    factory,
    key,
    action,
    *,
    device="A",
    session="session",
    ts=0,
    version=1,
    issuer="main",
    realm=None,
    **attrs,
):
    login = action == "anomalous_login"
    defaults = (
        dict(new_device=True)
        if login
        else dict(destination="archive", upload_bytes=512, destination_trust="new")
    )
    record = Record(
        tenant_id="lab",
        account="alice",
        session_id=session,
        device=device,
        product="account_audit" if login else "upload_audit",
        object_id=key,
        occurred_at=START + timedelta(seconds=ts),
        version=version,
        action=action,
        result="success",
        **(defaults | attrs),
    )
    auth = SimpleNamespace(audit_realm=realm)
    with (
        patch.object(trusted_audit, "authenticate", AsyncMock(return_value=(issuer, auth, record))),
        patch.object(trusted_audit, "_authority", return_value=auth),
        patch.object(trusted_audit, "_allow"),
        patch.object(trusted_audit, "wake_worker"),
    ):
        return await trusted_audit.ingest(None, factory)


async def visible(db, *devices):
    case = m.CrossDomainIncident
    return {
        r.incident_id: (r.publication_version, r.observation_ids, r.candidate_ids)
        for r in await db.scalars(
            select(case).where(
                cross_context.readable(case.observation_ids, "lab", frozenset(devices))
            )
        )
    }


async def drain(factory):
    for _ in range(12):
        if not await worker.drain_once(factory):
            break
    async with factory() as db:
        assert not await db.scalar(
            select(m.CorrelationEntry).where(m.CorrelationEntry.ready_at.is_not(None))
        )


@pytest.mark.asyncio
async def test_signed_sessions_scoped_retraction_and_restart(audit_db, monkeypatch):
    for device, session in (("A", "s1"), ("B", "s1"), ("A", "s2")):
        for i, action in enumerate(("anomalous_login", "egress")):
            await send(
                audit_db, device + session + str(i), action, device=device, session=session, ts=i
            )
    await drain(audit_db)
    async with audit_db() as db:
        a, b = await visible(db, "A"), await visible(db, "B")
        assert len(a) == 2 and len(b) == 1 and not a.keys() & b.keys()
        assert await visible(db, "A", "B") == a | b
        assert not await visible(db)
    await audit_db.kw["bind"].dispose()
    seen = []
    original = cross._matches

    def observe(inputs):
        seen.extend(item.normalized_attributes.get("session_id") for item in inputs)
        return original(inputs)

    with monkeypatch.context() as mp:
        mp.setattr(cross, "_matches", observe)
        await send(
            audit_db, "Bs11", "egress", device="B", session="s1", ts=1, version=2, withdrawn=True
        )
        await drain(audit_db)
    assert set(seen) == {"s1"}
    async with audit_db() as db:
        assert not await visible(db, "B")
        assert await visible(db, "A") == a
        assert await db.scalar(select(func.count()).select_from(m.CandidateDetection)) == 2
        assert await db.scalar(select(func.count()).select_from(m.IncidentRevision)) == 1
        value = await db.scalar(
            select(m.AuditAccountBaseline.observation_count).where(
                m.AuditAccountBaseline.kind == "destination"
            )
        )
        assert value == 2
    await cross.assemble_cross_domain(audit_db)
    async with audit_db() as db:
        assert await visible(db, "A", "B") == a


@pytest.mark.asyncio
async def test_instance_realm_time_and_correction(audit_db):
    await send(audit_db, "l", "anomalous_login", session_instance="g1", realm="east")
    await send(audit_db, "u", "egress", ts=1, session_instance="g2", realm="east")
    await drain(audit_db)
    async with audit_db() as db:
        assert not await visible(db, "A")
    for version, realm, ts, expected in ((2, "west", 1, 0), (3, "east", 0, 0), (4, "east", 1, 1)):
        result = await send(
            audit_db, "u", "egress", version=version, ts=ts, realm=realm, session_instance="g1"
        )
        assert not result["duplicate"]
        await drain(audit_db)
        async with audit_db() as db:
            assert len(await visible(db, "A")) == expected
    for i, action in enumerate(("anomalous_login", "egress")):
        await send(
            audit_db, "other" + str(i), action, ts=7200 + i, session_instance="g2", realm="east"
        )
    await drain(audit_db)
    async with audit_db() as db:
        assert len(await visible(db, "A")) == 2


@pytest.mark.asyncio
async def test_legacy_mixed_publication_upgrade(audit_db):
    for device in ("A", "B"):
        for i, action in enumerate(("anomalous_login", "egress")):
            await send(audit_db, device + str(i), action, ts=i, device=device)
    await drain(audit_db)
    # 模拟升级前混合主证据和过时案件键。迁移只调度已存观察，不能触发真实处置。
    async with audit_db() as db, db.begin():
        first, second = list(await db.scalars(select(m.CrossDomainIncident)))
        first.incident_id = "cdinc-historical"
        first.identity_key = "0" * 64
        first.publication_version = 7
        first.observation_ids = [*first.observation_ids, *second.observation_ids]
        first.candidate_ids = [*first.candidate_ids, *second.candidate_ids]
        first.timeline = [*first.timeline, *second.timeline]
        await db.delete(second)

    def upgrade(conn):
        version = importlib.import_module("migrations.versions.0064_cross_session")
        with Operations.context(MigrationContext.configure(conn)):
            version.downgrade()
            version.upgrade()

    engine = audit_db.kw["bind"]
    async with engine.begin() as conn:
        await conn.run_sync(upgrade)
    await engine.dispose()
    await drain(audit_db)
    async with audit_db() as db:
        children = await visible(db, "A", "B")
        assert len(children) == 2 and "cdinc-historical" not in children
        old = (await db.scalars(select(m.IncidentRevision))).one()
        assert old.incident_id == "cdinc-historical" and old.revision == 7
        assert len(old.snapshot["observation_ids"]) == 4
        assert not await db.scalar(select(m.Action))
    assert (await send(audit_db, "A0", "anomalous_login"))["duplicate"]
    await cross.assemble_cross_domain(audit_db)
    async with audit_db() as db:
        assert await visible(db, "A", "B") == children


@pytest.mark.asyncio
async def test_legacy_session_idle_gap_and_trust_domain(audit_db):
    # 无实例号的旧客户端隔多日复用会话。不同服务只有显式共用账号域才互认。
    for cycle in (0, 5):
        for i, action in enumerate(("anomalous_login", "egress")):
            await send(audit_db, f"{cycle}-{i}", action, ts=cycle * 86400 + i)
    await send(audit_db, "other-login", "anomalous_login", session="foreign", issuer="identity")
    await send(audit_db, "other-send", "egress", session="foreign", issuer="export", ts=1)
    await drain(audit_db)
    async with audit_db() as db:
        rows = await visible(db, "A")
        assert len(rows) == 2 and all(len(r[1]) == 2 for r in rows.values())
    for i, action in enumerate(("anomalous_login", "egress")):
        await send(
            audit_db,
            f"shared-{i}",
            action,
            session="shared",
            ts=i,
            issuer=("identity", "export")[i],
            realm="employees",
        )
    await drain(audit_db)
    async with audit_db() as db:
        assert len(await visible(db, "A")) == 3


@pytest.mark.asyncio
async def test_late_window_survives_other_user_watermark(shadow_db):
    login, upload = PAIR.sequence_steps
    async with shadow_db() as db, db.begin():
        db.add(sh._package("late-scope", [sh._rule(PAIR)]))
        db.add(sh._observation("current", 5 * 86400, login, user="bob"))
        db.add(sh._observation("late-start", 1, login, user="alice"))
    now = START + timedelta(days=7)
    assert not (await catch_up_sequence_shadow(shadow_db, now=now))["candidates"]
    async with shadow_db() as db, db.begin():
        db.add(sh._observation("late-end", 2, upload, user="alice", ingested_at=now))
    assert (await catch_up_sequence_shadow(shadow_db, now=now))["candidates"] == 1
    async with shadow_db() as db, db.begin():
        db.add(
            sh._observation(
                "duplicate", 3, upload, user="alice", ingested_at=now + timedelta(seconds=1)
            )
        )
    assert not (await catch_up_sequence_shadow(shadow_db, now=now + timedelta(seconds=3)))[
        "candidates"
    ]


def test_read_metrics_cannot_supply_transfer_evidence():
    from app.ingestion.audit_sources import project_audit_source

    _, product, fields = domain._upload(1)
    fields.pop("upload_bytes")
    fields["read_count"] = 8
    assert "action" not in project_audit_source(product, fields)
    assert project_audit_source(product, {**fields, "upload_bytes": 16})["action"] == "egress"
    assert project_audit_source(product, {**fields, "object_count": 1})["action"] == "egress_review"
    _, product, signed = domain._upload(1)
    signed.pop("upload_bytes")
    signed["audit_issuer"] = "test"
    report = project_audit_source(product, signed, verified=True)
    assert report["action"] == "egress_review" and report["review_reason"] == "quantity_unknown"
