"""多账号基线批量发布的查询预算、隔离、撤回与历史提示。"""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from sqlalchemy import event, func, select
from sqlalchemy.dialects.postgresql import dialect
from sqlalchemy.sql.dml import Delete

from app.db.models import AuditAccountBaseline as Baseline
from app.db.models import AuditBaselineNote as Note
from app.db.models import AuditSessionBaseline as Slice
from app.services import cross_domain_case as cross
from app.services import incident_publication as publication

pytestmark = pytest.mark.asyncio


def _login(tenant, account, index, fp, **attrs):
    return SimpleNamespace(
        source_ref=SimpleNamespace(source_product="account_audit"),
        source_tenant_id=tenant,
        action="login",
        observed_at=datetime(2026, 12, 1, tzinfo=UTC) + timedelta(seconds=index),
        normalized_attributes={
            "account_id": account,
            "session_id": f"s{index}",
            "location_fingerprint": fp,
            **attrs,
        },
    )


async def test_publish_64_accounts_bounded_roundtrips(audit_db):
    scopes = {("lab", f"account-{i}") for i in range(64)}
    rows = [_login(*key, 1, "location", trusted_device_fingerprint="device") for key in scopes]
    statements = []

    def record(conn, cursor, statement, parameters, context, executemany):
        statements.append(statement.split()[0])

    async with audit_db() as db, db.begin():
        await publication.reserve(db, "cross", scopes, expected={})
        conn = (await db.connection()).sync_connection
        event.listen(conn, "before_cursor_execute", record)
        try:
            await cross._write_baselines(
                db, rows, affected=scopes, sessions={(*key, "s1") for key in scopes}
            )
            await db.flush()
        finally:
            event.remove(conn, "before_cursor_execute", record)
        for model in (Baseline, Slice, Note):
            assert await db.scalar(select(func.count()).select_from(model)) == 128
        # 直接计数 SQL 驱动调用，避免按账号或指纹逐个查询、提交。
        assert len(statements) <= 8, len(statements)


async def test_withdrawal_promotes_33rd_without_reissuing_notes_or_crossing_accounts(audit_db):
    owner = ("lab", "shared")
    others = {("other", "shared"), ("lab", "another")}
    scopes = others | {owner}
    rows = [_login(*owner, i, f"fp-{i:02}") for i in range(33)]
    rows.extend(_login(*key, 32, "foreign") for key in others)
    recent = select(Baseline.fingerprint).where(
        Baseline.source_tenant_id == owner[0], Baseline.account_id == owner[1]
    )
    history = select(Note.note_id, Note.status, Note.created_at).where(
        Note.source_tenant_id == owner[0], Note.account_id == owner[1]
    )
    async with audit_db() as db, db.begin():
        await publication.reserve(db, "cross", scopes, expected={})
        await cross._write_baselines(db, rows, affected=scopes)
        initial = {f"fp-{i:02}" for i in range(1, 33)}
        assert set(await db.scalars(recent)) == initial
        notes = set(await db.execute(history))
        assert len(notes) == 33
        for _ in range(2):
            await cross._write_baselines(db, [], affected={owner}, sessions={(*owner, "s32")})
            assert set(await db.scalars(recent)) == initial - {"fp-32"} | {"fp-00"}
            after = set(await db.execute(history))
            assert notes <= after
            assert len(after) == 34
            assert sum(item.status == "first_seen_signal" for item in after) == 33
            await cross._write_baselines(
                db, [rows[32]], affected={owner}, sessions={(*owner, "s32")}
            )
            assert set(await db.scalars(recent)) == initial
            assert set(await db.execute(history)) == after
            notes = after
        foreign = select(Baseline.source_tenant_id, Baseline.account_id).where(
            Baseline.fingerprint == "foreign"
        )
        assert set(await db.execute(foreign)) == others


async def test_losing_established_fingerprint_is_not_a_first_sighting(audit_db):
    key = ("lab", "shared")
    rows = [_login(*key, i, "same") for i in (1, 2)]
    rows.extend(_login(*key, i, "ignored", audit_exception="fault") for i in (3, 4))
    async with audit_db() as db, db.begin():
        await publication.reserve(db, "cross", {key}, expected={})
        await cross._write_baselines(db, rows, affected={key})
        location = await db.scalar(select(Baseline).where(Baseline.kind == "location"))
        assert location.observation_count == 2 and location.established
        assert not (
            await db.scalar(select(Baseline).where(Baseline.kind == "exception"))
        ).established
        assert not (await db.scalars(select(Note))).all()
        await cross._write_baselines(db, [], affected={key}, sessions={(*key, "s2")})
        assert location.observation_count == 1 and not location.established
        assert location.first_seen == location.last_seen == rows[0].observed_at
        assert (await db.scalars(select(Note.status))).all() == ["baseline_unavailable"]


async def test_session_delete_splits_before_asyncpg_bind_limit():
    # 三元键一次展开会需要 33000 个参数。只编译 SQL，不发给数据库。
    binds = []

    class EmptyResult(list):
        def all(self):
            return self

    class Capture:
        async def execute(self, statement):
            if isinstance(statement, Delete):
                compiled = statement.compile(
                    dialect=dialect(), compile_kwargs={"render_postcompile": True}
                )
                binds.append(len(compiled.params))
            return EmptyResult()

        async def scalars(self, statement):
            return []

    key = ("lab", "shared")
    sessions = {(*key, f"s{i}") for i in range(11000)}
    await cross._write_baselines(Capture(), [], affected={key}, sessions=sessions)
    assert sum(binds) == 3 * len(sessions)
    assert max(binds) <= 12000
