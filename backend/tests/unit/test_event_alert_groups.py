"""Alert board API and PostgreSQL integration (only an explicit disposable test port)."""

import os
from datetime import UTC, datetime, timedelta
from importlib import import_module
from types import SimpleNamespace

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1 import events, probe_scope
from app.core import auth, probe_access
from app.db.models import SecurityEvent, SourceConnector, SourceEventLink, SourceObject
from app.services import event_alert_groups as board

GROUPS = "/api/v1/events/alert-groups"


@pytest.fixture
def api(monkeypatch):
    policy = probe_access.ProbeAccessPolicy(
        tenant_id="org",
        devices=["a", "b"],
        subjects={"reader": {"read": ["a"]}, "other": {"read": ["b"]}, "none": {}},
    )
    principal = auth.Principal(subject="reader", tenant_id="org", roles=["analyst"])
    monkeypatch.setattr(probe_access, "probe_access_policy", lambda: policy)
    monkeypatch.setattr(probe_scope, "probe_access_policy", lambda: policy)

    async def get_reader():
        return principal

    monkeypatch.setattr(probe_scope, "get_principal", lambda request: get_reader())
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    app.include_router(events.router, prefix="/api/v1")
    app.dependency_overrides[auth.get_principal] = get_reader
    app.dependency_overrides[events.get_event_service] = lambda: None
    return app, principal


async def test_board_guard_and_validation_without_db(api):
    app, principal = api
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        for suffix in (
            "?page_size=101",
            "?category=bad",
            "?page=0",
            "/invalid/members",
            "?start_time=2026-05-01T00:00:00Z&end_time=2025-01-01T00:00:00Z",
        ):
            assert (await client.get(GROUPS + suffix)).status_code == 422
        principal.tenant_id = "another"
        assert (await client.get(GROUPS)).status_code == 403
        assert (await client.get(GROUPS + "/a.1." + "0" * 64 + "/members")).status_code == 403
        principal.tenant_id = "org"
        principal.subject = "none"
        assert events._board_scope(principal) == ("org", frozenset())


def _row(event_id, *, device="a", tenant="org", seconds=0, severity="high", **fields):
    time = datetime(2026, 1, 1, tzinfo=UTC) + timedelta(seconds=seconds)
    return SecurityEvent(
        event_id=event_id,
        event_type="A1_PROCESS",
        title="原始 " + event_id,
        creation_source_ref={
            "connector_id": device,
            "source_product": "ohos_probe",
            "source_tenant_id": tenant,
        },
        raw_alert_snapshot={
            "normalized": {
                "source_event_name": "EXEC",
                "process_name": "app",
                "cmdline": "private",
                "agg_key": "private",
                **fields,
            }
        },
        severity=severity,
        occurred_at=time,
        created_at=time,
    )


def _check_index(connection):
    migration = import_module("migrations.versions.0047_event_board_scope_time")
    with Operations.context(MigrationContext.configure(connection)):
        migration.upgrade()
        # The tiny test table would normally prefer a sequential scan. Check that
        # the real scope expression and time range can both become Index Cond.
        connection.exec_driver_sql("SET LOCAL enable_seqscan = off")
        stmt = select(SecurityEvent.event_id).where(
            probe_access.event_scope_filter("org", frozenset({"a"})),
            func.coalesce(SecurityEvent.occurred_at, SecurityEvent.created_at)
            >= datetime(2026, 1, 1, tzinfo=UTC),
        )
        sql = str(stmt.compile(connection, compile_kwargs={"literal_binds": True}))
        plan = "\n".join(connection.exec_driver_sql("EXPLAIN " + sql).scalars())
        assert migration.INDEX_NAME in plan
        index_cond = next(line for line in plan.splitlines() if "Index Cond:" in line)
        assert all(term in index_cond for term in ("source_tenant_id", "connector_id", "COALESCE"))
        connection.exec_driver_sql("SET LOCAL enable_seqscan = on")
        migration.downgrade()
        migration.upgrade()


@pytest.mark.skipif(not os.getenv("ALERT_GROUP_TEST_PORT"), reason="needs disposable pg16 port")
async def test_group_and_drilldown_postgres(api):
    app, principal = api
    port = int(os.environ["ALERT_GROUP_TEST_PORT"])
    engine = create_async_engine(
        f"postgresql+asyncpg://postgres:board_test_only@127.0.0.1:{port}/board_test"
    )
    try:
        async with engine.connect() as connection:
            tx = await connection.begin()
            # No shared settings or external services. Roll back all DDL.
            await connection.run_sync(lambda c: SourceConnector.__table__.create(c))
            await connection.run_sync(lambda c: SecurityEvent.__table__.create(c))
            await connection.run_sync(lambda c: SourceObject.__table__.create(c))
            await connection.run_sync(lambda c: SourceEventLink.__table__.create(c))
            await connection.run_sync(_check_index)
            factory = async_sessionmaker(connection)
            app.dependency_overrides[events.get_event_service] = lambda: SimpleNamespace(
                session_factory=factory
            )
            async with factory.begin() as db:
                legacy = _row("legacy", severity="low")
                legacy.raw_alert_snapshot = legacy.occurred_at = None
                db.add_all(
                    [
                        _row("first", window_agg_count=8, pid=101),
                        _row("latest", seconds=599, severity="critical", pid=123),
                        _row("next", seconds=600),
                        _row("different", process_name="other"),
                        _row("ioc", severity="low", ioc_matched=True, ioc_rule_id="ioc-1"),
                        _row("chain", severity="low", chain_rule_id="chain-1"),
                        _row("other-device", device="b"),
                        _row("other-tenant", tenant="xyz"),
                        _row("plain", severity="low", window_agg_count="invalid"),
                        _row("receipt", audit_only=True, ioc_matched=True),
                        legacy,
                    ]
                )
                db.add(SourceConnector(
                    connector_id="a", source_product="ohos_edr_probe", display_name="a",
                ))
                db.add(SourceObject(
                    source_record_id="fork-row",
                    source_product="ohos_edr_probe",
                    source_tenant_id="org",
                    connector_id="a",
                    source_kind="alert",
                    source_object_id="fork-obj",
                    normalized={
                        "source_event_name": "PROC_FORK",
                        "event_type": "A1_PROCESS",
                        "probe_severity": "low",
                        "process_name": "init",
                        "window_agg_count": 2,
                    },
                    source_updated_at=datetime(2026, 1, 1, tzinfo=UTC),
                ))
                db.add(SourceObject(
                    source_record_id="linked-row",
                    source_product="ohos_edr_probe",
                    source_tenant_id="org",
                    connector_id="a",
                    source_kind="alert",
                    source_object_id="linked-obj",
                    normalized={"source_event_name": "PROC_EXEC", "event_type": "A1_PROCESS", "probe_severity": "high"},
                    source_updated_at=datetime(2026, 1, 1, tzinfo=UTC),
                ))
                await db.flush()
                db.add(SourceEventLink(source_record_id="linked-row", event_id="plain", role="primary"))
            async with AsyncClient(
                transport=ASGITransport(app=app), base_url="http://test"
            ) as client:
                response = await client.get(GROUPS)
                assert response.status_code == 200 and "private" not in response.text
                groups = response.json()
                assert groups["total"] == 5
                assert {g["device_id"] for g in groups["items"]} == {"a"}
                group = groups["items"][1]
                assert group["severity"] == "critical" and group["event_count"] == 2
                assert group["occurrence_count"] == 9
                assert group["first_seen"] == "2026-01-01T00:00:00Z"
                assert group["last_seen"] == "2026-01-01T00:09:59Z"
                page = (await client.get(GROUPS + "?page=2&page_size=1")).json()
                assert page["total"] == 5 and page["items"] == [group]
                assert (await client.get(GROUPS + "?page=999")).json()["total"] == 5
                members = f"{GROUPS}/{group['group_id']}/members"
                detail = (await client.get(members + "?page_size=1&page=2")).json()
                assert detail["total"] == 2 and detail["items"][0]["event_id"] == "first"
                filtered = "?status=new&severity=critical&event_type=A1_PROCESS"
                assert (await client.get(GROUPS + filtered)).json()["items"][0]["event_count"] == 1
                assert (await client.get(members + filtered)).json()["total"] == 1
                limit = "?start_time=2026-01-01T00:10:00Z"
                assert (await client.get(GROUPS + limit)).json()["total"] == 1
                assert (await client.get(members + limit)).json()["total"] == 0
                telemetry = (await client.get(GROUPS + "?category=telemetry")).json()
                assert sum(g["event_count"] for g in telemetry["items"]) == 1
                raw_ids = set()
                for item in telemetry["items"]:
                    member_path = f"{GROUPS}/{item['group_id']}/members"
                    member_rows = (await client.get(member_path)).json()["items"]
                    assert all(member["status"] is None for member in member_rows)
                    raw_ids.update(member["event_id"] for member in member_rows)
                assert raw_ids == {"fork-obj"}
                for subject, total in (("other", 1), ("none", 0)):
                    principal.subject = subject
                    assert (await client.get(GROUPS)).json()["total"] == total
                    assert (await client.get(members)).json()["total"] == 0
            async with factory() as db:
                assert await db.scalar(select(func.count()).select_from(SecurityEvent)) == 11
                assert (await board.list_groups(db, None, board.GroupFilters())).total == 7
            await tx.rollback()
    finally:
        await engine.dispose()
