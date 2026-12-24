"""第五批新增验收：运营覆盖口径、遥测维护状态和生产调度隔离。"""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from sqlalchemy import insert

from app.db import models as orm
from app.ingestion.trusted_audit import _coverage_status
from app.services.behavior_coverage import _label
from app.services.telemetry_board import BACKFILL_TASK_KEY, maintenance_status
from tests.unit.test_p1_4_incidents import incident_db as _incident_db
from tests.unit.test_soc_operations import policy

incident_db = _incident_db


def test_mixed_audit_sources_are_not_reported_as_observed():
    assert _coverage_status(["observed", "observed"]) == "observed"
    assert _coverage_status(["missing", "missing"]) == "not_observed"
    assert _coverage_status(["observed", "missing"]) == "incomplete"
    assert _coverage_status(["observed", "delayed"]) == "delayed"
    assert _coverage_status(["observed", "stale"]) == "stale"
    assert _label("ready") == "正常"
    assert _label("rebuilding") == "重建中"


@pytest.mark.asyncio
async def test_telemetry_maintenance_status_reports_exactness_and_scope(incident_db):
    now = datetime.now(UTC)
    async with incident_db() as db, db.begin():
        db.add(
            orm.ProbeTelemetryBackfill(
                task_key=BACKFILL_TASK_KEY,
                state="running",
                processed_count=12,
                cursor_created_at=now - timedelta(minutes=2),
                cursor_record_id="rec-12",
            )
        )
        db.add(
            orm.SourceConnector(
                connector_id="board-a", source_product="ohos_edr_probe", display_name="board-a"
            )
        )
        await db.flush()
        # 通过表级写入还原旧数据，避免新建 ORM 对象时自动填好索引列。
        await db.execute(
            insert(orm.SourceObject.__table__).values(
                source_record_id="unstamped-a",
                source_product="ohos_edr_probe",
                source_tenant_id="tenant-a",
                connector_id="board-a",
                source_kind="log",
                source_object_id="obj-a",
                normalized={"source_event_name": "PROC_FORK"},
                raw_payload={},
                created_at=now,
                ingested_at=now,
            )
        )
    async with incident_db() as db:
        scoped = await maintenance_status(db, ("tenant-a", frozenset({"board-a"})))
        foreign = await maintenance_status(db, ("tenant-b", frozenset({"board-b"})))
        global_status = await maintenance_status(db)
    assert scoped["status"] == "backfill"
    assert scoped["exact"] is False
    assert scoped["read_mode"] == "rollup_plus_live_tail"
    assert global_status["backfill"]["processed_count"] == 12
    assert global_status["backfill"]["cursor_record_id"] == "rec-12"
    assert scoped["backfill"]["processed_count"] is None
    assert scoped["backfill"]["cursor_record_id"] is None
    assert scoped["backfill"]["unstamped_count"] == 1
    assert foreign["backfill"]["unstamped_count"] == 0
    assert foreign["backfill"]["cursor_record_id"] is None


@pytest.mark.asyncio
async def test_telemetry_maintenance_ready_requires_done_cursor_and_no_dirty(incident_db):
    async with incident_db() as db, db.begin():
        db.add(orm.ProbeTelemetryBackfill(task_key=BACKFILL_TASK_KEY, state="done"))
    async with incident_db() as db:
        result = await maintenance_status(db, ("tenant-a", frozenset({"board-a"})))
    assert result["status"] == "ready"
    assert result["exact"] is True
    assert result["read_mode"] == "rollup"


@pytest.mark.asyncio
async def test_telemetry_status_endpoint_uses_authorized_scope(tmp_path, monkeypatch):
    from app.api.v1.events import telemetry_status
    from app.core.auth import Principal

    reader, *_ = policy(tmp_path, monkeypatch)

    class SessionContext:
        async def __aenter__(self):
            return object()

        async def __aexit__(self, *_):
            return None

    async def fake_status(_session, scope):
        assert scope == ("ohos", frozenset({"board", "empty"}))
        return {"status": "ready", "read_mode": "rollup", "exact": True}

    monkeypatch.setattr("app.services.telemetry_board.maintenance_status", fake_status)
    result = await telemetry_status(reader, lambda: SessionContext())
    assert result == {"status": "ready", "read_mode": "rollup", "exact": True}
    with pytest.raises(HTTPException) as exc:
        await telemetry_status(
            Principal(subject="reader", roles=["analyst"], tenant_id="other"),
            lambda: SessionContext(),
        )
    assert exc.value.status_code == 403


@pytest.mark.asyncio
async def test_telemetry_status_builds_scoped_queries_without_read_side_effects():
    statements = []

    class Result:
        def one(self):
            return 0, None

    class Session:
        async def get(self, *_):
            return SimpleNamespace(
                state="done",
                processed_count=4,
                cursor_created_at=None,
                cursor_record_id=None,
                updated_at=None,
            )

        async def execute(self, statement):
            statements.append(statement)
            return Result()

        async def scalar(self, statement):
            statements.append(statement)
            return 0

    result = await maintenance_status(Session(), ("tenant-a", frozenset({"board-a"})))
    assert result["exact"] is True
    assert result["read_mode"] == "rollup"
    assert len(statements) == 3


@pytest.mark.asyncio
async def test_coverage_only_counts_readable_devices(incident_db, tmp_path, monkeypatch):
    from app.api.v1.incidents import get_behavior_coverage
    from app.core.auth import Principal

    reader, *_ = policy(tmp_path, monkeypatch)
    registry = tmp_path / "trusted.json"
    registry.write_text(
        json.dumps(
            {
                "issuer": {
                    "tenant_id": "ohos",
                    "key_hex": "ab" * 32,
                    "products": ["account_audit"],
                    "devices": ["board", "hidden"],
                }
            }
        )
    )
    monkeypatch.setenv("SOC_TRUSTED_AUDIT_FILE", str(registry))
    summary = await get_behavior_coverage(reader, incident_db)
    account = summary["items"]["account_audit"]
    assert account["coverage_by_issuer"]["issuer"]["expected"] == 1
    assert "devices" not in account
    single = await get_behavior_coverage(reader, incident_db, device="board")
    assert single["source_details"]["account_audit"][0]["device_id"] == "board"
    empty = await get_behavior_coverage(reader, incident_db, device="empty")
    assert empty["items"]["account_audit"]["status"] == "unconfigured"
    with pytest.raises(HTTPException) as denied:
        await get_behavior_coverage(reader, incident_db, device="hidden")
    assert denied.value.status_code == 404
    with pytest.raises(HTTPException) as unassigned:
        await get_behavior_coverage(
            Principal(tenant_id="ohos", subject="unassigned", roles=["analyst"]), incident_db
        )
    assert unassigned.value.status_code == 404


def test_worker_profiles_consume_telemetry_schedule():
    import yaml

    from app.core.celery_app import celery_app

    infra = Path(__file__).resolve().parents[3] / "infra"
    schedule = celery_app.conf.beat_schedule["shadowtrace-refresh-telemetry-board"]
    assert schedule["task"] == "shadowtrace.refresh_telemetry_board"
    queue = schedule["options"]["queue"]
    assert queue == "ingestion"
    for filename in ("docker-compose.production.yml", "docker-compose.yml"):
        services = yaml.safe_load((infra / filename).read_text())["services"]
        command = services["ingestion-worker"]["command"]
        assert command[command.index("-Q") + 1] == queue
        assert "ingestion-worker" in services["beat"]["depends_on"]
        investigations = services["worker"]["command"]
        assert investigations[investigations.index("-Q") + 1] == "investigation"
        if filename == "docker-compose.yml":
            services = yaml.safe_load((infra / "docker-compose.worker.yml").read_text())["services"]
        environment = services["backend"]["environment"]
        assert environment["TASK_MODE"] == "celery"
        assert environment["TELEMETRY_INLINE_MAINTENANCE_ENABLED"] == "false"
