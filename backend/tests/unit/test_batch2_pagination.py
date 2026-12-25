"""第二批：文件案件稳定翻页，以及补列期间普通遥测不漏数。"""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
from fastapi import FastAPI
from sqlalchemy import select, text

from app.api.v1 import incidents
from app.core.auth import ROLE_ANALYST, Principal, get_principal
from app.db import models
from app.services import event_alert_groups as board
from app.services import file_activity_case as fac
from tests.unit.test_file_activity_batch1 import BOOT_A, DIR, START, _obs, _write_attrs
from tests.unit.test_investigation_closure_batch3 import _connector
from tests.unit.test_p1_4_incidents import incident_db as _incident_db
from tests.unit.test_query_performance_batch4 import TENANT, _src

incident_db = _incident_db


@pytest.mark.asyncio
async def test_file_activity_page_two_survives_first_page_update(incident_db, monkeypatch):
    rows = []
    for index in range(21):
        rows.append(
            _obs(
                f"page-{index}",
                device="board-a",
                action="close_write",
                at=START + timedelta(seconds=index),
                source=f"page-src-{index}",
                attrs=_write_attrs(f"{DIR}/page-{index}/file.txt", BOOT_A, index),
            )
        )
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await db.flush()
        await fac.sync(db, rows)
    analyst = Principal(
        subject="analyst-a",
        display_name="analyst",
        roles=[ROLE_ANALYST],
        tenant_id="tenant-a",
    )
    app = FastAPI()
    app.include_router(incidents.router, prefix="/api/v1")
    app.dependency_overrides[get_principal] = lambda: analyst
    app.dependency_overrides[incidents._get_session_factory] = lambda: incident_db
    monkeypatch.setattr(incidents, "probe_access_policy", lambda: None)
    monkeypatch.setattr(incidents, "_scope", lambda _principal: None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        first = (await client.get("incidents/file-activity", params={"page": 1, "page_size": 20})).json()
        assert first["total"] == 21
        snapshot = first["snapshot"]
        page1_ids = [item["activity_id"] for item in first["items"]]
        assert len(page1_ids) == 20
        async with incident_db() as db, db.begin():
            case = await db.get(models.ProbeFileActivityCase, page1_ids[0])
            case.updated_at = case.updated_at + timedelta(seconds=5)
        second = (
            await client.get(
                "incidents/file-activity",
                params={"page": 2, "page_size": 20, "snapshot": snapshot},
            )
        ).json()
        page2_ids = [item["activity_id"] for item in second["items"]]
        assert len(page2_ids) == 1
        assert page2_ids[0] not in page1_ids
        assert second["total"] == 21


@pytest.mark.asyncio
async def test_unstamped_telemetry_remains_visible_during_backfill(incident_db):
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        stamped = _src("stamp-1", "stamp-1", event_name="PROC_FORK")
        pending = _src("pending-1", "pending-1", event_name="PROC_EXEC")
        db.add_all([stamped, pending])
        await db.flush()
        from app.services.telemetry_board import stamp_source_board

        stamp_source_board(stamped)
        await db.execute(
            text(
                "UPDATE source_object SET board_seen_at = NULL, board_clock_segment = NULL, "
                "board_bucket = NULL WHERE source_record_id = 'pending-1'"
            )
        )
    scope = (TENANT, frozenset({"board-a"}))
    async with incident_db() as db:
        live = await board.list_telemetry_groups_live(
            db, scope, board.GroupFilters(category="telemetry", page_size=50, include_total=True)
        )
        listed = await board.list_groups(
            db, scope, board.GroupFilters(category="telemetry", page_size=50, include_total=True)
        )
        names = {item.event_name for item in live.items}
        assert "PROC_FORK" in names
        assert "PROC_EXEC" in names
        assert listed.total == live.total
        raw = await board.list_raw_sources(
            db, scope, board.RawSourceFilters(page_size=50, include_total=True)
        )
        assert raw.total == 2
        stored = list(await db.scalars(select(models.SourceObject.source_record_id)))
        assert set(stored) == {"stamp-1", "pending-1"}
