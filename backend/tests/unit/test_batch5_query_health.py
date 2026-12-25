"""第五批：调查首页可跳过无变化归并，脏桶保留首次积压时间。"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text

from app.db.telemetry_schema import SOURCE_DIRTY_INSERT_FN
from app.services.investigation_group import refresh_groups, sync_groups_if_needed
from tests.unit.test_investigation_closure_batch3 import TENANT, _connector, _seed_stage
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db


def test_dirty_conflict_keeps_original_dirty_at():
    assert "dirty_at = now()" not in SOURCE_DIRTY_INSERT_FN
    assert "DO UPDATE SET dirty_seq = probe_telemetry_dirty.dirty_seq + 1;" in SOURCE_DIRTY_INSERT_FN


@pytest.mark.asyncio
async def test_sync_groups_skips_full_rebuild_when_groups_are_current(incident_db):
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        await _seed_stage(
            db,
            event_id="sync-a",
            device="board-a",
            severity="critical",
            rule="ransomware_combined",
            objects=["2049:1"],
            refs=["sync-ref"],
        )
        await db.flush()
        await refresh_groups(db, TENANT, "board-a")
        await db.execute(
            text(
                "UPDATE probe_investigation_group SET updated_at = :later WHERE source_tenant_id = :tenant"
            ),
            {"later": datetime.now(UTC) + timedelta(seconds=5), "tenant": TENANT},
        )
    changed = await sync_groups_if_needed(incident_db, TENANT, "board-a")
    assert changed == 0
