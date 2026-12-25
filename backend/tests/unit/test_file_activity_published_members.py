"""第二批：同版续查固定发布成员，无法恢复时显式报告不完整。"""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import select

from app.db import models
from app.services import file_activity_case as fac
from tests.unit.test_file_activity_batch1 import BOOT_A, DIR, START, _obs, _write_attrs
from tests.unit.test_file_activity_evidence_batch1 import _collect, _signal, _write
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db


@pytest.mark.asyncio
async def test_legacy_truncated_case_freezes_matching_published_members(incident_db):
    path = f"{DIR}/freeze.txt"
    rows = [
        _write(
            f"freeze-{index}",
            device="board-a",
            boot=BOOT_A,
            at=START + timedelta(milliseconds=index),
            path=path,
            source=f"freeze-src-{index}",
            object_id="2049:shared",
        )
        for index in range(65)
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
        case = await db.scalar(select(models.ProbeFileActivityCase))
        published = list(case.observation_ids)
        case.observation_ids = published[:64]
        case.source_object_ids = list(case.source_object_ids)[:64]
    async with incident_db() as db, db.begin():
        case = await db.scalar(select(models.ProbeFileActivityCase))
        first = await fac.evidence_page(db, case, "observations", page=1, page_size=50)
        second = await fac.evidence_page(db, case, "observations", page=2, page_size=50)
        assert first["incomplete"] is False
        assert set(first["items"] + second["items"]) == set(published)
        frozen = await db.scalar(select(models.ProbeFileActivityCase))
        assert len(frozen.observation_ids) == 65


@pytest.mark.asyncio
async def test_late_member_does_not_rewrite_same_publication_pages(incident_db):
    path = f"{DIR}/late.txt"
    rows = [
        _write(
            f"late-{index}",
            device="board-a",
            boot=BOOT_A,
            at=START + timedelta(milliseconds=index),
            path=path,
            source=f"late-src-{index}",
            object_id="2049:shared",
        )
        for index in range(65)
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
        case = await db.scalar(select(models.ProbeFileActivityCase))
        published = set(case.observation_ids)
        version = case.publication_version
        case.observation_ids = list(case.observation_ids)[:64]
        case.source_object_ids = list(case.source_object_ids)[:64]
    extra = _write(
        "late-extra",
        device="board-a",
        boot=BOOT_A,
        at=START + timedelta(milliseconds=80),
        path=path,
        source="late-src-extra",
        object_id="2049:shared",
    )
    async with incident_db() as db, db.begin():
        db.add(extra)
        case = await db.scalar(select(models.ProbeFileActivityCase))
        page1 = await fac.evidence_page(db, case, "observations", page=1, page_size=40)
        page2 = await fac.evidence_page(db, case, "observations", page=2, page_size=40)
        union = set(page1["items"] + page2["items"])
        assert "late-extra" not in union
        assert page1["incomplete"] is True
        assert union.issubset(published)
        assert case.publication_version == version


@pytest.mark.asyncio
async def test_trigger_signal_stays_in_published_union(incident_db):
    path = f"{DIR}/signal.txt"
    early = _write("early", device="board-a", boot=BOOT_A, at=START, path=path, object_id="2049:1")
    signal = _signal(
        device="board-a",
        boot=BOOT_A,
        at=START + timedelta(milliseconds=8),
        first=START,
        last=START + timedelta(milliseconds=6),
    )
    async with incident_db() as db, db.begin():
        db.add_all([early, signal])
        await fac.sync(db, [early, signal])
        case = await db.scalar(select(models.ProbeFileActivityCase))
        observations = await _collect(db, case, "observations", page_size=1)
        assert "sig" in observations
        payload = await fac.evidence_page(db, case, "observations", page=1, page_size=1)
        assert payload["incomplete"] is False
