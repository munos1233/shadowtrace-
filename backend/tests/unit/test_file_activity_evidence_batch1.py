"""第一批：同版成员一致、完整分页、跨设备隔离和旧版本冲突。"""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
from fastapi import Depends, FastAPI
from sqlalchemy import select

from app.api.v1 import incidents, probe_scope
from app.core.auth import ROLE_ANALYST, Principal, get_principal
from app.db import models
from app.services import file_activity_case as fac
from tests.unit.test_file_activity_batch1 import (
    BOOT_A,
    BOOT_B,
    DIR,
    START,
    _obs,
    _signal_attrs,
    _write_attrs,
)
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db


def _write(oid: str, *, device: str, boot: str, at, path: str, source: str | None = None, object_id: str = "2049:1"):
    return _obs(
        oid,
        device=device,
        action="close_write",
        at=at,
        source=source,
        attrs=_write_attrs(path, boot, 1, object_id=object_id),
    )


def _signal(*, device: str, boot: str, at, first, last, oid: str = "sig"):
    directory = DIR
    return _obs(
        oid,
        device=device,
        action="ransomware_signal",
        at=at,
        source=f"src-{oid}",
        attrs=_signal_attrs(
            directory=directory,
            boot=boot,
            reason="combined",
            severity="critical",
            supported=3,
            overlap=3,
            first=first,
            last=last,
            risk="same_object_combination",
        ),
    )


async def _collect(db, case, kind: str, page_size: int = 2) -> list:
    page = 1
    items = []
    while True:
        payload = await fac.evidence_page(db, case, kind, page=page, page_size=page_size)
        items.extend(payload["items"])
        if not payload["has_more"]:
            assert payload["total"] == len(items)
            return items
        page += 1
        assert page < 20


@pytest.mark.asyncio
async def test_rule_window_does_not_drop_bucket_members_or_late_signal(incident_db):
    path = f"{DIR}/note.txt"
    early = _write("early", device="board-a", boot=BOOT_A, at=START, path=path, object_id="2049:1")
    mid = _write(
        "mid",
        device="board-a",
        boot=BOOT_A,
        at=START + timedelta(milliseconds=2),
        path=path,
        object_id="2049:2",
    )
    signal = _signal(
        device="board-a",
        boot=BOOT_A,
        at=START + timedelta(milliseconds=8),
        first=START + timedelta(milliseconds=3),
        last=START + timedelta(milliseconds=6),
    )
    rows = [early, mid, signal]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
    async with incident_db() as db:
        case = await db.scalar(select(models.ProbeFileActivityCase))
        view = fac.case_view(case)
        observations = await _collect(db, case, "observations")
        sources = await _collect(db, case, "sources")
        objects = await _collect(db, case, "objects")
        assert set(observations) == {"early", "mid", "sig"}
        assert "sig" in observations
        assert view["observation_count"] == len(observations)
        assert view["source_object_count"] == len(sources)
        assert view["object_count"] == len(objects)
        assert set(view["observation_ids"]).issubset(observations)
        assert set(view["source_object_ids"]).issubset(sources)


@pytest.mark.asyncio
async def test_same_millisecond_and_cross_page_members_are_complete(incident_db):
    path = f"{DIR}/page.txt"
    rows = [
        _write(
            f"obs-{index}",
            device="board-a",
            boot=BOOT_A,
            at=START,
            path=path,
            source=f"src-{index}",
            object_id=f"2049:{index}",
        )
        for index in range(7)
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
    async with incident_db() as db:
        case = await db.scalar(select(models.ProbeFileActivityCase))
        observations = await _collect(db, case, "observations", page_size=3)
        sources = await _collect(db, case, "sources", page_size=3)
        assert observations == sorted(observations)
        assert len(observations) == len(set(observations)) == 7
        assert len(sources) == len(set(sources)) == 7
        first = await fac.evidence_page(db, case, "sources", page=1, page_size=3)
        last = await fac.evidence_page(db, case, "sources", page=3, page_size=3)
        assert first["has_more"] is True
        assert last["has_more"] is False
        assert last["truncated"] is False


@pytest.mark.asyncio
async def test_adjacent_bucket_and_other_device_are_not_mixed(incident_db):
    path = f"{DIR}/share.txt"
    rows = [
        _write("a-now", device="board-a", boot=BOOT_A, at=START, path=path),
        _write(
            "a-next",
            device="board-a",
            boot=BOOT_A,
            at=START + timedelta(seconds=11),
            path=path,
            object_id="2049:2",
        ),
        _write("b-now", device="board-b", boot=BOOT_B, at=START, path=path, object_id="2049:3"),
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
    async with incident_db() as db:
        cases = list(await db.scalars(select(models.ProbeFileActivityCase)))
        by_device = {(row.device_id, row.observation_ids[0]): row for row in cases}
        current = next(row for row in cases if row.device_id == "board-a" and "a-now" in row.observation_ids)
        members = await _collect(db, current, "observations")
        assert members == ["a-now"]
        other = next(row for row in cases if row.device_id == "board-b")
        assert await _collect(db, other, "observations") == ["b-now"]
        assert by_device


@pytest.mark.asyncio
async def test_late_evidence_and_withdrawal_keep_summary_and_pages_aligned(incident_db):
    path = f"{DIR}/late.txt"
    first = _write("late-1", device="board-a", boot=BOOT_A, at=START, path=path)
    signal = _signal(
        device="board-a",
        boot=BOOT_A,
        at=START + timedelta(milliseconds=4),
        first=START,
        last=START + timedelta(milliseconds=9),
        oid="late-sig",
    )
    async with incident_db() as db, db.begin():
        db.add_all([first, signal])
        await fac.sync(db, [first, signal])
    extra = _write(
        "late-2",
        device="board-a",
        boot=BOOT_A,
        at=START + timedelta(milliseconds=6),
        path=path,
        object_id="2049:9",
    )
    async with incident_db() as db, db.begin():
        db.add(extra)
        await fac.sync(db, [extra])
    async with incident_db() as db:
        case = await db.scalar(
            select(models.ProbeFileActivityCase).where(models.ProbeFileActivityCase.state == "active")
        )
        version = case.publication_version
        assert set(await _collect(db, case, "observations")) == {"late-1", "late-2", "late-sig"}
        assert fac.case_view(case)["observation_count"] == 3
    withdrawn = _obs(
        "late-2-next",
        device="board-a",
        action="close_write",
        at=START + timedelta(milliseconds=6),
        source="src-late-2",
        attrs=_write_attrs(path, BOOT_A, 1, object_id="2049:9"),
        supersedes="late-2",
    )
    async with incident_db() as db, db.begin():
        db.add(withdrawn)
        original = await db.get(models.BehaviorObservation, "late-2")
        await fac.sync(db, [original, withdrawn])
    async with incident_db() as db:
        case = await db.scalar(
            select(models.ProbeFileActivityCase).where(models.ProbeFileActivityCase.state == "active")
        )
        assert case.publication_version > version
        members = set(await _collect(db, case, "observations"))
        assert "late-2" not in members
        assert "late-2-next" in members
        assert fac.case_view(case)["observation_count"] == len(members)


@pytest.mark.asyncio
async def test_legacy_truncated_rows_still_paginate_the_published_members(incident_db):
    path = f"{DIR}/legacy.txt"
    rows = [
        _write(
            f"legacy-{index}",
            device="board-a",
            boot=BOOT_A,
            at=START + timedelta(milliseconds=index),
            path=path,
            source=f"legacy-src-{index}",
            object_id="2049:shared",
        )
        for index in range(65)
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
    async with incident_db() as db, db.begin():
        case = await db.scalar(select(models.ProbeFileActivityCase))
        case.source_object_ids = list(case.source_object_ids)[:64]
        case.observation_ids = list(case.observation_ids)[:64]
        case.object_ids = list(case.object_ids)[:1]
    async with incident_db() as db:
        case = await db.scalar(select(models.ProbeFileActivityCase))
        view = fac.case_view(case)
        sources = await _collect(db, case, "sources", page_size=50)
        observations = await _collect(db, case, "observations", page_size=50)
        assert view["source_object_count"] == 65
        assert len(view["source_object_ids"]) == 64
        assert len(sources) == 65
        assert len(observations) == 65


@pytest.mark.asyncio
async def test_stale_publication_version_conflicts_and_hidden_device_is_absent(incident_db, monkeypatch):
    path = f"{DIR}/auth.txt"
    rows = [
        _write("auth-a", device="board-a", boot=BOOT_A, at=START, path=path),
        _write("auth-b", device="board-b", boot=BOOT_B, at=START, path=path),
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        await fac.sync(db, rows)
    async with incident_db() as db:
        cases = {row.device_id: row for row in await db.scalars(select(models.ProbeFileActivityCase))}
    analyst = Principal(
        subject="analyst-a",
        display_name="analyst",
        roles=[ROLE_ANALYST],
        tenant_id="tenant-a",
    )
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    app.include_router(incidents.router, prefix="/api/v1")

    async def principal(_request=None):
        return analyst

    monkeypatch.setattr(probe_scope, "get_principal", principal)
    monkeypatch.setattr(probe_scope, "probe_access_policy", lambda: None)
    monkeypatch.setattr(incidents, "probe_access_policy", lambda: None)
    app.dependency_overrides[get_principal] = lambda: analyst
    app.dependency_overrides[incidents._get_session_factory] = lambda: incident_db
    monkeypatch.setattr(
        incidents,
        "_scope",
        lambda _principal: ("tenant-a", frozenset({"board-a"})),
    )
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        current = cases["board-a"]
        ok = await client.get(
            f"incidents/file-activity/{current.activity_id}/evidence",
            params={"kind": "sources", "publication_version": current.publication_version},
        )
        stale = await client.get(
            f"incidents/file-activity/{current.activity_id}/evidence",
            params={"kind": "sources", "publication_version": current.publication_version + 1},
        )
        hidden = await client.get(f"incidents/file-activity/{cases['board-b'].activity_id}")
        hidden_page = await client.get(
            f"incidents/file-activity/{cases['board-b'].activity_id}/evidence",
            params={"kind": "sources", "publication_version": cases["board-b"].publication_version},
        )
    assert ok.status_code == 200
    assert ok.json()["device_id"] == "board-a"
    assert stale.status_code == 409
    assert hidden.status_code == 404
    assert hidden_page.status_code == 404
