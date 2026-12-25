"""P0-1：文件案件关联告警必须按设备隔离，同来源编号不能串到另一块板。"""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

from app.api.v1 import incidents
from app.core.auth import ROLE_ANALYST, Principal, get_principal
from app.db import models
from app.services import file_activity_case as fac
from tests.unit.test_file_activity_batch1 import BOOT_A, BOOT_B, DIR, START, _obs, _write_attrs
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db

SHARED = "shared-source-1"


def _event(event_id: str, device: str, source_id: str = SHARED) -> models.SecurityEvent:
    return models.SecurityEvent(
        event_id=event_id,
        event_type="A2_FILE",
        title="RANSOMWARE_ACTIVITY",
        status="new",
        creation_source_ref={
            "source_object_id": source_id,
            "source_tenant_id": "tenant-a",
            "connector_id": device,
            "source_product": "ohos_probe",
            "source_kind": "alert",
        },
    )


async def _seed(incident_db):
    rows = [
        _obs(
            "obs-a",
            device="board-a",
            action="close_write",
            at=START,
            source=SHARED,
            attrs=_write_attrs(f"{DIR}/a.txt", BOOT_A, 1),
        ),
        _obs(
            "obs-b",
            device="board-b",
            action="close_write",
            at=START,
            source=SHARED,
            attrs=_write_attrs(f"{DIR}/b.txt", BOOT_B, 2),
        ),
    ]
    async with incident_db() as db, db.begin():
        db.add_all(rows)
        db.add(_event("evt-board-a", "board-a"))
        db.add(_event("evt-board-b", "board-b"))
        await db.flush()
        await fac.sync(db, rows)


def _app(incident_db, analyst, monkeypatch, devices=None):
    app = FastAPI()
    app.include_router(incidents.router, prefix="/api/v1")
    app.dependency_overrides[get_principal] = lambda: analyst
    app.dependency_overrides[incidents._get_session_factory] = lambda: incident_db
    monkeypatch.setattr(incidents, "probe_access_policy", lambda: None)
    if devices is None:
        monkeypatch.setattr(incidents, "_scope", lambda _principal: None)
    else:
        monkeypatch.setattr(incidents, "_scope", lambda _principal: ("tenant-a", frozenset(devices)))
    return app


@pytest.mark.asyncio
async def test_same_source_id_does_not_cross_link_devices(incident_db, monkeypatch):
    await _seed(incident_db)
    analyst = Principal(
        subject="analyst-a",
        display_name="analyst",
        roles=[ROLE_ANALYST],
        tenant_id="tenant-a",
    )
    app = _app(incident_db, analyst, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        listed = (await client.get("incidents/file-activity")).json()["items"]
        by_device = {item["device_id"]: item for item in listed}
        assert by_device["board-a"]["security_event_ids"] == ["evt-board-a"]
        assert by_device["board-b"]["security_event_ids"] == ["evt-board-b"]
        detail_a = (
            await client.get(f"incidents/file-activity/{by_device['board-a']['activity_id']}")
        ).json()
        detail_b = (
            await client.get(f"incidents/file-activity/{by_device['board-b']['activity_id']}")
        ).json()
        assert detail_a["security_event_ids"] == ["evt-board-a"]
        assert detail_b["security_event_ids"] == ["evt-board-b"]
        assert "evt-board-b" not in detail_a["security_event_ids"]
        assert "evt-board-a" not in detail_b["security_event_ids"]


@pytest.mark.asyncio
async def test_device_scoped_reader_only_sees_own_alert_ids(incident_db, monkeypatch):
    await _seed(incident_db)
    analyst = Principal(
        subject="analyst-a",
        display_name="analyst",
        roles=[ROLE_ANALYST],
        tenant_id="tenant-a",
    )
    app = _app(incident_db, analyst, monkeypatch, devices=["board-a"])
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        listed = (await client.get("incidents/file-activity")).json()
        assert listed["total"] == 1
        item = listed["items"][0]
        assert item["device_id"] == "board-a"
        assert item["security_event_ids"] == ["evt-board-a"]
        detail = (await client.get(f"incidents/file-activity/{item['activity_id']}")).json()
        assert detail["security_event_ids"] == ["evt-board-a"]
        hidden = await client.get(
            "incidents/file-activity/"
            + next(
                row.activity_id
                for row in await _cases(incident_db)
                if row.device_id == "board-b"
            )
        )
        assert hidden.status_code == 404


async def _cases(incident_db):
    from sqlalchemy import select

    async with incident_db() as db:
        return list(await db.scalars(select(models.ProbeFileActivityCase)))


@pytest.mark.asyncio
async def test_missing_product_or_other_tenant_is_not_linked(incident_db, monkeypatch):
    row = _obs(
        "obs-a",
        device="board-a",
        action="close_write",
        at=START,
        source=SHARED,
        attrs=_write_attrs(f"{DIR}/a.txt", BOOT_A, 1),
    )
    async with incident_db() as db, db.begin():
        db.add(row)
        db.add(
            models.SecurityEvent(
                event_id="evt-other-tenant",
                event_type="A2_FILE",
                title="other",
                status="new",
                creation_source_ref={
                    "source_object_id": SHARED,
                    "source_tenant_id": "tenant-b",
                    "connector_id": "board-a",
                    "source_product": "ohos_probe",
                },
            )
        )
        db.add(
            models.SecurityEvent(
                event_id="evt-other-product",
                event_type="A2_FILE",
                title="other-product",
                status="new",
                creation_source_ref={
                    "source_object_id": SHARED,
                    "source_tenant_id": "tenant-a",
                    "connector_id": "board-a",
                    "source_product": "other_product",
                },
            )
        )
        db.add(_event("evt-board-a", "board-a"))
        await db.flush()
        await fac.sync(db, [row])
    analyst = Principal(
        subject="analyst-a",
        display_name="analyst",
        roles=[ROLE_ANALYST],
        tenant_id="tenant-a",
    )
    app = _app(incident_db, analyst, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        item = (await client.get("incidents/file-activity")).json()["items"][0]
        assert item["security_event_ids"] == ["evt-board-a"]


@pytest.mark.asyncio
async def test_legacy_event_without_product_still_links_on_same_device(incident_db, monkeypatch):
    row = _obs(
        "obs-legacy",
        device="board-a",
        action="close_write",
        at=START,
        source="legacy-source",
        attrs=_write_attrs(f"{DIR}/legacy.txt", BOOT_A, 3),
    )
    async with incident_db() as db, db.begin():
        db.add(row)
        db.add(
            models.SecurityEvent(
                event_id="evt-legacy",
                event_type="A2_FILE",
                title="legacy",
                status="new",
                creation_source_ref={
                    "source_object_id": "legacy-source",
                    "source_tenant_id": "tenant-a",
                    "connector_id": "board-a",
                },
            )
        )
        db.add(
            models.SecurityEvent(
                event_id="evt-legacy-other-device",
                event_type="A2_FILE",
                title="legacy-b",
                status="new",
                creation_source_ref={
                    "source_object_id": "legacy-source",
                    "source_tenant_id": "tenant-a",
                    "connector_id": "board-b",
                },
            )
        )
        await db.flush()
        await fac.sync(db, [row])
    analyst = Principal(
        subject="analyst-a",
        display_name="analyst",
        roles=[ROLE_ANALYST],
        tenant_id="tenant-a",
    )
    app = _app(incident_db, analyst, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        item = (await client.get("incidents/file-activity")).json()["items"][0]
        assert item["security_event_ids"] == ["evt-legacy"]

