"""第二批：权限入口、待核独立分页和文件窗口关联告警。"""

from __future__ import annotations

import httpx
import pytest
from fastapi import Depends, FastAPI

from app.api.v1 import access, incidents, probe_scope
from app.core.auth import ROLE_ANALYST, Principal, get_principal
from app.db import models
from app.services import file_activity_case as fac
from tests.unit.test_file_activity_batch1 import BOOT_A, DIR, START, _obs, _write_attrs
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db


@pytest.mark.asyncio
async def test_access_hides_global_pages_for_scoped_reader(monkeypatch, tmp_path):
    from tests.unit.test_soc_operations import policy

    reader, *_ = policy(tmp_path, monkeypatch)
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    app.include_router(access.router, prefix="/api/v1")

    async def principal(_request=None):
        return reader

    monkeypatch.setattr(probe_scope, "get_principal", principal)
    app.dependency_overrides[get_principal] = lambda: reader
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        response = await client.get("access")
    assert response.status_code == 200
    pages = response.json()["pages"]
    assert pages["events"] and pages["incidents"] and pages["fleet"]
    assert pages["tools_audit"] is False
    assert pages["knowledge"] is False
    assert pages["governance"] is False
    assert pages["dashboard"] is False


@pytest.mark.asyncio
async def test_file_activity_exposes_linked_alert_ids(incident_db, monkeypatch):
    row = _obs(
        "link-1",
        device="board-a",
        action="close_write",
        at=START,
        source="src-link-1",
        attrs=_write_attrs(f"{DIR}/link.txt", BOOT_A, 1),
    )
    async with incident_db() as db, db.begin():
        db.add(row)
        db.add(
            models.SecurityEvent(
                event_id="evt-link-1",
                event_type="A2_FILE",
                title="RANSOMWARE_ACTIVITY",
                status="new",
                creation_source_ref={
                    "source_object_id": "src-link-1",
                    "source_tenant_id": "tenant-a",
                    "connector_id": "board-a",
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
    app = FastAPI()
    app.include_router(incidents.router, prefix="/api/v1")
    app.dependency_overrides[get_principal] = lambda: analyst
    app.dependency_overrides[incidents._get_session_factory] = lambda: incident_db
    monkeypatch.setattr(incidents, "probe_access_policy", lambda: None)
    monkeypatch.setattr(incidents, "_scope", lambda _principal: None)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        listed = await client.get("incidents/file-activity")
        assert listed.status_code == 200
        item = listed.json()["items"][0]
        assert item["security_event_ids"] == ["evt-link-1"]
        detail = await client.get(f"incidents/file-activity/{item['activity_id']}")
        assert detail.json()["security_event_ids"] == ["evt-link-1"]
