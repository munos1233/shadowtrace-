"""P1-2：文件案件续查必须返回真实 source_record_id，不能拿外部来源编号冒充。"""

from __future__ import annotations

import httpx
import pytest
from fastapi import FastAPI

from app.adapters.ohos_probe.timeline import read_source_timeline
from app.api.v1 import incidents
from app.core.auth import ROLE_ANALYST, Principal, get_principal
from app.db import models
from app.services import file_activity_case as fac
from app.services.event_service import canonical_source_identity, stable_source_record_id
from tests.unit.test_file_activity_batch1 import BOOT_A, BOOT_B, DIR, START, _obs, _write_attrs
from tests.unit.test_investigation_closure_batch3 import _connector
from tests.unit.test_p1_4_incidents import incident_db as _incident_db

incident_db = _incident_db

EXTERNAL = "board-file-42"


def _record_id(device: str, source_id: str = EXTERNAL) -> str:
    return stable_source_record_id(
        identity=canonical_source_identity(
            source_product="ohos_probe",
            source_tenant_id="tenant-a",
            connector_id=device,
            source_kind="alert",
            source_object_id=source_id,
        )
    )


def _source(device: str, source_id: str = EXTERNAL) -> models.SourceObject:
    return models.SourceObject(
        source_record_id=_record_id(device, source_id),
        source_product="ohos_probe",
        source_tenant_id="tenant-a",
        connector_id=device,
        source_kind="alert",
        source_object_id=source_id,
        current_state_version=1,
        normalized={},
        raw_payload={
            "bootId": BOOT_A if device == "board-a" else BOOT_B,
            "deviceId": device,
            "eventId": source_id,
            "source": {"eventName": "FILE_CLOSE_WRITE", "layer": "KERNEL_INOTIFY"},
            "payload": {"fileObjectId": "2049:1"},
        },
        source_updated_at=START,
    )


async def _seed(incident_db, *, with_provenance: bool):
    record_id = _record_id("board-a")
    row = _obs(
        "obs-real-id",
        device="board-a",
        action="close_write",
        at=START,
        source=EXTERNAL,
        attrs=_write_attrs(f"{DIR}/real.txt", BOOT_A, 1),
    )
    row.provenance = {"source_record_id": record_id} if with_provenance else {}
    async with incident_db() as db, db.begin():
        db.add(_connector("board-a"))
        db.add(_connector("board-b"))
        db.add(_source("board-a"))
        db.add(_source("board-b"))
        db.add(row)
        await db.flush()
        await fac.sync(db, [row])
    return record_id


def _app(incident_db, monkeypatch):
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
    return app


@pytest.mark.asyncio
async def test_evidence_uses_internal_source_record_id(incident_db, monkeypatch):
    record_id = await _seed(incident_db, with_provenance=True)
    assert record_id != EXTERNAL
    app = _app(incident_db, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        item = (await client.get("incidents/file-activity")).json()["items"][0]
        sources = (
            await client.get(
                f"incidents/file-activity/{item['activity_id']}/evidence",
                params={"kind": "sources", "publication_version": item["publication_version"]},
            )
        ).json()
        observations = (
            await client.get(
                f"incidents/file-activity/{item['activity_id']}/evidence",
                params={"kind": "observations", "publication_version": item["publication_version"]},
            )
        ).json()
    assert sources["records"][0]["source_object_id"] == EXTERNAL
    assert sources["records"][0]["source_record_id"] == record_id
    assert observations["records"][0]["source_record_id"] == record_id
    assert await read_source_timeline(EXTERNAL, session_factory=incident_db) is None
    timeline = await read_source_timeline(record_id, session_factory=incident_db)
    assert timeline is not None


@pytest.mark.asyncio
async def test_missing_provenance_resolves_record_id_by_device(incident_db, monkeypatch):
    record_id = await _seed(incident_db, with_provenance=False)
    other = _record_id("board-b")
    assert record_id != other
    app = _app(incident_db, monkeypatch)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        item = (await client.get("incidents/file-activity")).json()["items"][0]
        sources = (
            await client.get(
                f"incidents/file-activity/{item['activity_id']}/evidence",
                params={"kind": "sources"},
            )
        ).json()
    assert sources["records"][0]["source_record_id"] == record_id
    assert sources["records"][0]["source_record_id"] != other
    assert sources["records"][0]["source_record_id"] != EXTERNAL
