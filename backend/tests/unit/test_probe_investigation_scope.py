"""Manual analysis is a separate device grant, not response access."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from pydantic import ValidationError

from app.api.v1 import probe_scope
from app.api.v1.schemas import InvestigateRequest
from app.core.probe_access import ProbeAccessPolicy


def test_manual_investigation_requires_read():
    with pytest.raises(ValidationError, match="read access"):
        ProbeAccessPolicy(tenant_id="ohos", devices=["d"], subjects={"viewer": {"investigate": ["d"]}})


@pytest.mark.asyncio
async def test_manual_investigation_does_not_grant_response(monkeypatch):
    policy = ProbeAccessPolicy(tenant_id="ohos", devices=["d", "other"], subjects={
        "viewer": {"read": ["d", "other"], "investigate": ["d"]},
        "reader": {"read": ["d"]},
        "operator": {"read": ["d"], "respond": ["d"]},
    })
    principal = SimpleNamespace(subject="viewer", tenant_id="ohos", has_read_access=lambda: True)
    ref = {"source_product": "ohos_edr_probe", "source_tenant_id": "ohos", "connector_id": "d"}
    factory = MagicMock()
    factory.return_value.__aenter__.return_value.scalar = AsyncMock(return_value=ref)
    monkeypatch.setattr(probe_scope, "get_session_factory", lambda: factory)
    monkeypatch.setattr(probe_scope, "probe_access_policy", lambda: policy)
    monkeypatch.setattr(probe_scope, "get_principal", AsyncMock(return_value=principal))
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])

    @app.post("/api/v1/events/{event_id}/investigate")
    @app.post("/api/v1/events/{event_id}/actions")
    async def submit(event_id: str, body: InvestigateRequest | None = None):
        return event_id

    path = "/api/v1/events/e/investigate"
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        assert (await client.post(path, json={"include_response_execution": False})).status_code == 200
        assert (await client.post(path, json={"include_response_execution": "true"})).status_code != 200
        assert (await client.post(path, json={"include_response_execution": True})).status_code == 404
        assert (await client.post(path, json={"force_replan": True})).status_code == 404
        assert (await client.post("/api/v1/events/e/actions", json={})).status_code == 404
        ref["connector_id"] = "other"
        assert (await client.post(path)).status_code == 404
        ref["connector_id"] = "d"
        principal.subject = "reader"
        assert (await client.post(path)).status_code == 404
        principal.subject = "operator"
        assert (await client.post(path, json={"include_response_execution": True})).status_code == 200
