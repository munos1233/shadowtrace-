"""Exercise the approval queue SQL offline, without the application DB or lifespan."""

from contextlib import asynccontextmanager
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from fastapi import Depends, FastAPI
from httpx import ASGITransport, AsyncClient
from sqlalchemy import JSON, MetaData, create_engine, event
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Session

from app.api.v1 import actions, probe_scope
from app.core import auth, probe_access
from app.db import models as orm

PATH = "/api/v1/approvals/pending"
NOW = datetime(2026, 1, 1, tzinfo=UTC)


@pytest.fixture
def queue(monkeypatch):
    engine = create_engine("sqlite://")
    metadata = MetaData()
    for model in (orm.SecurityEvent, orm.Action, orm.ApprovalRecordORM):
        table = model.__table__.to_metadata(metadata)
        for column in table.columns:
            if isinstance(column.type, JSONB):
                column.type = JSON()
    metadata.create_all(engine)
    with Session(engine) as db:
        for eid, tenant, device, product in (
            ("e", "t", "d", "ohos_probe"),
            ("f", "t", "d", "ohos_edr_probe"),
            ("hidden", "t", "other", "ohos_probe"),
            ("foreign", "other", "d", "ohos_probe"),
            ("unrelated", "t", "d", "other"),
        ):
            db.add(
                orm.SecurityEvent(
                    event_id=eid,
                    title=eid,
                    event_type="other",
                    creation_source_ref={
                        "source_tenant_id": tenant,
                        "connector_id": device,
                        "source_product": product,
                    },
                )
            )
        for aid, eid, revision, status in (
            ("0", "hidden", 1, "waiting_approval"),
            ("1", "foreign", 1, "waiting_approval"),
            ("2", "unrelated", 1, "waiting_approval"),
            ("b", "e", 1, "waiting_approval"),
            ("a", "e", 1, "waiting_approval"),
            ("c", "e", 2, "waiting_approval"),
            ("d", "f", 1, "waiting_approval"),
            ("ok", "e", 1, "approved"),
            ("no", "e", 1, "rejected"),
            ("ignored", "e", 1, "pending"),
        ):
            db.add(
                orm.Action(
                    event_id=eid,
                    action_id=aid,
                    action_fingerprint=aid,
                    action_category="response",
                    action_level="l3",
                    action_name="review",
                    tool_name="review",
                    target="test",
                    execution_owner="direct_tool",
                    status=status,
                    plan_revision=revision,
                    updated_at=NOW,
                )
            )
        for aid, cycle, revision, decided in (
            ("a", 0, 1, True),
            ("a", 1, 1, False),
            ("a", 2, 2, False),
            ("b", 0, 1, False),
            ("b", 1, 1, True),
        ):
            db.add(
                orm.ApprovalRecordORM(
                    event_id="e",
                    action_id=aid,
                    approval_id=f"{aid}-{cycle}",
                    approval_cycle=cycle,
                    plan_revision=revision,
                    decision="require_approval",
                    required_level="l3",
                    decided_at=NOW if decided else None,
                    timeout_at=NOW,
                )
            )
        db.commit()
        queries = []
        event.listen(engine, "before_cursor_execute", lambda *args: queries.append(args[2]))

        @asynccontextmanager
        async def session():
            yield SimpleNamespace(execute=AsyncMock(side_effect=db.execute))

        monkeypatch.setattr(actions, "_get_session_factory", lambda: session)
        policy = probe_access.ProbeAccessPolicy(
            tenant_id="t",
            devices=["d", "other"],
            subjects={"reader": {"read": ["d"]}, "none": {}},
        )
        principal = auth.Principal(subject="reader", roles=["analyst"], tenant_id="t")
        monkeypatch.setattr(probe_access, "probe_access_policy", lambda: policy)
        monkeypatch.setattr(probe_scope, "probe_access_policy", lambda: policy)
        monkeypatch.setattr(probe_scope, "get_principal", AsyncMock(return_value=principal))
        app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
        app.dependency_overrides[auth.get_principal] = lambda: principal
        app.include_router(actions.router, prefix="/api/v1")
        yield (
            AsyncClient(transport=ASGITransport(app=app), base_url="http://test"),
            principal,
            queries,
        )
    engine.dispose()


@pytest.mark.asyncio
async def test_pending_queue_filters_before_pagination_and_batches_progress(queue):
    client, _, queries = queue
    async with client:
        first = await client.get(PATH, params={"page_size": 1})
        assert first.status_code == 200
        assert len(queries) == 1
        data = first.json()
        assert (data["total"], data["page"], data["page_size"]) == (4, 1, 1)
        (item,) = data["items"]
        assert item["action_id"] == "a" and item["approval_id"] == "a-1"
        assert item["deadline"].startswith("2026-01-01")
        assert item["target"] == "test" and item["execution_phase"] == "immediate"
        assert (item["revision_decided"], item["revision_total"]) == (2, 4)

        items = (await client.get(PATH)).json()["items"]
        assert len(queries) == 2
        assert [row["action_id"] for row in items] == ["a", "b", "c", "d"]
        assert items[1]["approval_id"] is None and items[1]["deadline"] is None
        assert [(row["revision_decided"], row["revision_total"]) for row in items] == [
            (2, 4),
            (2, 4),
            (0, 1),
            (0, 1),
        ]
        params = {"event_id": "e", "page_size": 2, "page": 2}
        scoped = (await client.get(PATH, params=params)).json()
        assert scoped["total"] == 3 and [row["action_id"] for row in scoped["items"]] == ["c"]
        empty = (await client.get(PATH, params={**params, "page": 3})).json()
        assert empty["items"] == [] and empty["total"] == 3
        for eid in ("hidden", "foreign", "unrelated", "missing"):
            scoped = (await client.get(PATH, params={"event_id": eid})).json()
            assert scoped["items"] == [] and scoped["total"] == 0


@pytest.mark.asyncio
async def test_pending_queue_read_gate_and_bounds(queue):
    client, principal, queries = queue
    async with client:
        for params in ({"page": 0}, {"page_size": 0}, {"page_size": 201}, {"event_id": ""}):
            assert (await client.get(PATH, params=params)).status_code == 422
        principal.roles = []
        assert (await client.get(PATH)).status_code == 403
        principal.roles = ["admin"]
        principal.tenant_id = "foreign"
        assert (await client.get(PATH)).status_code == 403
        assert not queries
        principal.tenant_id = "t"
        principal.subject = "none"
        assert (await client.get(PATH)).json()["total"] == 0
