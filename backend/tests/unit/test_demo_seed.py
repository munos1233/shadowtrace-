"""演示回放使用真实 Mock HTTP 路由、隔离数据库和投影器。"""

from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from app.db import models as m
from app.mock_xdr.api import create_app
from app.mock_xdr.state import MockXDRState


@pytest.fixture
def seed(audit_db, monkeypatch):
    path = Path(__file__).resolve().parents[3] / "scripts" / "seed_mock_xdr_and_ingest.py"
    spec = spec_from_file_location("demo_seed", path)
    module = module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "get_session_factory", lambda: audit_db)
    return module


@pytest.mark.asyncio
async def test_replay_never_resets_unrelated_watermarks(audit_db, seed):
    async with audit_db.begin() as db:
        db.add(m.SourceConnector(connector_id="lab", source_product="portlab", display_name="lab"))
        await db.flush()
        db.add(
            m.SourceCheckpoint(
                connector_id="lab",
                object_kind="log",
                stream_scope="sdk",
                cursor="continue",
                watermark={"sequence": 73},
                schema_version="2",
            )
        )
        db.add(
            m.SecurityEvent(
                event_id="outside",
                event_type="other",
                title="unrelated",
                creation_source_ref={"source_object_id": "88442201", "source_tenant_id": "other"},
            )
        )
    transport = httpx.ASGITransport(app=create_app(state=MockXDRState()))
    async with httpx.AsyncClient(transport=transport, base_url="http://mock") as client:
        summary = await seed.replay(client, seed.DEMO_SCENARIOS, bootstrap=True)
        assert len(summary["event_ids"]) == 3 and "outside" not in summary["event_ids"]
        assert summary["accepted"] == 16 and not summary["degraded"], summary
        details = summary["kind_summaries"]
        assert sum(row["accepted"] for row in details.values()) == 16
        assert all(row["object_kind"] == kind for kind, row in details.items())
        assert all(
            not {"kind_summaries", "telemetry", "budget_exhausted", "deferred_streams"} & row.keys()
            for row in details.values()
        )
        again = await seed.replay(client, seed.DEMO_SCENARIOS, bootstrap=True)
        assert again["demo_ids"] == summary["event_ids"] and not again["event_ids"]
        assert again["duplicate"] == 16
        async with audit_db() as db:
            assert len((await db.scalars(select(m.SecurityEvent))).all()) == 4
        for scenario in seed.DEMO_SCENARIOS:
            ref = seed.build_scenario(scenario, seed=42).incidents[0].reference
            assert (
                await seed.reader(client).get_object(ref.source_kind, ref.source_object_id)
            ).reference.connector_id == ref.connector_id
    async with audit_db() as db:
        row = (await db.scalars(select(m.SourceCheckpoint))).one()
        assert (row.cursor, row.watermark, row.row_version) == ("continue", {"sequence": 73}, 1)


@pytest.mark.asyncio
async def test_bootstrap_uses_bound_events_and_api_versions(audit_db, seed, monkeypatch):
    import asyncio
    from unittest.mock import AsyncMock, MagicMock

    from app.api.v1 import deps, events
    from app.core.auth import Principal, get_principal
    from app.main import app
    from app.services.event_service import EventService
    from app.services.investigation_intent_service import InvestigationIntentService

    monkeypatch.syspath_prepend(str(Path(seed.__file__).parent))
    from bootstrap_events import trigger_bundle
    from dynamic_eval_approve import ApiResponse

    transport = httpx.ASGITransport(app=create_app(state=MockXDRState()))
    async with httpx.AsyncClient(transport=transport, base_url="http://mock") as mock:
        summary = await seed.replay(mock, seed.DEMO_SCENARIOS, bootstrap=True)
    principal = Principal(
        subject="bootstrap",
        roles=["admin", "analyst", "approver", "disposition_operator"],
        tenant_id="tenant-demo",
    )
    store = AsyncMock()
    store.get_full_context.return_value = {}
    store.get.return_value = None
    service = EventService(audit_db, store, degraded_flags=MagicMock())
    intents = InvestigationIntentService(audit_db, settings=seed.get_settings())
    for dependency, value in (
        (get_principal, principal),
        (deps._get_session_factory, audit_db),
        (deps.get_event_service, service),
        (deps.get_state_machine, None),
        (deps.get_investigation_intent_service, intents),
    ):
        monkeypatch.setitem(
            app.dependency_overrides, dependency, (lambda current: lambda: current)(value)
        )
    for module in (events, deps):
        monkeypatch.setattr(module, "_get_session_factory", lambda: audit_db)
    queued = []

    async def schedule(**kwargs):
        queued.append(kwargs["task_id"])
        return kwargs["task_id"]

    monkeypatch.setattr(events, "_schedule_investigation", schedule)
    loop = asyncio.get_running_loop()
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://core"
    ) as api:

        class Local:
            def get_json(self, path):
                result = asyncio.run_coroutine_threadsafe(api.get(path), loop).result(10)
                assert result.status_code == 200, result.text
                return result.json()

            def post_json(self, path, body):
                assert body["evidence_version"] >= 1 and body["policy_version"]
                result = asyncio.run_coroutine_threadsafe(api.post(path, json=body), loop).result(
                    10
                )
                return ApiResponse(result.status_code, result.json())

        client = Local()
        bad = {**summary, "demo_sources": dict(summary["demo_sources"])}
        ids = summary["demo_ids"]
        bad["demo_sources"][ids[-1]] = bad["demo_sources"][ids[0]]
        with pytest.raises(ValueError, match="source changed"):
            await asyncio.to_thread(trigger_bundle, client, bad, report=False, response=False)
        assert not queued
        assert (
            await asyncio.to_thread(trigger_bundle, client, summary, report=False, response=False)
            == ids
        )
        assert len(set(queued)) == 3


@pytest.mark.asyncio
async def test_gold_replay_refuses_live_and_connector_collision(seed, audit_db, monkeypatch):
    settings = seed.get_settings()
    state = MockXDRState()
    transport = httpx.ASGITransport(app=create_app(state=state))
    async with httpx.AsyncClient(transport=transport, base_url="http://mock") as client:
        with monkeypatch.context() as patch:
            patch.setattr(
                seed,
                "get_settings",
                lambda: settings.model_copy(update={"simulation_enabled": False}),
            )
            with pytest.raises(ValueError, match="mock-only"):
                await seed.replay(client, seed.DEMO_SCENARIOS[:1])
            assert state.scenario is None
        async with audit_db.begin() as db:
            db.add(
                m.SourceConnector(
                    connector_id="conn-disposition",
                    source_product="portlab",
                    display_name="live",
                    connector_metadata={"ingestion_adapter": "portlab"},
                )
            )
        with pytest.raises(ValueError, match="connector"):
            await seed.replay(client, seed.DEMO_SCENARIOS[:1])
        async with audit_db() as db:
            row = await db.get(m.SourceConnector, "conn-disposition")
            assert row.source_product == "portlab" and row.display_name == "live"
            assert not (await db.scalars(select(m.SecurityEvent))).all()


async def test_eventtype8_snapshots_replay_without_mixing_seeds(seed, monkeypatch):
    monkeypatch.syspath_prepend(str(Path(seed.__file__).parent))
    from dynamic_eval_profiles import EVENTTYPE8_SCENARIOS

    transport = httpx.ASGITransport(app=create_app(state=MockXDRState()))
    ids = set()
    async with httpx.AsyncClient(transport=transport, base_url="http://mock") as client:
        for name in EVENTTYPE8_SCENARIOS:
            summary = await seed.replay(client, [name], closed_loop=True, instance=2)
            assert len(summary["event_ids"]) == 1 and summary["demo_ids"] == summary["event_ids"]
            ids.update(summary["event_ids"])
        assert len(ids) == 8
        duplicate = await seed.replay(client, [name], closed_loop=True, instance=2)
        assert not duplicate["event_ids"] and duplicate["demo_ids"] == summary["demo_ids"]
