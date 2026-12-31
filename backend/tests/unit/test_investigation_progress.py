"""用真实 ASGI 响应驱动前端回放。数据库、Redis 由隔离测试环境提供。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

from app.api.v1 import deps, events
from app.core.auth import Principal, get_principal
from app.core.config import Settings, get_settings
from app.db import models as orm
from app.main import app
from app.services import event_service
from app.services import investigation_intent_service as intents
from app.services.event_service import EventService
from tests.unit.test_auto_admission import _mock_item

FIXTURE = Path(__file__).resolve().parents[3] / "frontend/tests/fixtures/investigation.json"


async def _setup(db, monkeypatch, mode):
    cfg = Settings(
        _env_file=None,
        APP_ENV="development",
        SIMULATION_ENABLED=True,
        SOURCE_MODE="mock_xdr",
        TASK_MODE=mode,
        TOOL_MODE="mock",
        DISPOSITION_MODE="mock_xdr",
        DISPOSITION_ADAPTER_KIND="mock",
        LLM_MODE="mock",
        LLM_API_BASE_URL="",
        LLM_PRIMARY_MODEL="mock-model",
        LLM_FALLBACK_MODELS="",
        LLM_MODEL_PRICES={},
        ORCHESTRATION_MODE="analysis_only",
        AUTO_RESPONSE_ENABLED=False,
        DATABASE_URL=os.environ["DATABASE_URL"],
        REDIS_URL=os.environ["REDIS_URL"],
    )
    actor = Principal(subject="analyst", tenant_id="lab", roles=["analyst"])
    event_id = "evt-mode-" + mode
    store = AsyncMock()
    store.get_full_context.return_value = {}
    store.get.return_value = None
    svc = EventService(db, store, degraded_flags=MagicMock())
    # 保留完整操作目录契约，使用真实的入库、主来源及证据发布流程构造样本。
    monkeypatch.setattr(event_service, "get_settings", lambda: cfg)
    monkeypatch.setattr(event_service, "new_event_id", lambda identity, occurred: event_id)
    source = _mock_item(event_id)
    source.reference.connector_id = "lab-source"
    source.title = "Investigation test"
    result = await svc.ingest_source_object(source)
    assert result.event_id == event_id
    ledger = intents.InvestigationIntentService(db, settings=cfg)
    for target, provider in (
        (get_principal, lambda: actor),
        (get_settings, lambda: cfg),
        (deps.get_event_service, lambda: svc),
        (deps.get_state_machine, lambda: None),
        (deps.get_investigation_intent_service, lambda: ledger),
        (deps._get_session_factory, lambda: db),
    ):
        monkeypatch.setitem(app.dependency_overrides, target, provider)
    monkeypatch.setattr(events, "get_settings", lambda: cfg)
    monkeypatch.setattr(events, "_get_session_factory", lambda: db)
    monkeypatch.setattr(deps, "_get_session_factory", lambda: db)
    monkeypatch.setattr(intents, "new_intent_id", lambda: "iin-fixture-" + mode)

    # 固定调度时点，分别在首次入队、重试和终态重新开会话查询。
    async def deferred(**kw):
        return kw["task_id"]

    monkeypatch.setattr(events, "_schedule_investigation", deferred)
    return event_id, actor, cfg, ledger


async def _read(client, path):
    resp = await client.get("/api/v1" + path)
    assert resp.status_code == 200, resp.text
    assert "no-store" in resp.headers["cache-control"]
    return resp.json()


@pytest.mark.asyncio
async def test_live_api_progress_contract(audit_db, monkeypatch):
    result = {}
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="https://local.test"
    ) as c:
        for mode in ["background", "celery"]:
            eid, actor, cfg, _ = await _setup(audit_db, monkeypatch, mode)
            health = await c.get("/api/v1/health")
            assert health.status_code == 200 and health.json() == {"status": "ok"}, health.text
            result["health"] = health.json()
            assert (await c.get("/api/v1/ops/health")).status_code == 403
            path = "/events/" + eid
            view = await _read(c, path + "/investigation-capability")
            assert view["task_mode"] == mode and view["can_analyze"] and not view["active_task"]
            body = {k: view[k] for k in ["evidence_version", "policy_version"]}
            body.update(generate_report=False, include_response_execution=False)
            response = await c.post("/api/v1" + path + "/investigate", json=body)
            assert response.status_code == 202, response.text
            accepted = response.json()
            assert accepted["task_mode"] == mode and accepted["revision"] == 1
            reader = "/investigation-intents/" + accepted["intent_id"]
            task_url = "/tasks/" + accepted["task_id"]
            pending = await _read(c, reader)
            assert pending["state"] == "PENDING" and pending == await _read(c, task_url)
            blocked = await _read(c, path + "/investigation-capability")
            assert blocked["active_task"] == pending and not blocked["can_analyze"]
            assert (await c.post("/api/v1" + path + "/investigate", json=body)).json() == accepted
            entries = {"capability": view, "accepted": accepted}
            previous = accepted["task_id"]
            for status in (
                ["started", "retry", "terminal"] if mode == "celery" else ["started", "terminal"]
            ):
                async with audit_db() as db, db.begin():
                    row = await db.get(orm.InvestigationIntent, accepted["intent_id"])
                    event = await db.get(orm.SecurityEvent, eid)
                    if status == "retry":
                        row.revision += 1
                        row.broker_task_id = intents.deterministic_investigation_task_id(
                            row.intent_id, row.revision
                        )
                    row.status = status
                    event.status = "reporting" if status == "terminal" else "triaging"
                progress = await _read(c, reader)
                assert progress["intent_status"] == status
                assert (
                    progress["state"]
                    == {"started": "STARTED", "retry": "RETRY", "terminal": "SUCCESS"}[status]
                )
                assert progress == await _read(c, "/tasks/" + progress["task_id"])
                if status == "retry":
                    assert progress["task_id"] != previous and progress["revision"] == 2
                    assert (await c.get("/api/v1" + task_url)).status_code == 404
                entries[status] = progress
            assert (await _read(c, path + "/investigation-capability"))["active_task"] is None
            # 历史事件仅有创建出处或未回填证据时，同一 API 仍可读，处置目录必须关闭。
            async with audit_db() as db, db.begin():
                historical = await db.get(orm.SecurityEvent, eid)
                historical.evidence_digest = historical.published_source_version = None
            historical_view = await _read(c, path + "/investigation-capability")
            assert historical_view["can_review_evidence"]
            assert not historical_view["response_operations"]
            assert not historical_view["can_propose_response"]
            cfg.task_mode = "background" if mode == "celery" else "celery"
            assert (await _read(c, reader))["task_mode"] == mode
            actor.tenant_id = "another"
            for denied in [
                path + "/investigation-capability",
                reader,
                "/tasks/" + entries["terminal"]["task_id"],
            ]:
                assert (await c.get("/api/v1" + denied)).status_code == 404
            result[mode] = entries

    assert result == json.loads(FIXTURE.read_text())
