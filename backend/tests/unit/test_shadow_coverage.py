"""双板复审中的空批掩盖失败、弱上下文前缀膨胀和签发源授权。"""

import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi import HTTPException, Response
from sqlalchemy import func, select

from app.api.v1 import connectors
from app.audit_export.contract import object_digest
from app.core.probe_access import probe_access_policy
from app.db import models as m
from app.ingestion.trusted_audit import source_health
from app.services import correlation_health, correlation_worker, shadow_governance
from app.services.cross_context import fingerprint
from app.services.sequence_shadow_follow import catch_up_sequence_shadow
from tests.unit import test_p1_3_sequence_shadow as sh
from tests.unit.test_soc_operations import policy

shadow_db = sh.shadow_db
pytestmark = pytest.mark.asyncio


async def test_empty_ticks_unrelated_progress_and_exact_restart_recovery(shadow_db):
    login, access = sh.GEO.sequence_steps
    async with shadow_db() as db, db.begin():
        db.add(sh._package("tied", [sh._rule(sh.GEO, max_scan=2)]))
        for key, step in (("x", login), ("y", access)):
            db.add(sh._observation(key, 0, step, user="alice"))
    for _ in range(3):
        await correlation_worker.drain_once(shadow_db, tick=True)
        async with shadow_db() as db:
            result = await correlation_health.snapshot(db, sh.TENANT)
            assert result["input_queue_status"] == "caught_up"
            assert result["status"] != "caught_up"
            state = result["shadow_governance"]
            assert state["unresolved_error_count"] == state["retryable_error_count"] == 1
            assert not state["coverage_complete"] and state["last_success_at"] is None
    assert state["last_run_empty"]
    async with shadow_db() as db, db.begin():
        db.add(sh._package("other", [sh._rule(sh.GEO, scope="other")]))
        db.add(sh._observation("a", 1, login, scope="other", user="alice"))
    await correlation_worker.drain_once(shadow_db, tick=True)
    async with shadow_db() as db:
        health = await shadow_governance.snapshot(db, sh.TENANT)
        assert health["gaps"][0]["package_id"] == "tied"
        assert health["last_success_window"]["scope"] == "other"
        assert not (await shadow_governance.snapshot(db, "foreign"))["gaps"]
    await shadow_db.kw["bind"].dispose()
    await catch_up_sequence_shadow(shadow_db, now=datetime.now(UTC) + timedelta(minutes=1))
    async with shadow_db() as db:
        final = await shadow_governance.snapshot(db, sh.TENANT)
        assert final["resolved_error_count"] == 1 and final["coverage_complete"]
        assert not await db.scalar(select(m.CandidateDetection))


async def test_weak_members_incremental_paging_and_retraction(shadow_db):
    login, access = sh.GEO.sequence_steps
    async with shadow_db() as db, db.begin():
        db.add(sh._package("weak", [sh._rule(sh.GEO, max_scan=3)]))
    for i in range(1, 21):
        async with shadow_db() as db, db.begin():
            db.add(sh._observation(str(i), i, login if i % 2 else access, user=f"u{i}"))
        await catch_up_sequence_shadow(shadow_db)
        if i in (5, 10, 20):
            async with shadow_db() as db:
                note = (await db.scalars(select(m.SequenceWeakContext))).one()
                assert note.reference_count == i and len(note.observation_ids) == min(i, 16)
                assert not await db.scalar(select(m.CandidateDetection))
    async with shadow_db() as db:
        state = await shadow_governance.snapshot(db, sh.TENANT)
        assert state["stored_members"] == state["weak_reference_count"] == 20
        assert state["weak_context_count"] == 1
        first = await shadow_governance.weak_page(db, sh.TENANT, note.note_id, None, 12)
        last = await shadow_governance.weak_page(db, sh.TENANT, note.note_id, first["next"], 12)
        assert first["observation_ids"] + last["observation_ids"] == [str(i) for i in range(1, 21)]
        assert not last["next"]
        assert await shadow_governance.weak_page(db, "foreign", note.note_id, None, 10) is None
    async with shadow_db() as db, db.begin():
        change = sh._observation("replace", 21, {"action": "fork"}, user="u1")
        change.supersedes_observation_id = "1"
        db.add(change)
    await catch_up_sequence_shadow(shadow_db)
    async with shadow_db() as db:
        assert (await db.get(m.SequenceWeakContext, note.note_id)).reference_count == 19
        assert await db.scalar(select(func.count()).select_from(m.SequenceWeakMember)) == 19


async def test_source_health_without_cases_scope_delay_and_revocation(
    shadow_db, tmp_path, monkeypatch
):
    reader, *_ = policy(tmp_path, monkeypatch)
    monkeypatch.setattr(connectors, "get_session_factory", lambda: shadow_db)
    monkeypatch.delenv("SOC_TRUSTED_AUDIT_FILE", raising=False)
    blank = await connectors.probe_audit_health("board", reader, Response())
    assert blank["status"] == "unconfigured" and len(blank["sources"]) == 3
    registry = tmp_path / "trusted.json"
    config = dict(
        tenant_id="ohos",
        key_hex="ab" * 32,
        products=["account_audit", "business_audit"],
        devices=["board", "hidden"],
        expected_interval_seconds=300,
    )
    registry.write_text(
        json.dumps(
            {
                "issuer": config,
                "silent": {
                    **config,
                    "products": ["upload_audit"],
                    "expected_interval_seconds": None,
                },
            }
        )
    )
    monkeypatch.setenv("SOC_TRUSTED_AUDIT_FILE", str(registry))
    now = datetime.now(UTC)
    async with shadow_db() as db, db.begin():
        for i, (device, product, age, lag) in enumerate(
            (
                ("board", "account_audit", 10, 5),
                ("board", "account_audit", 3900, 3900),
                ("board", "business_audit", 3600, 0),
                ("hidden", "business_audit", 1, 0),
            )
        ):
            obs = sh._observation(f"a{i}", 0, sh.GEO.sequence_steps[0])
            obs.source_tenant_id, obs.source_product = "ohos", product
            obs.source_kind, obs.source_object_type = "log", "trusted-audit-v1"
            obs.connector_id = "ta-" + object_digest("ohos", "issuer", product)
            obs.normalized_attributes = dict(
                audit_issuer="issuer", trusted_device_fingerprint=fingerprint(device)
            )
            obs.observed_at = now - timedelta(seconds=age)
            obs.ingested_at = obs.observed_at + timedelta(seconds=lag)
            db.add(obs)
    response = Response()
    data = await connectors.probe_audit_health("board", reader, response)
    assert response.headers["Cache-Control"] == "private, no-store"
    assert "hidden" not in json.dumps(data) and "pipeline" not in data
    sources = data["sources"]
    assert sources["account_audit"]["status"] == "delayed"
    assert sources["business_audit"]["devices"][0]["gap_since"]
    assert sources["upload_audit"]["status"] == "not_observed"
    assert not sources["upload_audit"]["devices"][0]["gap_since"]
    async with shadow_db() as db:
        summary = await source_health(db, probe_access_policy())
        assert "devices" not in summary["sources"]["account_audit"]
    with pytest.raises(HTTPException) as exc:
        await connectors.probe_audit_health("hidden", reader, Response())
    assert exc.value.status_code == 404
    calls = iter((probe_access_policy(), None))
    monkeypatch.setattr(connectors, "probe_access_policy", lambda: next(calls))
    with pytest.raises(HTTPException) as exc:
        await connectors.probe_audit_health("board", reader, Response())
    assert exc.value.status_code == 403


async def test_weak_horizon_and_host_cap_preserve_strong_match(shadow_db, monkeypatch):
    from app.services import shadow_weak

    monkeypatch.setattr(shadow_weak, "WINDOW_LIMIT", 2)
    login, read = sh.GEO.sequence_steps
    async with shadow_db() as db, db.begin():
        db.add(sh._package("cap", [sh._rule(sh.GEO)]))
        for i in range(6):
            row = sh._observation(f"row{i}", i, login, user=str(i))
            row.entity_refs[-1]["entity_id"] = f"host{i // 2}"
            db.add(row)
        db.add(sh._observation("match", 10, read, user="0"))
    await catch_up_sequence_shadow(shadow_db)
    async with shadow_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.CandidateDetection)) == 1
        assert len((await db.scalar(select(m.SequenceShadowCursor))).weak_windows) <= 2
    async with shadow_db() as db, db.begin():
        db.add(sh._observation("future", 86400 * 31, login, user="f"))
    await catch_up_sequence_shadow(shadow_db, now=sh.START + timedelta(days=32))
    async with shadow_db() as db:
        assert await db.scalar(select(func.count()).select_from(m.SequenceWeakMember)) == 1
        assert not await db.scalar(select(m.SequenceWeakContext))
        assert await db.scalar(select(m.CandidateDetection))


async def test_ops_and_device_read_are_separate(shadow_db, monkeypatch, tmp_path):
    import httpx
    from fastapi import Depends, FastAPI

    from app.api.v1 import health, incidents, probe_scope
    from app.core.auth import get_principal

    reader, *_ = policy(tmp_path, monkeypatch)
    app = FastAPI(dependencies=[Depends(probe_scope.enforce_probe_scope)])
    for router in (health.router, connectors.router, incidents.router):
        app.include_router(router, prefix="/api/v1")

    async def principal(request):
        return reader

    monkeypatch.setattr(probe_scope, "get_principal", principal)
    app.dependency_overrides[get_principal] = lambda: reader
    app.dependency_overrides[incidents._get_session_factory] = lambda: shadow_db
    monkeypatch.setattr(connectors, "get_session_factory", lambda: shadow_db)
    monkeypatch.delenv("SOC_TRUSTED_AUDIT_FILE", raising=False)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test/api/v1/"
    ) as client:
        assert (await client.get("connectors/board/audit-health")).status_code == 200
        assert (await client.get("connectors/hidden/audit-health")).status_code == 404
        coverage = await client.get("incidents/behavior-coverage")
        assert coverage.status_code == 200
        assert coverage.json()["transfer_judgment"] == "当前无法判断成功外传"
        assert (await client.get("incidents/file-activity")).status_code == 200
        assert (await client.get("incidents/file-activity?device=hidden")).status_code == 404
        assert (await client.get("ops/correlation/weak/sample")).status_code == 403
        assert (await client.get("ops/correlation")).status_code == 403


async def test_version_separation_and_restart(shadow_db, tmp_path, monkeypatch):
    from app.adapters.ohos_probe import server
    from tests.unit.test_ohos_probe_timeline import frame

    device = "rk3568-3.2"
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    path = str(tmp_path / "state.json")
    manager = server.OhosProbeSessionManager(state_path=path)
    heartbeat = dict(
        msgType="HEARTBEAT",
        deviceId=device,
        osVersion="7.0.0.39",
        iocVersion="rules-v1",
        schemaVersion="1.0",
    )
    assert (await manager.handle_message(heartbeat))["status"] == "ok"
    assert not manager.get_session(device).probe_build_version
    await manager.handle_message({**heartbeat, "probeBuildVersion": "release-9"})
    await manager.handle_message({**frame("old", device=device), "osVersion": "3.2"})
    # 按网关关闭流程冲刷合并写，避免靠每个心跳同步写全量状态。
    assert manager.get_session(device).os_version == "7.0.0.39"
    manager.flush_state()
    restored = server.OhosProbeSessionManager(state_path=path)
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: restored)
    from app.core.auth import Principal
    from app.core.config import get_settings

    roster = await connectors.list_connectors(Principal(subject="ops"), Response(), get_settings())
    item = next(
        r
        for r in roster.items
        if r.connector_id == device
    )
    assert (item.os_version, item.probe_build_version) == ("7.0.0.39", "release-9")


async def test_flat_image_default_and_explicit_state_path(monkeypatch):
    from app.adapters.ohos_probe import server

    monkeypatch.setattr(server, "__file__", "/app/app/adapters/ohos_probe/server.py")
    monkeypatch.delenv("OHOS_PROBE_STATE_PATH", raising=False)
    assert server.runtime_state_path() == "/app/data/probe-state/sessions.json"
    monkeypatch.setenv("OHOS_PROBE_STATE_PATH", "/custom/sessions.json")
    assert server.runtime_state_path() == "/custom/sessions.json"


async def test_no_evidence_commands_need_no_catalog(shadow_db, monkeypatch, tmp_path):
    from app.adapters.ohos_probe import server

    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "device.json"))
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    monkeypatch.setattr(connectors, "get_session_factory", lambda: shadow_db)
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)

    def unavailable(*args):
        raise AssertionError("普通事件不应读取取证目录")

    monkeypatch.setattr(type(manager.evidence_ledger), "held_artifacts", unavailable)
    assert not await connectors._probe_receipt_views("board", event_id="unrelated")
