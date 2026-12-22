"""P0 逐步回执、查询范围和生产身份边界回归。"""

import hashlib
import json
from datetime import UTC, datetime

import httpx
import pytest
from test_ohos_probe_dispatch import _approved, _service
from test_ohos_probe_dispatch import dispatch_db as dispatch_db
from test_ohos_probe_tls import DEVICE, signed
from test_ohos_probe_tls import authentication as authentication

from app.adapters.ohos_probe.command import canonical_json, verify_command_receipt
from app.adapters.ohos_probe.receipt_validation import assess_receipt
from app.adapters.ohos_probe.receipt_view import receipt_view
from app.adapters.ohos_probe.server import OhosProbeSessionManager
from app.core.config import get_settings
from app.core.probe_access import probe_dispatch_allowed
from app.db import models as orm
from app.main import app
from app.models.enums import WritebackStatus
from app.models.side_effect_convergence import (
    OutstandingSideEffectView,
    SideEffectConvergenceSummary,
)
from app.models.workflow import TransitionContext, validate_closed_gate


def _step(operation, *, success=True):
    return {
        "op": operation["op"],
        "success": success,
        "readbackVerified": success,
        "targetDigest": hashlib.sha256(canonical_json(operation).encode()).hexdigest(),
    }


def _receipt(*steps, success=True):
    return {
        "msgType": "COMMAND_RECEIPT",
        "commandId": "cmd-test",
        "allSucceeded": success,
        "results": list(steps),
    }


def test_wrong_operation_sequence_target_and_partial_results():
    isolate = {"op": "ISOLATE_HOST", "params": {}}
    query = {"op": "GET_HOST_ISOLATION", "params": {}}
    assert verify_command_receipt(_receipt(_step(query)), expected_operation=isolate) == (
        False,
        "operation_mismatch",
    )
    a = {"op": "SET_MUTE_POLICY", "params": {"callerType": "MICROPHONE", "isMute": True}}
    b = {"op": "SET_DISABLE_POLICY", "params": {"permissionName": "perm", "isDisable": True}}
    body = {"operations": [a, b]}
    for receipts in (
        (_step(b), _step(a)),
        (_step(a),),
        (_step(a), _step(a)),
        (_step(a), _step(b), _step(b)),
    ):
        status, _, _ = assess_receipt(_receipt(*receipts), body, "cmd-test")
        assert status is WritebackStatus.UNKNOWN
    wrong_target = dict(_step(a), targetDigest="0" * 64)
    assert assess_receipt(_receipt(wrong_target, _step(b)), body, "cmd-test")[:2] == (
        WritebackStatus.UNKNOWN,
        "target_mismatch",
    )
    no_target = {k: v for k, v in _step(a).items() if k != "targetDigest"}
    assert assess_receipt(_receipt(no_target, _step(b)), body, "cmd-test")[:2] == (
        WritebackStatus.UNKNOWN,
        "target_proof_missing",
    )
    status, _, steps = assess_receipt(
        _receipt(_step(a), _step(b, success=False), success=False), body, "cmd-test"
    )
    assert status is WritebackStatus.PARTIAL
    assert [step["execution_status"] for step in steps] == ["verified", "failed"]
    assert (
        assess_receipt(_receipt(_step(a), _step(b)), body, "cmd-test")[0]
        is WritebackStatus.CONFIRMED
    )


def test_rollback_and_evidence_availability_are_independent():
    a = {"op": "SET_MUTE_POLICY", "params": {"callerType": "MICROPHONE", "isMute": True}}
    saved = {"op": "ROLLBACK_SET_MUTE_POLICY", "success": False, "readbackVerified": False}
    status, _, steps = assess_receipt(
        _receipt(_step(a, success=False), saved, success=False), {"operations": [a]}, "cmd-test"
    )
    assert (
        status is WritebackStatus.UNKNOWN and steps[1]["execution_status"] == "rollback_unverified"
    )
    record = {
        "verified": True,
        "command_id": "cmd-test",
        "results": [
            {
                "op": "COLLECT_EVIDENCE",
                "success": True,
                "readback_verified": True,
                "evidence": {"artifactId": "a" * 64},
            },
        ],
    }
    for connected, allowed, expected in (
        (True, False, "access_required"),
        (False, True, "device_offline"),
        (True, True, "device_reported"),
    ):
        projection = receipt_view(record, {}, connected=connected, now_ms=100, may_download=allowed)
        assert projection["results"][0]["evidence_availability"] == expected
        assert projection["results"][0]["latest_readback"]["status"] == "not_applicable"


def test_manual_probe_close_keeps_report_and_real_side_effect_gates():
    from app.core.errors import InvalidStateTransitionError

    settled = SideEffectConvergenceSummary(event_id="event-1")
    confirmed = TransitionContext(
        report_exists=True,
        disposition_policy="required",
        local_probe_close=True,
        side_effect_convergence=settled,
    )
    validate_closed_gate(confirmed)
    with pytest.raises(InvalidStateTransitionError):
        validate_closed_gate(confirmed.model_copy(update={"report_exists": False}))
    with pytest.raises(InvalidStateTransitionError):
        validate_closed_gate(confirmed.model_copy(update={"local_probe_close": False}))
    in_flight = OutstandingSideEffectView(
        action_id="native-action",
        action_status="executing",
        scope="gate_applicable",
        execution_phase="immediate",
        writeback_applicable=False,
        plan_revision=1,
        blocking_reason="outbox_undelivered",
    )
    pending = settled.model_copy(
        update={
            "gate_applicable_outstanding_count": 1,
            "outstanding_actions": [in_flight],
        }
    )
    with pytest.raises(InvalidStateTransitionError):
        validate_closed_gate(confirmed.model_copy(update={"side_effect_convergence": pending}))


@pytest.mark.asyncio
async def test_scope_http_and_gateway(dispatch_db, tmp_path, monkeypatch):
    db = dispatch_db
    from app.api.v1 import connectors, probe_scope
    from app.core import probe_access, socketio_events

    for key in ("a", "b", "foreign"):
        await _approved(db, key)
    await _service(db, OhosProbeSessionManager()).process_ready_outboxes(limit=10)
    async with db() as session, session.begin():
        for key, updates in (
            ("b", {"connector_id": "board-b"}),
            ("foreign", {"source_tenant_id": "other"}),
        ):
            event = await session.get(orm.SecurityEvent, f"event-{key}")
            event.creation_source_ref = {**event.creation_source_ref, **updates}
        session.add(
            orm.ApprovalRecordORM(
                # _approved 已创建第 1 轮，当前主体的决定属于下一轮。
                approval_id="approval-a",
                approval_cycle=2,
                event_id="event-a",
                action_id="action-a",
                plan_revision=1,
                required_level="L3",
                decision="require_approval",
                operator="alice",
                decided_at=datetime.now(UTC),
                detail={"idempotency": {"operation": "approve"}},
            )
        )

    path = tmp_path / "access.json"
    path.write_text(
        json.dumps(
            {
                "tenant_id": "ohos",
                "devices": [DEVICE, "board-b"],
                "subjects": {
                    "alice": {"read": [DEVICE], "respond": [DEVICE], "evidence": [DEVICE]},
                    "bob": {"read": ["board-b"]},
                },
            }
        )
    )
    monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(path))
    monkeypatch.setenv("TRUSTED_AUTH_PROXY_ENABLED", "true")
    monkeypatch.setenv("TRUSTED_PROXY_ALLOWLIST", "127.0.0.2")
    get_settings.cache_clear()
    monkeypatch.setattr(probe_scope, "get_session_factory", lambda: db)
    monkeypatch.setattr(probe_access, "get_session_factory", lambda: db)
    monkeypatch.setattr(connectors, "get_session_factory", lambda: db)
    manager = OhosProbeSessionManager()
    await manager.register_connection(DEVICE, None, conn_token="a")
    await manager.register_connection("board-b", None, conn_token="b")
    monkeypatch.setattr(
        "app.adapters.ohos_probe.server.get_ohos_probe_session_manager", lambda: manager
    )
    headers = {
        "X-Auth-Subject": "alice",
        "X-Auth-Roles": "approver,admin",
        "X-Auth-Tenant-Id": "ohos",
    }
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.9", 80)), base_url="http://test"
    ) as client:
        assert (await client.get("/api/v1/live")).json() == {"status": "ok"}
        assert (await client.get("/api/v1/connectors", headers=headers)).status_code == 401
        assert (await client.get("/api/v1/ops/health")).status_code == 401
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("127.0.0.2", 80)),
        base_url="http://test",
        headers=headers,
    ) as client:
        fleet = await client.get("/api/v1/connectors")
        assert fleet.status_code == 200
        assert [item["connector_id"] for item in fleet.json()["items"]] == [DEVICE]
        assert (await client.get("/api/v1/connectors/board-b/receipts")).status_code == 404
        assert (await client.get("/api/v1/events/event-foreign")).status_code == 404
        assert (await client.get("/api/v1/events/event-b/dispositions")).status_code == 404
        assert (
            await client.post("/api/v1/actions/action-b/approve", json={"comment": "scope"})
        ).status_code == 404
        artifact = "a" * 64
        assert (
            await client.post(
                f"/api/v1/connectors/{DEVICE}/receipts/cmd/artifacts/{artifact}/download"
            )
        ).status_code == 404
        # F1：签名清单在策略部署下可用且按 read grants 过滤；legal-hold 需 evidence 授权。
        art_device, art_board = "b" * 64, "c" * 64
        digest = "d" * 64
        manager.evidence_ledger.register(art_device, DEVICE, "cmd-1", 1024, digest, 1_000)
        manager.evidence_ledger.register(art_board, "board-b", "cmd-2", 2048, digest, 1_000)
        manifest = await client.get("/api/v1/connectors/evidence-manifest")
        assert manifest.status_code == 200
        body = manifest.json()["manifest"]
        assert [e["device"] for e in body["artifacts"]] == [DEVICE]
        assert body["usedBytes"] == 1024 and body["signature"]
        assert manifest.json()["space"]["used_bytes"] == 1024
        assert manifest.json()["space"]["artifacts"] == 1
        bob_headers = {
            "X-Auth-Subject": "bob", "X-Auth-Roles": "analyst", "X-Auth-Tenant-Id": "ohos",
        }
        bob_manifest = await client.get("/api/v1/connectors/evidence-manifest", headers=bob_headers)
        assert bob_manifest.status_code == 200
        assert bob_manifest.json()["space"]["used_bytes"] == 2048
        assert bob_manifest.json()["space"]["artifacts"] == 1
        assert [e["device"] for e in bob_manifest.json()["manifest"]["artifacts"]] == ["board-b"]
        assert (
            await client.get(
                "/api/v1/connectors/evidence-manifest", headers={"X-Auth-Tenant-Id": "other"}
            )
        ).status_code == 403
        hold = await client.post(f"/api/v1/connectors/{DEVICE}/evidence/{art_device}/legal-hold")
        assert hold.status_code == 200 and hold.json()["legal_hold"] is True
        assert (
            await client.post(f"/api/v1/connectors/board-b/evidence/{art_board}/legal-hold")
        ).status_code == 404
        assert (
            await client.post(
                f"/api/v1/connectors/board-b/evidence/{art_board}/legal-hold", headers=bob_headers
            )
        ).status_code == 404  # bob 有 read 无 evidence，保全属证据能力
        assert (await client.get("/api/v1/ops/health")).status_code == 403
        assert (
            await client.get("/api/v1/connectors", headers={"X-Auth-Tenant-Id": "other"})
        ).status_code == 403
        denied_origin = await client.post(
            "/api/v1/actions/action-a/approve",
            json={"comment": "scope"},
            headers={"Origin": "https://foreign.example", "Cookie": "fixture=cookie"},
        )
        assert denied_origin.status_code == 403
    from app.core.auth import Principal, can_join_global_broadcast

    alice = Principal(subject="alice", roles=["admin"], tenant_id="ohos")
    assert not can_join_global_broadcast(alice)
    assert not await socketio_events._event_readable("event-b", alice)
    async with db() as session:
        event = await session.get(orm.SecurityEvent, "event-a")
        assert await probe_dispatch_allowed(
            session, "event-a", "action-a", 1, DEVICE, event.creation_source_ref
        )
        assert not await probe_dispatch_allowed(
            session, "event-a", "action-a", 2, DEVICE, event.creation_source_ref
        )
        assert not await probe_dispatch_allowed(
            session, "event-a", "action-b", 1, DEVICE, event.creation_source_ref
        )
    assert (
        await manager.handle_message(
            json.loads(
                signed(
                    {
                        "msgType": "HEARTBEAT",
                        "deviceId": "unenrolled",
                    }
                )
            )
        )
    )["reason"] == "unknown_device"


@pytest.mark.asyncio
async def test_live_scope_revocation_before_emit(dispatch_db, tmp_path, monkeypatch):
    """两个本机管理器共享 PG 归属和策略，使用真实订阅及派发，截获最终写包。"""
    from unittest.mock import AsyncMock

    from app.api.v1 import deps
    from app.core import probe_access, socketio_events, socketio_manager
    from app.core.auth import Principal
    from app.core.event_bus import EventBus
    from app.core.socketio_events import SOCKETIO_NAMESPACE
    from app.core.socketio_manager import SocketIOManager
    from app.services.context_service import EventContextStore
    from app.services.degraded_flag_service import DegradedFlagService
    from app.services.event_service import EventService
    from tests.unit.test_ohos_probe_user_session import _MemoryRedis

    event = "evt-20261213-0123456789abcdef0123456789abcdef"
    ref = dict(
        source_product="ohos_edr_probe",
        source_tenant_id="ohos",
        connector_id=DEVICE,
        source_kind="alert",
        source_object_id="source",
    )
    async with dispatch_db() as db, db.begin():
        db.add(
            orm.SecurityEvent(
                event_id=event,
                event_type="A1_PROCESS",
                status="new",
                title="test",
                creation_source_ref=ref,
            )
        )
    # 用实际创建事件的发布载荷贯通两台管理器，避免手写合规 payload 掩盖契约漂移。
    redis = _MemoryRedis()
    redis.publish = AsyncMock()
    store = EventContextStore(redis, dispatch_db)
    service = EventService(
        dispatch_db, store, degraded_flags=DegradedFlagService(store, dispatch_db),
        event_bus=EventBus(redis),
    )
    async with dispatch_db() as db:
        created = await db.get(orm.SecurityEvent, event)
    await service._post_create_side_effects(created, force_context_refresh=True, publish_event=True)
    await service._post_create_side_effects(created, force_context_refresh=False, publish_event=False)
    redis.publish.assert_awaited_once()
    channel, message = redis.publish.await_args.args
    assert channel == f"shadowtrace:events:{event}"
    assert json.loads(message)["payload"] == {
        "event_id": event, "event_type": created.event_type, "severity": created.severity,
        "source_product": ref["source_product"], "created_at": created.created_at.isoformat(),
    }
    monkeypatch.setattr(probe_access, "get_session_factory", lambda: dispatch_db)
    path = tmp_path / "socket-policy.json"
    monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(path))

    def install(grant):
        new = path.with_suffix(".new")
        new.write_text(
            json.dumps(
                {
                    "tenant_id": "ohos",
                    "devices": [DEVICE, "other"],
                    "subjects": {"alice": {"read": grant}, "bob": {"read": [DEVICE]}},
                }
            )
        )
        new.replace(path)

    install([DEVICE])
    monkeypatch.setattr(socketio_manager, "_active_manager", None)
    namespace = SOCKETIO_NAMESPACE

    class EventLookup:
        async def get_event(self, event_id):
            async with dispatch_db() as db:
                return await db.get(orm.SecurityEvent, event_id)

    monkeypatch.setattr(deps, "get_event_service", AsyncMock(return_value=EventLookup()))

    async def create_manager():
        manager = SocketIOManager(AsyncMock())
        sio = manager.sio
        sent = AsyncMock()
        monkeypatch.setattr(manager, "_increment_sequence", AsyncMock(return_value=1))
        monkeypatch.setattr(sio, "_send_eio_packet", sent)
        sids = {}
        for name in ("alice", "bob"):
            sid = await sio.manager.connect(name, namespace)
            sids[name] = sid
            principal = Principal(subject=name, roles=["analyst"], tenant_id="ohos")
            manager._sessions.register(sid, principal, None)
            await sio.handlers[namespace]["subscribe"](sid, {"event_id": event})
            assert f"event:{event}" in sio.rooms(sid, namespace=namespace)
        return manager, sent, sids

    instances = [await create_manager(), await create_manager()]

    async def check_delivery(expected):
        for manager, sent, _ in instances:
            sent.reset_mock()
            await manager._dispatch(channel.encode(), message)
            received = [c.args[0] for c in sent.await_args_list if event in str(c.args[1].data)]
            assert sorted(received) == sorted(expected)

    await check_delivery({"alice", "bob"})
    path.write_text("{")
    await check_delivery(set())
    install([DEVICE])
    # 读取数据库期间变更策略时，本次推送必须取消。
    async def replace_during_lookup(keys):
        result = await probe_access.subscription_sources(keys)
        install([DEVICE])
        return result

    with monkeypatch.context() as patch:
        patch.setattr(socketio_events, "subscription_sources", replace_during_lookup)
        await check_delivery(set())
    install(["other"])
    await check_delivery({"bob"})
    for manager, _, sids in instances:
        assert manager._sessions.get(sids["alice"]) is None
        assert not manager.sio.manager.is_connected(sids["alice"], namespace)
    # 设备撤权后再次授权不会重新订阅。归属变更也须在定时复核时移除。
    install([DEVICE])
    await check_delivery({"bob"})
    async with dispatch_db() as db, db.begin():
        row = await db.get(orm.SecurityEvent, event)
        row.creation_source_ref = {**ref, "source_tenant_id": "other"}
    for manager, _, sids in instances:
        assert await manager._disconnect_invalid_sessions()
        assert not manager.sio.manager.is_connected(sids["bob"], namespace)
    await check_delivery(set())


@pytest.mark.asyncio
async def test_production_manifest_rejects_missing_scope(monkeypatch, tmp_path):
    from types import SimpleNamespace

    from fastapi import HTTPException

    from app.api.v1 import connectors
    from app.core.auth import Principal

    principal = Principal(subject="alice", roles=["analyst"], tenant_id="ohos")
    monkeypatch.setattr(
        connectors, "get_settings", lambda: SimpleNamespace(is_production=lambda: True)
    )
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    for invalid in (False, True):
        if invalid:
            path = tmp_path / "grants"
            path.write_text("{")
            monkeypatch.setenv("OHOS_PROBE_ACCESS_POLICY", str(path))
        with pytest.raises(HTTPException) as caught:
            await connectors.evidence_manifest(principal)
        assert caught.value.status_code == 503


def test_scoped_space_threshold_excludes_other_devices():
    from app.adapters.ohos_probe.evidence_transfer import EvidenceLedger

    ledger = EvidenceLedger("fixture", max_bytes=100, max_artifacts=10)
    ledger.register("first", "a", "cmd1", 10, "a" * 64, 1)
    ledger.register("second", "b", "cmd2", 89, "b" * 64, 1)
    assert ledger.space_warning()["warning"]
    assert not ledger.space_warning(frozenset({"a"}))["warning"]
    assert ledger.space_warning(frozenset())["used_bytes"] == 0
