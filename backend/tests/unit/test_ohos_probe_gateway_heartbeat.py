"""3597 只报告传输状态。3599 的观察者、采样时钟和授权分别核验。"""

import asyncio
import json
import ssl
from copy import deepcopy

import pytest
from test_ohos_probe_tls import DEVICE, config, listen, signed
from test_ohos_probe_tls import authentication as authentication
from test_ohos_probe_tls import certificates as certificates

from app.adapters.ohos_probe.command import ProbeCommandValidationError
from app.adapters.ohos_probe.command_contract import negotiate
from app.adapters.ohos_probe.coverage import coverage_view, online_status
from app.adapters.ohos_probe.operation_catalog import operation_catalog
from app.adapters.ohos_probe.server import OhosProbeSessionManager

BOOT = "11111111-2222-3333-4444-555555555555"
OTHER = "bbbbbbbb-1111-2222-3333-444444444444"
C, G, D = "101-1", "202-2", "303-3"
OP = "SET_DISABLE_POLICY"
ACTIONS = [
    {"op": OP, "params": {"permissionName": "ohos.permission." + name, "isDisable": True}}
    for name in ("CAMERA", "MICROPHONE")
]


@pytest.fixture(autouse=True)
def policy(monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.setenv(
        "OHOS_PROBE_COMMAND_POLICIES",
        json.dumps({DEVICE: {"mode": "single_plane", "revision": 1, "minimumAuth": "v1_hmac"}}),
    )


def frame(seq, observer=C, *, tick=None, boot=BOOT, gateway=G, legacy=False):
    live = observer is not None
    primary = {"sa": 3597, "generation": 4, "observerLive": live}
    if not legacy:
        primary.update(instance=gateway, sampledBootUs=seq)
    routing = {"mode": "single_plane", "version": 1, "operations": []}
    coverage = {"uplink": {"primaryGateway": primary}}
    caps = {"commandRouting": routing}
    disposition = {"operationCapabilities": caps}
    msg = {
        "msgType": "HEARTBEAT",
        "deviceId": DEVICE,
        "bootId": boot,
        "disposition": disposition,
        "collectionCoverage": coverage,
    }
    if live:
        msg.update(
            processObserverId=observer,
            stats={"droppedQueueFull": seq},
            iocVersion=f"v{seq}",
            inventorySync={"lastScanId": "1779999999000-10", "returned": seq},
        )
        coverage["sourceHealth"] = {"sampledSteadyMs": tick or seq, "sources": {}}
        coverage["fileWatch"] = {"available": True}
        disposition["live"] = {
            "privacyReadbackAgeMs": 20,
            "cameraDisabled": False,
            "microphoneDisabled": False,
        }
        disposition["latestReadbacks"] = {"version": seq}
        routing["operations"] = [OP, "TRIGGER_BASELINE"]
        caps["responseOwner"] = {
            "sa": 3598,
            "epoch": 3,
            "approval": "device_grant",
            "ready": True,
        }
        if not legacy:
            routing["maxStepsByOwner"] = {"collector": 31, "response": 1}
    elif legacy:
        msg["processObserverId"] = gateway
    return msg


async def send(manager, msg):
    return await manager.handle_message(json.loads(signed(msg)))


@pytest.mark.asyncio
@pytest.mark.parametrize("legacy", [True, False])
@pytest.mark.parametrize("persist", [True, False])
async def test_pause_resume_and_late_frames(tmp_path, persist, legacy):
    path = str(tmp_path / "sessions.json")
    manager = OhosProbeSessionManager(state_path=path)
    assert not (await send(manager, frame(10, legacy=legacy))).get("stale")
    session = manager.get_session(DEVICE)
    received = session.collection_coverage_received_at_ms
    before = deepcopy(session.collection_coverage["sourceHealth"])
    # 即使错误夹带整份旧能力，也只能使接收端进入零能力状态。
    degraded = frame(11, None, legacy=legacy)
    degraded["disposition"] = frame(11)["disposition"]
    degraded["iocVersion"] = "incorrect"
    degraded["collectionCoverage"]["sourceHealth"] = {"sampledSteadyMs": 999}
    for msg in (degraded, frame(12, None, legacy=legacy)):
        result = await send(manager, msg)
        assert result.get("transport_only")
        assert session.connected and session.heartbeat_received_at is None
        assert not session.routing_authenticated and not session.retired_instances
        assert session.process_observer_id == C and session.boot_id == BOOT
        assert session.collection_coverage["sourceHealth"] == before
        assert session.collection_coverage_received_at_ms == received
        assert session.inventory_diagnostics["returned"] == 10
        assert session.last_inventory_scan_id == "1779999999000-10"
        assert session.stats_json["droppedQueueFull"] == 10 and session.ioc_version == "v10"
        assert "latestReadbacks" not in session.disposition_json
        assert all(operation_catalog(session)["operations"].values())
        assert not negotiate(DEVICE, session).operations
    if persist:
        manager.flush_state()
        manager = OhosProbeSessionManager(state_path=path)
        session = manager.get_session(DEVICE)
        assert not session.connected and not session.routing_authenticated
        assert (
            session.process_observer_id == C
            and session.collection_coverage_received_at_ms == received
        )
    assert (await send(manager, frame(13, tick=10, legacy=legacy)))["stale"]
    assert session.heartbeat_received_at is None
    if not legacy:
        assert (await send(manager, frame(11, tick=11)))["stale"]
    assert not (await send(manager, frame(14, legacy=legacy))).get("stale")
    assert session.event_bus_dropped_increase == 4 and not session.retired_instances
    assert session.process_observer_id == C and session.ioc_version == "v14"
    if not legacy:
        for old in (frame(12, None), frame(15, None, legacy=True), frame(14, D)):
            assert (await send(manager, old))["stale"]
        # 3597 重启不改变 3599，跨网关实例只使用同一 boot 的单调钟。
        assert not (await send(manager, frame(16, gateway="2-10"))).get("stale")
        assert session.process_observer_id == C and not session.retired_instances
    assert (await send(manager, frame(17, None, legacy=legacy)))["transport_only"]
    assert not (await send(manager, frame(18, D, tick=1, legacy=legacy))).get("stale")
    assert session.retired_instances == [(BOOT, C)]
    assert (await send(manager, frame(19, C, tick=1000, legacy=legacy)))["stale"]
    assert session.process_observer_id == D and session.ioc_version == "v18"


@pytest.mark.asyncio
async def test_cold_transport_and_new_kernel_instances():
    manager = OhosProbeSessionManager(state_path="")
    assert (await send(manager, frame(18, None)))["transport_only"]
    session = manager.get_session(DEVICE)
    assert session.process_observer_id == "" and not session.retired_instances
    assert not (await send(manager, frame(19))).get("stale")
    assert (await send(manager, frame(1, None, boot=OTHER)))["transport_only"]
    assert session.boot_id == OTHER and not session.process_observer_id
    assert not session.last_inventory_scan_id and not session.collection_coverage_received_at_ms
    assert session.retired_instances == [(BOOT, "")]
    assert (await send(manager, frame(20)))["stale"]
    assert not (await send(manager, frame(2, D, boot=OTHER))).get("stale")
    assert (await send(manager, frame(21, None)))["stale"]
    assert session.process_observer_id == D and session.ioc_version == "v2"


@pytest.mark.asyncio
async def test_invalid_gateway_frame_cannot_retire_instance_or_renew_capabilities():
    manager = OhosProbeSessionManager(state_path="")
    await send(manager, frame(1))
    session = manager.get_session(DEVICE)
    received = session.heartbeat_received_at
    for item in (
        {"sa": 3598},
        {"sa": 3597.0},
        {"observerLive": "false"},
        {"sampledBootUs": True},
        {"sampledBootUs": 0},
        {"instance": D},
        {"instance": ""},
    ):
        msg = frame(3, D)
        msg["collectionCoverage"]["uplink"]["primaryGateway"].update(item)
        assert (await send(manager, msg))["stale"]
    bad = json.loads(signed(frame(5, None)))
    bad["collectionCoverage"]["uplink"]["primaryGateway"]["sampledBootUs"] += 1
    assert (await manager.handle_message(bad))["reason"] == "bad_mac"
    replay = json.loads(signed(frame(6, None)))
    assert (await manager.handle_message(replay, replay_envelope=True))[
        "reason"
    ] == "invalid_replay"
    assert session.heartbeat_received_at == received
    assert session.process_observer_id == C and not session.retired_instances


@pytest.mark.asyncio
async def test_tls_gateway_pause_blocks_dispatch_before_signing(
    certificates, tmp_path, monkeypatch
):
    monkeypatch.setenv("OHOS_PROBE_STATE_PATH", str(tmp_path / "sessions.json"))
    async with listen(config(certificates, "tls")) as server:
        manager = server.session_manager
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            server.bound_port,
            ssl=ssl.create_default_context(cafile=str(certificates / "root.pem")),
        )

        async def push(msg):
            seq = msg["collectionCoverage"]["uplink"]["primaryGateway"]["sampledBootUs"]
            writer.write(signed(msg) + b"\n")
            await writer.drain()
            async with asyncio.timeout(4):
                while True:
                    d = manager.get_session(DEVICE)
                    if d and d.collection_coverage:
                        gateway = d.collection_coverage["uplink"]["primaryGateway"]
                        if gateway["sampledBootUs"] == seq:
                            return d
                    await asyncio.sleep(0.01)

        try:
            assert (
                json.loads(await asyncio.wait_for(reader.readline(), 4))["msgType"] == "TLS_READY"
            )
            d = await push(frame(1))
            assert negotiate(DEVICE, d).denial(OP) is None
            with pytest.raises(ProbeCommandValidationError, match="invalid_step_count"):
                await manager.send_command(device_id=DEVICE, command_id="multi", operations=ACTIONS)
            d = await push(frame(2, None))
            assert d.connected and d.heartbeat_received_at is None and not d.routing_authenticated
            view = coverage_view(
                d.collection_coverage,
                connected=True,
                received_at_ms=d.collection_coverage_received_at_ms,
                now_ms=d.collection_coverage_received_at_ms,
            )
            assert online_status(view, connected=True)["reasons"][0] == "collector_unavailable"
            with pytest.raises(
                ProbeCommandValidationError, match="probe_capability_heartbeat_stale"
            ):
                await manager.send_command(
                    device_id=DEVICE, command_id="stale", operations=ACTIONS[:1]
                )
            assert not manager._in_flight_by_command
            d = await push(frame(3))
            assert d.routing_authenticated and d.process_observer_id == C
            await manager.send_command(
                device_id=DEVICE, command_id="restored", operations=ACTIONS[:1]
            )
            out = json.loads(await asyncio.wait_for(reader.readline(), 4))
            assert out["commandId"] == "restored" and out["operations"] == ACTIONS[:1]
        finally:
            writer.close()
            await writer.wait_closed()
