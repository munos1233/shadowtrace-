"""Regression tests for the SOC optimization fixes (A1/A2/A3/A5/F3).

A1: live disposition mode must fail closed for direct agent side-effect tools
    (single live path = approved Action -> outbox -> COMMAND_RECEIPT).
A2: only the mock provider is labelled simulated; live ohos_probe is real.
A3: SOFTWARE_INVENTORY_DELTA / NET_ENV_SNAPSHOT are projected to session state
    (bounded), not dropped or turned into alerts.
A5: unknown wire major version is rejected fail-closed; legacy v1 accepted.
F3: readback verification returns verified / not_verified from COMMAND_RECEIPT.
"""

from __future__ import annotations

from datetime import UTC, datetime

import pytest

from app.adapters.ohos_probe.protocol import wire_version_ok
from app.adapters.ohos_probe.server import (
    CommandReceiptRecord,
    OhosProbeSessionManager,
)
from app.tools.executor import ToolExecutor
from app.tools.verify._common import readback_verification


def _heartbeat(device_id: str = "rk3568-opt-01") -> dict:
    return {
        "msgType": "HEARTBEAT",
        "schemaVersion": "1.0",
        "deviceId": device_id,
        "osVersion": "OpenHarmony 7.0",
        "kernelVersion": "5.10.97",
        "timestampMs": 1730000000000,
        "uptimeSec": 3600,
        "iocVersion": "2026.12.01",
        "stats": {
            "collectedTotal": 1,
            "emittedTotal": 1,
            "iocMatchedTotal": 0,
            "droppedQueueFull": 0,
        },
    }


# ---------------------------------------------------------------- A1
@pytest.mark.asyncio
async def test_a1_live_mode_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.tools.response import _common

    class _Settings:
        disposition_mode = "ohos_probe"

    monkeypatch.setattr(_common, "get_settings", lambda: _Settings())
    result = await _common.execute_response_tool("QUARANTINE_FILE", {"path": "/data/x"})
    assert result["status"] == "unsupported"
    assert result["simulated"] is False
    assert result["provider_code"] == "live_requires_approved_outbox"


@pytest.mark.asyncio
async def test_a1_mock_mode_still_mock(monkeypatch: pytest.MonkeyPatch) -> None:
    from app.tools.response import _common

    class _Settings:
        disposition_mode = "mock"

    monkeypatch.setattr(_common, "get_settings", lambda: _Settings())
    result = await _common.execute_response_tool("UPDATE_WATCH_DIRS", {"paths": ["/data"]})
    # mock path returns a provider result, not the live fail-closed envelope
    assert result.get("provider_code") != "live_requires_approved_outbox"


# ---------------------------------------------------------------- A2
def test_a2_live_ohos_probe_not_simulated() -> None:
    raw = {"status": "accepted", "raw_result": {"command": {}}}
    result = ToolExecutor._coerce_tool_result(
        raw,
        call_id="c1",
        tool_name="QUARANTINE_FILE",
        provider_name="ohos_probe",
        execution_time_ms=1,
        force_provider_name=True,
    )
    assert result.provider_name == "ohos_probe"
    assert (result.raw_result or {}).get("simulated") is False


def test_a2_mock_provider_simulated() -> None:
    raw = {"status": "success", "raw_result": {}}
    result = ToolExecutor._coerce_tool_result(
        raw,
        call_id="c2",
        tool_name="QUARANTINE_FILE",
        provider_name="mock_tool_provider",
        execution_time_ms=1,
        force_provider_name=True,
    )
    assert (result.raw_result or {}).get("simulated") is True


# ---------------------------------------------------------------- A3
@pytest.mark.asyncio
async def test_a3_inventory_and_net_projected() -> None:
    manager = OhosProbeSessionManager()
    assert (await manager.handle_message(_heartbeat(), conn_token="t"))["status"] == "ok"

    inv = {
        "msgType": "SECURITY_EVENT",
        "deviceId": "rk3568-opt-01",
        "eventId": "evt-inv-1",
        "source": {"eventName": "SOFTWARE_INVENTORY_DELTA"},
        "payload": {"added": [{"bundle": "com.a"}], "removed": []},
    }
    res = await manager.handle_message(inv, conn_token="t")
    assert res["status"] == "ok"
    session = manager.get_session("rk3568-opt-01")
    assert session is not None
    assert session.software_inventory_json["added"] == [{"bundle": "com.a"}]

    net = {
        "msgType": "SECURITY_EVENT",
        "deviceId": "rk3568-opt-01",
        "eventId": "evt-net-1",
        "source": {"eventName": "NET_ENV_SNAPSHOT"},
        "payload": {"interfaces": [{"name": "wlan0"}]},
    }
    assert (await manager.handle_message(net, conn_token="t"))["status"] == "ok"
    assert session.net_snapshot_json["interfaces"] == [{"name": "wlan0"}]


@pytest.mark.asyncio
async def test_a3_observation_bounded() -> None:
    manager = OhosProbeSessionManager()
    await manager.handle_message(_heartbeat(), conn_token="t")
    big = {
        "msgType": "SECURITY_EVENT",
        "deviceId": "rk3568-opt-01",
        "eventId": "evt-inv-big",
        "source": {"eventName": "SOFTWARE_INVENTORY_DELTA"},
        "payload": {"added": [{"i": i} for i in range(2000)]},
    }
    await manager.handle_message(big, conn_token="t")
    session = manager.get_session("rk3568-opt-01")
    assert session is not None
    assert len(session.software_inventory_json["added"]) <= 512


# ---------------------------------------------------------------- A5
def test_a5_wire_version_gate() -> None:
    assert wire_version_ok({}) is True
    assert wire_version_ok({"wireVersion": "1.0"}) is True
    assert wire_version_ok({"wireVersion": "1"}) is True
    assert wire_version_ok({"wireVersion": "2.0"}) is False
    assert wire_version_ok({"wireVersion": "garbage"}) is False


@pytest.mark.asyncio
async def test_a5_unknown_wire_rejected() -> None:
    manager = OhosProbeSessionManager()
    hb = _heartbeat()
    hb["wireVersion"] = "2.0"
    res = await manager.handle_message(hb, conn_token="t")
    assert res["status"] == "rejected"
    assert res["reason"] == "unsupported_wire_version"


# ---------------------------------------------------------------- F3
def test_f3_readback_verified_and_gap() -> None:
    from app.adapters.ohos_probe import server as server_mod

    manager = OhosProbeSessionManager()
    receipt = CommandReceiptRecord(
        command_id="cmd-1",
        device_id="rk3568-opt-01",
        timestamp_ms=1,
        all_succeeded=True,
        results=[{"op": "QUARANTINE_FILE", "ok": True}],
        event_id="evt-1",
        verified=True,
        verification_reason="readbackVerified",
        received_at=datetime.now(UTC),
    )
    manager._remember_receipt(receipt)
    original = server_mod.get_ohos_probe_session_manager
    server_mod.get_ohos_probe_session_manager = lambda: manager
    try:
        ok = readback_verification(command_id="cmd-1")
        assert ok["verified"] is True
        assert ok["status"] == "verified"
        gap = readback_verification(command_id="cmd-missing")
        assert gap["verified"] is False
        assert gap["status"] == "not_verified"
        by_event = readback_verification(event_id="evt-1")
        assert by_event["verified"] is True
    finally:
        server_mod.get_ohos_probe_session_manager = original
