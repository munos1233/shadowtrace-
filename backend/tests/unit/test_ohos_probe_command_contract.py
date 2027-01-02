"""Phase 2A 策略、路由能力、连接和实际签发链路。"""

import asyncio
import json
import ssl
import time
from datetime import UTC, datetime, timedelta

import pytest
from test_ohos_probe_tls import DEVICE, TOKEN, config, listen, signed
from test_ohos_probe_tls import authentication as authentication
from test_ohos_probe_tls import certificates as certificates

from app.adapters.ohos_probe.approval_scope import target_version
from app.adapters.ohos_probe.command import (
    ProbeCommandValidationError,
    build_command_frame,
    command_mac,
)
from app.adapters.ohos_probe.command_contract import ALL, LEGACY, classify, negotiate, preflight
from app.adapters.ohos_probe.evidence_transfer import EvidenceTransferError
from app.adapters.ohos_probe.operation_catalog import operation_catalog, target_capability_denial
from app.adapters.ohos_probe.server import DeviceSessionRecord, OhosProbeSessionManager

ENV = "OHOS_PROBE_COMMAND_POLICIES"
BOOT = "11111111-2222-3333-4444-555555555555"
MUTE = {"op": "SET_MUTE_POLICY", "params": {"callerType": "CAMERA", "isMute": True}}
WATCH = {"op": "UPDATE_WATCH_DIRS", "params": {"mode": "ADD", "dirs": ["/data/local/tmp"]}}
CAMERA, MIC = (
    {
        "op": "SET_DISABLE_POLICY",
        "params": {"permissionName": "ohos.permission." + sensor, "isDisable": True},
    }
    for sensor in ("CAMERA", "MICROPHONE")
)
LIMITS = {"collector": 31, "response": 1}


def configure(monkeypatch, mode="single_plane", revision=1, auth="v1_hmac"):
    monkeypatch.setenv(
        ENV, json.dumps({DEVICE: {"mode": mode, "revision": revision, "minimumAuth": auth}})
    )


def disposition(ops=ALL):
    return {
        "live": {"cameraDisabled": False},
        "operationCapabilities": {
            "commandRouting": {"mode": "single_plane", "version": 1, "operations": sorted(ops)}
        },
    }


def record():
    return DeviceSessionRecord(
        device_id=DEVICE,
        connected=True,
        boot_id=BOOT,
        heartbeat_received_at=datetime.now(UTC),
        routing_authenticated=True,
        disposition_json=disposition(),
        ioc_version="builtin-2026.11",
        collection_coverage={"fileWatch": {"available": True}},
    )


def split_record(*, legacy=False):
    session = record()
    session.disposition_json["live"].update(microphoneDisabled=False, privacyReadbackAgeMs=50)
    caps = session.disposition_json["operationCapabilities"]
    caps["responseOwner"] = {"sa": 3598, "approval": "device_grant", "ready": True}
    if not legacy:
        caps["responseOwner"]["epoch"] = 7
        caps["commandRouting"]["maxStepsByOwner"] = dict(LIMITS)
    return session


@pytest.mark.parametrize("legacy", [True, False])
def test_split_limits_preserve_collector_and_old_single_plane(monkeypatch, legacy):
    configure(monkeypatch)
    session = split_record(legacy=legacy)
    contract = preflight(DEVICE, session, [CAMERA], None)
    assert contract.summary()["max_steps_by_owner"] == LIMITS
    assert preflight(DEVICE, session, [WATCH] * 30, {}) == contract
    with pytest.raises(ProbeCommandValidationError, match="invalid_step_count"):
        preflight(DEVICE, session, [CAMERA, MIC], None)
    with pytest.raises(ProbeCommandValidationError, match="invalid_step_count"):
        build_command_frame(
            command_id="blocked", operations=[CAMERA, MIC], token=TOKEN, contract=contract
        )
    with pytest.raises(ProbeCommandValidationError, match="mixed_command_owners"):
        preflight(DEVICE, session, [WATCH, CAMERA], None)
    assert not contract.operations.intersection({"KILL_NATIVE_PROCESS", "SET_MUTE_POLICY"})
    session.disposition_json["operationCapabilities"]["responseOwner"]["ready"] = False
    assert preflight(DEVICE, session, [WATCH], {}).operations == {
        "TRIGGER_BASELINE", "UPDATE_IOC_RULES", "UPDATE_WATCH_DIRS"
    }
    for op in ("READ_EVIDENCE_CHUNK", "RECLAIM_EVIDENCE", CAMERA["op"]):
        assert negotiate(DEVICE, session).denial(op)
    single = record()
    single.disposition_json["live"]["microphoneDisabled"] = False
    assert preflight(DEVICE, single, [CAMERA, MIC], None).summary()["max_steps"] == 31


@pytest.mark.parametrize(
    "field,value",
    [
        ("maxStepsByOwner", None),
        ("maxStepsByOwner", {**LIMITS, "collector": 0}),
        ("maxStepsByOwner", {**LIMITS, "collector": 32}),
        ("maxStepsByOwner", {**LIMITS, "response": 2}),
        ("maxStepsByOwner", {**LIMITS, "response": True}),
        ("maxStepsByOwner", {"response": 1}),
        ("maxStepsByOwner", {**LIMITS, "extra": 1}),
        ("epoch", True), ("epoch", 0), ("epoch", -1), ("epoch", 2**63),
        ("sa", 3599), ("ready", 1), ("approval", "unknown"),
    ],
)
def test_bad_split_declaration_fails_closed(monkeypatch, field, value):
    configure(monkeypatch)
    session = split_record()
    caps = session.disposition_json["operationCapabilities"]
    caps["commandRouting" if field == "maxStepsByOwner" else "responseOwner"][field] = value
    assert negotiate(DEVICE, session).reason == "probe_command_contract_invalid"


@pytest.mark.asyncio
async def test_split_freeze_includes_epoch_and_limits(monkeypatch):
    configure(monkeypatch)
    session = split_record()
    caps = session.disposition_json["operationCapabilities"]

    async def freeze():
        return await target_version(None, DEVICE, session, "GET_HOST_ISOLATION", {})

    first = await freeze()
    caps["responseOwner"]["ageMs"] = 15
    assert first and await freeze() == first
    caps["responseOwner"]["epoch"] += 1
    second = await freeze()
    assert second != first
    caps["commandRouting"]["maxStepsByOwner"]["collector"] = 2
    assert await freeze() != second
    assert preflight(DEVICE, session, [WATCH], {}).summary()["max_steps_by_owner"]["collector"] == 2
    with pytest.raises(ProbeCommandValidationError, match="invalid_step_count"):
        preflight(DEVICE, session, [WATCH, WATCH], {})
    del caps["responseOwner"]
    assert negotiate(DEVICE, session).reason == "probe_command_contract_invalid"
    caps["responseOwner"] = {"sa": 3598, "ready": True, "approval": "device_grant"}
    assert negotiate(DEVICE, session).reason == "probe_command_contract_invalid"
    del caps["commandRouting"]
    monkeypatch.delenv(ENV)
    assert negotiate(DEVICE, session).reason == "probe_command_contract_missing"


def test_split_parameter_checks_preview_preflight_and_frame(monkeypatch):
    configure(monkeypatch)
    session = split_record()
    caps = session.disposition_json["operationCapabilities"]
    caps["endpointRecoveryPending"] = False
    caps["endpoint"] = {
        "checkedAtMs": time.time_ns() // 1_000_000, "inboxRestore": True, "stagingProofV1": True,
        "evidenceStaging": True, "evidenceRead": True, "evidenceReclaim": True,
    }
    session.disposition_json["live"].update(
        runningControls=[{"userId": 100, "appIds": []}], appTokenBinding=True
    )
    contract = negotiate(DEVICE, session)
    catalog = operation_catalog(session)
    app = {"appId": "app_signature", "tokenId": 15, "bundleName": "org.app", "userId": 100}
    restore = {
        "sha256": "a" * 64, "quarantineId": "b" * 64,
        "path": "/data/service/el1/public/edr_probe_response/inbox/sample",
    }
    source = "/data/service/el1/public/edr_evidence_source/"
    for op, params in (
        ("ADD_APP_RUNNING_CONTROL_RULE", dict(app, allowRunning=True)),
        ("ADD_APP_RUNNING_CONTROL_RULE", dict(app, allowRunning="false")),
        ("SET_DISABLE_POLICY", dict(CAMERA["params"], isDisable=0)),
        ("DELETE_APP_RUNNING_CONTROL_RULE", dict(app, bundleName="org.app.双")),
        ("ADD_APP_RUNNING_CONTROL_RULE", dict(app, appId="a" * 2049)),
        ("ADD_APP_RUNNING_CONTROL_RULE", dict(app, controlMessage="限" * 86)),
        ("RESTORE_QUARANTINED_FILE", restore),
        ("COLLECT_EVIDENCE", {"kind": "realfile", "path": "/data/local/tmp/test"}),
        ("COLLECT_EVIDENCE", {"kind": "realfile", "path": source + "nested/test"}),
    ):
        reason = target_capability_denial(catalog, op, {"parameters": params})
        assert reason, (op, params)
        ops = [{"op": op, "params": params}]
        with pytest.raises(ProbeCommandValidationError, match=reason):
            preflight(DEVICE, session, ops, None)
        with pytest.raises(ProbeCommandValidationError, match=reason):
            build_command_frame(command_id="deny", operations=ops, token=TOKEN, contract=contract)
        assert build_command_frame(command_id="legacy", operations=ops, token=TOKEN)
    for op, params in (
        ("ADD_APP_RUNNING_CONTROL_RULE", app),
        ("DELETE_APP_RUNNING_CONTROL_RULE", dict(app, controlMessage="限" * 85)),
        ("RESTORE_QUARANTINED_FILE", dict(restore, stagingId="c" * 64)),
        ("COLLECT_EVIDENCE", {"kind": "realfile", "path": source + "test"}),
        ("COLLECT_EVIDENCE", {"kind": "processes"}),
    ):
        assert not target_capability_denial(catalog, op, {"parameters": params})
        ops = [{"op": op, "params": params}]
        assert preflight(DEVICE, session, ops, None) == contract
        assert build_command_frame(command_id="ok", operations=ops, token=TOKEN, contract=contract)


def test_primary_cannot_fall_back_to_single_process(monkeypatch):
    configure(monkeypatch)
    session = split_record()
    session.collection_coverage["uplink"] = {"primaryGateway": {"sa": 3597, "observerLive": True}}
    caps = session.disposition_json["operationCapabilities"]
    caps["commandRouting"]["operations"] = [CAMERA["op"]]
    assert negotiate(DEVICE, session).summary()["max_steps"] == 1
    del caps["responseOwner"], caps["commandRouting"]["maxStepsByOwner"]
    assert negotiate(DEVICE, session).reason == "probe_command_contract_missing"
    del caps["commandRouting"]
    monkeypatch.delenv(ENV)
    assert negotiate(DEVICE, session).reason == "probe_command_contract_missing"


def test_rollout_and_no_implicit_downgrade(monkeypatch):
    monkeypatch.delenv(ENV, raising=False)
    session = record()
    assert negotiate(DEVICE, session).reason == "probe_command_policy_mismatch"
    session.disposition_json = {}
    assert preflight(DEVICE, session, [WATCH, MUTE], None) == LEGACY
    assert LEGACY.summary()["negotiated"] is False and not LEGACY.summary()["operations"]
    configure(monkeypatch, "drain")
    with pytest.raises(ProbeCommandValidationError, match="mixed_command_owners"):
        preflight(DEVICE, session, [MUTE], {})
    assert preflight(DEVICE, session, [WATCH], {}).mode == "drain"
    configure(monkeypatch)
    assert negotiate(DEVICE, session).reason == "probe_command_contract_missing"
    session.disposition_json = disposition()
    assert not negotiate(DEVICE, session).reason
    assert negotiate("other-device", session).reason == "probe_command_device_mismatch"
    session.routing_authenticated = False
    assert negotiate(DEVICE, session).reason == "probe_command_contract_unverified"
    session.routing_authenticated = True
    for seconds in (-2, 91):
        now = session.heartbeat_received_at + timedelta(seconds=seconds)
        assert negotiate(DEVICE, session, now=now).reason == "probe_capability_heartbeat_stale"
    session.boot_id = ""
    assert negotiate(DEVICE, session).reason == "probe_command_contract_unverified"
    configure(monkeypatch, auth="independent")
    assert negotiate(DEVICE, record()).reason == "probe_independent_auth_unavailable"
    for bad in ("[]", "{", '{"dup":{},"dup":{}}', '{"x":{"mode":"drain"}}'):
        monkeypatch.setenv(ENV, bad)
        assert negotiate(DEVICE, None).reason == "probe_command_policy_invalid"


@pytest.mark.parametrize(
    "change",
    [
        {"mode": "compatible"},
        {"version": 2},
        {"version": True},
        {"operations": {}},
        {"operations": ["UNSUPPORTED"]},
        {"operations": [MUTE["op"], MUTE["op"]]},
    ],
)
def test_reject_invalid_claim(monkeypatch, change):
    configure(monkeypatch)
    session = record()
    session.disposition_json["operationCapabilities"]["commandRouting"].update(change)
    catalog = operation_catalog(session)
    assert catalog["command_contract"]["reason"] == "probe_command_contract_invalid"
    assert all(catalog["operations"].values())


def test_fresh_capability_is_intersection(monkeypatch):
    configure(monkeypatch)
    session = record()
    session.disposition_json = disposition(ALL - {"RECLAIM_EVIDENCE", MUTE["op"]})
    catalog = operation_catalog(session)["operations"]
    assert catalog[MUTE["op"]] == catalog["COLLECT_EVIDENCE"] == "probe_operation_not_supported"
    assert not catalog[WATCH["op"]]
    assert catalog["KILL_NATIVE_PROCESS"]
    assert preflight(DEVICE, session, [], {}).mode == "single_plane"
    assert preflight(DEVICE, session, [WATCH], {}).mode == "single_plane"
    with pytest.raises(ProbeCommandValidationError, match="probe_operation_not_supported"):
        preflight(DEVICE, session, [MUTE], None)
    session.disposition_json = disposition()
    wrapped = {
        "op": MUTE["op"],
        "params": {"callerType": "MICROPHONE", "isMute": True, "parameters": MUTE["params"]},
    }
    with pytest.raises(ProbeCommandValidationError, match="probe_capability_unreported"):
        preflight(DEVICE, session, [wrapped], None)
    with pytest.raises(ProbeCommandValidationError, match="probe_command_contract_unverified"):
        build_command_frame(
            command_id="unsigned", operations=[MUTE], contract=negotiate(DEVICE, session)
        )
    session.disposition_json["live"] = {}
    with pytest.raises(ProbeCommandValidationError, match="probe_capability_unreported"):
        preflight(DEVICE, session, [MUTE], None)


def test_standalone_device_and_steps(monkeypatch):
    configure(monkeypatch)
    for name in ("TRIGGER_BASELINE", "RECLAIM_EVIDENCE", "READ_EVIDENCE_CHUNK", "INVALID"):
        with pytest.raises(ProbeCommandValidationError, match="unsupported_operation"):
            classify([{"op": name}], None)
    for name in ("GET_HOST_ISOLATION", "COLLECT_EVIDENCE", "KILL_NATIVE_PROCESS"):
        with pytest.raises(ProbeCommandValidationError, match="standalone_operation_required"):
            classify([{"op": name}], {})
    for ops, ioc in (
        ([dict(MUTE, deviceId="other")], None),
        ([], {"targetDeviceId": "other"}),
        ([dict(MUTE, params={"deviceId": "other"})], None),
    ):
        with pytest.raises(ProbeCommandValidationError, match="device_mismatch"):
            preflight(DEVICE, record(), ops, ioc)
    assert len(classify([WATCH] * 63, {})) == 64
    strict = preflight(DEVICE, record(), [WATCH] * 30, {})
    assert strict.summary()["max_steps"] == 31
    with pytest.raises(ProbeCommandValidationError, match="invalid_step_count"):
        preflight(DEVICE, record(), [WATCH] * 31, {})
    with pytest.raises(ProbeCommandValidationError, match="invalid_step_count"):
        build_command_frame(
            command_id="no-room", operations=[MUTE] * 32, token=TOKEN, contract=strict
        )
    legacy, _ = build_command_frame(command_id="legacy", operations=[MUTE] * 64, token=TOKEN)
    assert len(legacy["operations"]) == 64
    with pytest.raises(ProbeCommandValidationError, match="invalid_step_count"):
        classify([WATCH] * 64, {})
    with pytest.raises(ProbeCommandValidationError, match="invalid_command_id"):
        build_command_frame(command_id="测" * 43, operations=[MUTE], token=TOKEN)


@pytest.mark.asyncio
async def test_frozen_scope_includes_policy_and_support_not_sampling_time(monkeypatch):
    configure(monkeypatch)
    session = record()

    async def digest():
        return await target_version(None, DEVICE, session, "GET_HOST_ISOLATION", {})

    first = await digest()
    session.heartbeat_received_at = datetime.now(UTC)
    assert first and first == await digest()
    configure(monkeypatch, revision=2)
    second = await digest()
    assert second != first
    session.disposition_json = disposition(ALL - {"GET_HOST_ISOLATION"})
    assert second != await digest()


@pytest.mark.asyncio
async def test_signed_tls_rollout_preflight_and_restart(monkeypatch, certificates, tmp_path):
    configure(monkeypatch)
    state = tmp_path / "state.json"
    monkeypatch.setenv("OHOS_PROBE_STATE_PATH", str(state))
    async with listen(config(certificates, "tls")) as srv:
        manager = srv.session_manager
        reader, writer = await asyncio.open_connection(
            "127.0.0.1",
            srv.bound_port,
            ssl=ssl.create_default_context(cafile=str(certificates / "root.pem")),
        )

        async def report(ops):
            current = manager.get_session(DEVICE)
            previous = current.heartbeat_received_at if current else None
            heartbeat = {
                "msgType": "HEARTBEAT",
                "deviceId": DEVICE,
                "timestampMs": int(time.time() * 1000),
                "bootId": BOOT,
                "processObserverId": "55-100",
                "schemaVersion": "1.0",
                "iocVersion": "builtin-2026.11",
                "disposition": disposition(ops),
                "collectionCoverage": {"fileWatch": {"available": True}},
            }
            writer.write(signed(heartbeat) + b"\n")
            await writer.drain()
            async with asyncio.timeout(4):
                while True:
                    received = manager.get_session(DEVICE)
                    if received and received.heartbeat_received_at != previous:
                        return received
                    await asyncio.sleep(0.01)

        try:
            assert (
                json.loads(await asyncio.wait_for(reader.readline(), 4))["msgType"] == "TLS_READY"
            )
            session = await report(ALL - {"READ_EVIDENCE_CHUNK"})
            assert session.routing_authenticated and not negotiate(DEVICE, session).reason
            with pytest.raises(EvidenceTransferError, match="probe_operation_not_supported"):
                await manager.fetch_evidence(DEVICE, "orig", "a" * 64, "b" * 64, 1)
            for ops, ioc in (([MUTE], {"version": "not-assembled"}), ([WATCH, MUTE], None)):
                with pytest.raises(ProbeCommandValidationError, match="mixed_command_owners"):
                    await manager.send_command(
                        device_id=DEVICE, event_id="blocked", operations=ops, ioc_update=ioc
                    )
            assert not manager._in_flight_by_command
            assert not manager._in_flight_by_event
            assert not manager._device_ioc_sent
            await report(ALL)
            sent = await manager.send_command(
                device_id=DEVICE, command_id="allowed", operations=[MUTE, MUTE]
            )
            # 接收的第一条只能是获准帧，拒绝路径没有发包或拆单。
            frame = json.loads(await asyncio.wait_for(reader.readline(), 4))
            assert frame == sent.command_payload and frame["operations"] == [MUTE, MUTE]
            assert frame["mac"] == command_mac(
                TOKEN, "allowed", frame["timestampMs"], [MUTE, MUTE], None
            )
            await report(ALL - {MUTE["op"]})
            with pytest.raises(ProbeCommandValidationError, match="probe_operation_not_supported"):
                await manager.send_command(device_id=DEVICE, operations=[MUTE])
            assert list(manager._in_flight_by_command) == ["allowed"]
        finally:
            writer.close()
            await writer.wait_closed()
    assert state.exists()
    restored = OhosProbeSessionManager()
    assert not restored.get_session(DEVICE).routing_authenticated
    assert (
        negotiate(DEVICE, restored.get_session(DEVICE)).reason == "probe_capability_heartbeat_stale"
    )
    assert restored._in_flight_by_command["allowed"].command_payload == sent.command_payload
