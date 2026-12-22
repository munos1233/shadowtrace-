from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from app.adapters.ohos_probe.adapter import OhosProbeDispositionAdapter, _command_body
from app.adapters.ohos_probe.dispatch_policy import probe_dispatch_rejection
from app.adapters.ohos_probe.evidence_transfer import EVIDENCE_RETENTION_MS
from app.adapters.ohos_probe.operation_catalog import operation_catalog
from app.adapters.ohos_probe.receipt_view import receipt_view
from app.adapters.ohos_probe.server import DeviceSessionRecord, OhosProbeSessionManager
from app.api.v1 import connectors
from app.core.auth import Principal
from app.core.probe_access import ProbeAccessPolicy
from app.models.action import Action
from app.models.approval import ApprovalDecisionKind
from app.models.enums import CapabilityState, WritebackReadiness
from app.models.tool_meta import CapabilityManifest
from app.services.approval_engine import ApprovalEngine, evaluate_hard_gates
from app.services.disposition_command_factory import DispositionCommandFactory, entity_action_code_for

BOOT = "11111111-2222-3333-4444-555555555555"
GEN = {
    "pid": 321,
    "startTicks": 987,
    "exePath": "/data/local/tmp/demo",
    "bootId": BOOT,
    "processObserverId": "55-100",
    "execGen": 4,
}


def _device():
    now = datetime.now(UTC)
    sampled = int(now.timestamp() * 1000)
    return DeviceSessionRecord(
        device_id="board",
        connected=True,
        heartbeat_received_at=now,
        boot_id=BOOT,
        process_observer_id=GEN["processObserverId"],
        disposition_json={
            "operationCapabilities": {
                "socTlsChannel": True,
                "recoveryPending": False,
                "endpointRecoveryPending": False,
                "network": {"dualStack": True, "checkedAtMs": sampled, "state": "released"},
                "endpoint": {"nativePidfd": True, "checkedAtMs": sampled},
            }
        },
    )


def _eligible(device, op, params, evidence=None, category="A1_PROCESS"):
    action = SimpleNamespace(tool_name=op, target_type="process", target="demo", parameters=params)
    outbox = SimpleNamespace(
        probe_command_id="cmd",
        probe_command_body={"operations": _command_body(op, params, "process:demo")[0]},
        command_payload={
            "operation_params": {"entity_action_code": op, "canonical_target": "process:demo"}
        },
    )
    event = SimpleNamespace(
        event_type=category,
        raw_alert_snapshot={
            "normalized": {"probe_policy_evidence": evidence or {}},
        },
    )
    return probe_dispatch_rejection(event, action, outbox, device)


def test_probe_targets_require_active_accounts_and_fresh_individual_readbacks(monkeypatch):
    from app.agents.response_agent import ResponseAgent

    device = _device()
    device.disposition_json["live"] = live = {
        "appUserSource": "active_accounts", "activeAppUsers": [101, 102, 103, True],
        "runningControls": [{"userId": u, "appIds": []} for u in (1, 100, 101, 103)],
        "appTokenBinding": True, "cameraDisabled": False, "microphoneDisabled": None,
        "privacyReadbackAgeMs": 61000, "bmsReadbackAgeMs": 61000,
    }
    catalog = operation_catalog(device)
    assert catalog["app_users"] == [101, 103]
    assert catalog["privacy_targets"] == ["CAMERA"]
    monkeypatch.setattr(
        "app.adapters.ohos_probe.server.get_ohos_probe_session_manager",
        lambda: SimpleNamespace(get_session=lambda _: device),
    )
    locator = SimpleNamespace(source_product="ohos_edr_probe", connector_id="board")
    params = {"userId": 101, "bundleName": "test.app", "appId": "test.app-id", "tokenId": 17}
    candidates = [
        SimpleNamespace(tool_name="ADD_APP_RUNNING_CONTROL_RULE", parameters={**params, **override})
        for override in ({}, {"userId": 100}, {"userId": 102}, {"tokenId": None}, {"appId": ""})
    ]
    assert ResponseAgent._apply_probe_capability_gate(candidates, locator) == candidates[:1]
    for op, key, prefix in [
        ("SET_MUTE_POLICY", "callerType", ""),
        ("SET_DISABLE_POLICY", "permissionName", "ohos.permission."),
    ]:
        assert _eligible(device, op, {key: prefix + "CAMERA"}, category="A8_HAP_PERM") is None
        assert _eligible(device, op, {key: prefix + "MICROPHONE"}, category="A8_HAP_PERM") == (
            "probe_capability_unreported"
        )
    live["appUserSource"] = "unknown"
    assert not operation_catalog(device)["app_users"]
    live["appUserSource"] = "active_accounts"
    device.heartbeat_received_at -= timedelta(seconds=30)
    stale = operation_catalog(device)
    assert not stale["app_users"] and not stale["privacy_targets"]


def test_response_directory_diagnostics_are_bounded_and_expire():
    device = _device()
    endpoint = device.disposition_json["operationCapabilities"]["endpoint"]
    check = {"directory": "evidence", "stage": "label", "errno": 13}
    endpoint["directoryChecks"] = [
        {"directory": [], "stage": {}, "errno": True},
        {**check, "directory": "/private/secret"},
        {**check, "stage": "unexpected"},
        {**check, "errno": -1},
    ] + [{**check, "path": "/private/secret"}] * 10
    assert operation_catalog(device)["endpoint_checks"] == [check] * 4
    endpoint["checkedAtMs"] -= 151_000
    assert operation_catalog(device)["endpoint_checks"] == []


def test_one_fresh_readback_does_not_open_unrelated_operations():
    device = _device()
    now = device.heartbeat_received_at
    sampled = int(now.timestamp() * 1000)
    device.disposition_json = {
        "operationCapabilities": {
            "socTlsChannel": True,
            "recoveryPending": False,
            "endpointRecoveryPending": False,
            "network": {"dualStack": True, "checkedAtMs": sampled, "state": "unverified"},
            "endpoint": {
                "nativePidfd": False,
                "inboxQuarantine": True,
                "stagingProofV1": True,
                "inboxRestore": False,
                "evidenceStaging": True,
                "evidenceRead": True,
                "evidenceReclaim": True,
                "checkedAtMs": sampled,
            },
        },
        "live": {
            "appUserSource": "unknown",
            "bmsReadbackAgeMs": None,
            "privacyReadbackAgeMs": 0,
            "cameraDisabled": False,
            "microphoneDisabled": None,
            "runningControls": [],
        },
    }
    catalog = operation_catalog(device, now=now)
    ops = catalog["operations"]
    assert ops["GET_HOST_ISOLATION"] is None
    assert ops["ISOLATE_HOST"] == "probe_isolation_state_unverified"
    assert ops["RELEASE_HOST_ISOLATION"] == "probe_isolation_state_unverified"
    assert ops["KILL_NATIVE_PROCESS"] == "probe_endpoint_unavailable"
    assert ops["QUARANTINE_FILE"] is None
    assert ops["RESTORE_QUARANTINED_FILE"] == "probe_endpoint_unavailable"
    assert ops["COLLECT_EVIDENCE"] is None
    for key in ("evidenceRead", "evidenceReclaim"):
        endpoint = device.disposition_json["operationCapabilities"]["endpoint"]
        del endpoint[key]
        assert operation_catalog(device, now=now)["operations"]["COLLECT_EVIDENCE"] == "probe_endpoint_unavailable"
        endpoint[key] = True
    assert ops["ADD_APP_RUNNING_CONTROL_RULE"] == "probe_capability_app_users_unknown"
    assert ops["DELETE_APP_RUNNING_CONTROL_RULE"] == "probe_capability_app_users_unknown"
    assert ops["ADD_APP_INSTALL_CONTROL_RULE"] == "probe_capability_install_target_unverified"
    assert ops["REVOKE_PERMISSION"] == "probe_capability_permission_unreported"
    assert catalog["privacy_targets"] == ["CAMERA"]
    assert catalog["app_users"] == []
    assert sum(reason is None for reason in ops.values()) < len(ops)


def test_isolation_needs_recent_dual_stack_readback_and_authenticated_soc_channel():
    device = _device()
    caps = device.disposition_json["operationCapabilities"]
    assert _eligible(device, "ISOLATE_HOST", {}) is None
    caps["socTlsChannel"] = False
    assert _eligible(device, "ISOLATE_HOST", {}) == "probe_soc_tls_unverified"
    assert _eligible(device, "GET_HOST_ISOLATION", {}) is None
    caps["socTlsChannel"] = True
    caps["network"]["dualStack"] = False
    assert _eligible(device, "ISOLATE_HOST", {}) == "probe_dual_stack_unavailable"
    caps["network"]["dualStack"] = True
    caps["network"]["checkedAtMs"] -= 160_000
    assert _eligible(device, "RELEASE_HOST_ISOLATION", {}) == "probe_isolation_readback_stale"
    device.heartbeat_received_at -= timedelta(seconds=91)
    assert _eligible(device, "ISOLATE_HOST", {}) == "probe_capability_heartbeat_stale"


def test_native_generation_has_boot_pid_start_observer_exec_and_observed_uid():
    device = _device()
    witness = {
        "independent_process": True,
        "kernel_saw_exec": True,
        "proc_snapshot_matched": True,
        "exe_identity_matched": True,
        "process": {**GEN, "uid": 2000},
    }
    assert _eligible(device, "KILL_NATIVE_PROCESS", GEN, witness) is None
    assert _eligible(device, "KILL_NATIVE_PROCESS", {**GEN, "execGen": 5}, witness) == (
        "probe_process_generation_unverified"
    )
    assert _eligible(device, "KILL_NATIVE_PROCESS", GEN, {"process": {**GEN, "uid": 1000}}) == (
        "probe_process_generation_unverified"
    )
    device.process_observer_id = "61-200"
    assert (
        _eligible(device, "KILL_NATIVE_PROCESS", GEN, witness) == "probe_process_observer_mismatch"
    )


@pytest.mark.asyncio
async def test_native_operator_approval_is_separate_from_model_manifest():
    action = Action.model_validate({
        "action_id": "kill", "event_id": "event", "plan_revision": 1,
        "action_fingerprint": "kill", "action_category": "response",
        "action_name": "kill", "tool_name": "KILL_NATIVE_PROCESS", "action_level": "l1",
        "execution_owner": "xdr_managed", "target_type": "process", "target": "321",
        "parameters": GEN,
        "disposition_source_ref": {
            "source_product": "ohos_edr_probe", "source_tenant_id": "org",
            "connector_id": "board", "source_kind": "alert", "source_object_id": "event",
        },
    })
    manifest = CapabilityManifest(provider_name="ohos_probe")
    engine = ApprovalEngine(session_factory=AsyncMock(), capability_manifest=manifest)
    engine._load_record = AsyncMock(return_value=None)
    engine._persist_evaluation = AsyncMock()
    engine._apply_evaluation = AsyncMock()
    assert evaluate_hard_gates(action, manifest=manifest) is None
    result = await engine.evaluate(action, None, 1, disposition_confidence=1.0)
    assert result.decision is ApprovalDecisionKind.REQUIRE_APPROVAL
    assert result.rule_applied == "probe_manual_only"
    denied = action.model_copy(update={"writeback_readiness": WritebackReadiness.PERMISSION_DENIED})
    assert evaluate_hard_gates(denied, manifest=manifest).rule_applied == "permission_denied"

    source = action.disposition_source_ref
    assert source is not None
    kwargs = dict(
        source_concurrency_token=None, operator_id="human", disposition_id="disp",
        writeback_id="wb", closure_cycle=1, entity_action_code=entity_action_code_for(action),
    )
    factory = DispositionCommandFactory()
    command = factory.build_entity_action_submit(action, source_locator=source, **kwargs)
    assert command.operation_params.canonical_target == "process:321"
    other = source.model_copy(update={"source_product": "mock_xdr"})
    with pytest.raises(ValueError, match="unsupported XDR_MANAGED"):
        factory.build_entity_action_submit(action, source_locator=other, **kwargs)


@pytest.mark.asyncio
async def test_catalog_combines_device_capability_and_operator_scope(monkeypatch):
    manager = OhosProbeSessionManager()
    device = _device()
    monkeypatch.setattr(manager, "get_session", lambda _: device)
    monkeypatch.setattr(
        "app.adapters.ohos_probe.server.get_ohos_probe_session_manager", lambda: manager
    )
    policy = ProbeAccessPolicy.model_validate(
        {
            "tenant_id": "org",
            "devices": ["board"],
            "subjects": {
                "ops": {"read": ["board"], "respond": ["board"]},
                "reader": {"read": ["board"]},
            },
        }
    )
    monkeypatch.setattr(connectors, "probe_access_policy", lambda: policy)
    for subject in ("ops", "reader"):
        reply = await connectors.probe_operations(
            "board",
            Principal(subject=subject, tenant_id="org", roles=["approver"]),
        )
        native = next(item for item in reply["operations"] if item["op"] == "KILL_NATIVE_PROCESS")
        assert native["available"] is (subject == "ops")
        assert native["manual_approval"] and not native["rollback_supported"]
        assert reply["network"]["soc_tls"] is True
    adapter = OhosProbeDispositionAdapter(session_manager=manager).capabilities()
    assert adapter.operations["ISOLATE_HOST"] is CapabilityState.UNKNOWN
    assert adapter.supports_status_query and adapter.supports_lookup_by_idempotency
    assert (
        not adapter.supports_readback_confirmation and not adapter.supports_entity_effect_readback
    )


def test_evidence_pending_expiry_and_past_digest_proof_are_independent():
    row = {"execution_status": "in_flight", "results": [{"op": "COLLECT_EVIDENCE"}]}
    assert receipt_view(row, {}, connected=True, now_ms=100)["results"][0][
        "evidence_availability"
    ] == ("device_pending")
    row["execution_status"] = "confirmed"
    row["verified"] = True
    row["results"][0]["evidence"] = {"artifactId": "a" * 64}
    for connected, now, expected in (
        (True, 200, "device_reported"),
        (False, 200, "device_offline"),
        (True, 100 + EVIDENCE_RETENTION_MS, "expired"),
    ):
        step = receipt_view(
            row,
            {},
            connected=connected,
            now_ms=now,
            may_download=True,
            artifact_committed_ms=100,
            artifact_checks={"a" * 64: {"sha256_verified": 150}},
        )["results"][0]
        assert step["evidence_availability"] == expected
        assert step["evidence_integrity"] == "sha256_verified"
    assert (
        operation_catalog(None)["operations"]["COLLECT_EVIDENCE"]
        == "probe_capability_heartbeat_stale"
    )
