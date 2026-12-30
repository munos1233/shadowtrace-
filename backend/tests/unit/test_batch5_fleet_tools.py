"""批次 5 压测和 RK3568 验收工具的无外部服务回归。"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]


def load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


fleet = load_module("batch5_fleet_loadtest", ROOT / "scripts/loadtest_ohos_fleet.py")
e2e = load_module("batch5_rk3568_e2e", ROOT / "scripts/verify_rk3568_e2e.py")


def test_signed_frame_uses_both_wire_macs() -> None:
    frame = fleet.heartbeat("fleet-0001", "boot-1", 1_700_000_000_000)
    signed = fleet.sign_frame(frame, "token", "secret")
    assert len(signed["mac"]) == 64
    assert len(signed["deviceMac"]) == 64
    assert signed["mac"] != fleet.message_mac("wrong", signed)
    assert signed["deviceMac"] != fleet.device_mac("wrong", signed)


def test_delivery_and_percentiles_are_deterministic() -> None:
    assert len(fleet.delivery_id("device:event")) == 64
    assert fleet.percentile([1.0, 2.0, 3.0, 4.0], 0.50) == 2.5
    assert fleet.percentile([], 0.99) is None


def test_event_mix_preserves_replay_identity() -> None:
    high = fleet.event_frame("fleet-0001", "run", "high", 100)
    duplicate = fleet.event_frame("fleet-0001", "run", "high", 100)
    assert high["eventId"] == duplicate["eventId"]
    assert high["deliveryId"] == duplicate["deliveryId"]
    assert (
        fleet.event_frame("fleet-0001", "run", "counter", 101)["payload"]["counterEvidenceOf"]
        == high["eventId"]
    )


def test_scenario_verifier_requires_all_five_cases() -> None:
    full = {
        "cases": {
            "online_capabilities": {"online": True, "capabilities": True},
            "weak_readonly_evidence": {"readonly": True, "evidence": True},
            "strong_auto_reversible": {"auto": True, "receipt": True},
            "late_counterevidence_rollback": {
                "counterevidence": True,
                "rollback": True,
            },
            "fleet_breaker_manual": {"breaker": True, "manual": True},
        }
    }
    assert e2e.scenario_checks(full)["status"] == "passed"
    broken = json.loads(json.dumps(full))
    broken["cases"]["fleet_breaker_manual"]["manual"] = False
    assert e2e.scenario_checks(broken)["status"] == "failed"


def test_spool_replay_uses_production_decoder_and_revision() -> None:
    from app.adapters.ohos_probe.command import verify_uplink_device
    from app.adapters.ohos_probe.protocol import decode_replay

    frames = fleet.workload("fleet-0001", "mix", "boot", 1700000010000)
    high, counter = frames["high"], frames["counter"]
    assert frames["network"]["timestampMs"] > high["timestampMs"] > frames["write"]["timestampMs"]
    assert counter["execRevision"] == {"rootId": high["eventId"], "number": 1}
    assert counter["payload"]["identityConflict"] is True
    assert counter["subject"] == high["subject"]
    assert len({frame["deliveryId"] for frame in frames.values()}) == len(frames)
    message = fleet.sign_frame(high, "fleet-secret", "one")
    decoded = decode_replay(json.loads(fleet.wire(message, replay=True)))
    assert decoded == message and decoded is not None
    assert verify_uplink_device(decoded, "fleet-secret", "one")
    assert not verify_uplink_device(decoded, "fleet-secret", "two")


def test_real_command_and_receipt_contract() -> None:
    from app.adapters.ohos_probe.command import (
        build_command_frame,
        verify_command_receipt,
    )

    subject = fleet.Endpoint("fleet-0001", "test-seed")
    params = {"userId": 100, "appId": fleet.APP_ID, "bundleName": "app.shared"}
    for op, body in [
        (fleet.READ, {"kind": "processes"}),
        ("GET_HOST_ISOLATION", {}),
        (fleet.ADD, params),
        (fleet.REMOVE, params),
    ]:
        cmd, _ = build_command_frame(
            command_id=op, operations=[{"op": op, "params": body}], token="test-seed"
        )
        reply = subject.respond(cmd)
        assert verify_command_receipt(
            reply,
            expected_command_id=op,
            expected_operation=cmd["operations"][0],
            strict_target=True,
        ) == (True, "verified")
        assert subject.controlled == (op == fleet.ADD)
    assert subject.respond(cmd) == reply
    assert not subject.controlled


def test_invalid_commands_never_change_endpoint() -> None:
    import pytest

    from app.adapters.ohos_probe.command import build_command_frame

    endpoint = fleet.Endpoint("fleet-0001", "seed")

    def build(user: int, stamp: int):
        op = {"op": fleet.ADD, "params": {"appId": fleet.APP_ID, "userId": user}}
        return build_command_frame(
            command_id="only", operations=[op], timestamp_ms=stamp, token="seed"
        )[0]

    now = fleet.now_ms()
    for cmd in (
        build(100, now - 310000),
        build(100, now + 70000),
        dict(build(100, now), mac="bad"),
    ):
        with pytest.raises(ValueError):
            endpoint.respond(cmd)
    assert not endpoint.respond(build(101, now))["allSucceeded"]
    with pytest.raises(ValueError):
        endpoint.respond(build(100, now))
    assert not endpoint.controlled


def test_acceptance_does_not_accept_self_certified_or_cross_device_cases(
    tmp_path: Path,
) -> None:
    import pytest

    with pytest.raises(ValueError):
        e2e.targets({"cases": {"online_capabilities": {"online": True}}}, ["a"])
    refs = {
        role: {"device": "b" if role == "breaker" else "a", "event_id": "evt-" + role}
        for role in e2e.ROLES
    }
    assert e2e.targets(refs, ["a", "b"])["breaker"] == ("b", "evt-breaker")
    with pytest.raises(ValueError):
        e2e.targets(refs, ["a"])
    refs["breaker"]["device"] = "a"
    with pytest.raises(ValueError):
        e2e.targets(refs, ["a", "b"])
    registry = tmp_path / "registry.json"
    registry.write_text(json.dumps({"devices": {"a": "one", "b": "one"}}))
    assert not e2e.registry_ok(registry, ["a", "b"])
    assert not e2e.registry_ok(registry, ["z"])


def test_preflight_requires_enforcing_clock_ca_and_one_pid() -> None:
    original = ["100", "Enforcing", "145", "present"]
    assert e2e.board_status(original, 100, 101)["status"] == "passed"
    for i, bad in enumerate(("170", "Permissive", "145 146", "absent")):
        edited = original.copy()
        edited[i] = bad
        assert e2e.board_status(edited, 100, 101)["status"] == "failed"
    assert e2e.board_status([], 100, 101)["status"] == "failed"


def test_fleet_defaults_and_missing_metrics() -> None:
    import pytest

    assert fleet.parser().parse_args([]).devices == 50
    assert fleet.parser().parse_args(["--devices", "200"]).devices == 200
    with pytest.raises(SystemExit):
        fleet.parser().parse_args(["--devices", "201"])
    assert fleet.ratio(0, 0) is None
    assert "未测" in fleet.markdown({"rollback_success_rate": None})


def test_writeback_notification_validates_all_actual_states_without_raw_data() -> None:
    import jsonschema
    import pytest

    from app.core.event_bus import writeback_payload
    from app.models.enums import DispositionIntentKind, WritebackStatus

    contract = json.loads((ROOT / "backend/app/contracts/socketio/events.schema.json").read_text())
    definitions = contract["definitions"]
    for status in WritebackStatus:
        payload = writeback_payload("disp-aaaaaaaa", "wbk-bbbbbbbb", status)
        jsonschema.validate(payload, definitions["WritebackUpdatedPayload"])
        assert payload["status"] == status.name
        with pytest.raises(jsonschema.ValidationError):
            jsonschema.validate(
                {**payload, "raw_result": {}}, definitions["WritebackUpdatedPayload"]
            )
    for intent in DispositionIntentKind:
        jsonschema.validate(
            {"disposition_id": "disp-aaaaaaaa", "intent_kind": intent.name},
            definitions["DispositionSubmittedPayload"],
        )


def test_parameter_projection_only_on_scoped_drilldown() -> None:
    from datetime import UTC, datetime

    from sqlalchemy.dialects import postgresql

    from app.services.event_alert_groups import BoardFilters, _telemetry_rows

    def statement(bucket: int | None, legacy: bool, bounded: bool) -> str:
        filters = BoardFilters(
            page=1, page_size=20, start_time=datetime(2026, 1, 1, tzinfo=UTC) if bounded else None
        )
        query = _telemetry_rows(
            ("lab", frozenset({"test-board"})),
            filters,
            bucket_ordinal=bucket,
            include_unstamped=legacy,
        )
        return str(
            query.element.compile(
                dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}
            )
        )

    for legacy in (False, True):
        for bounded in (False, True):
            sql = statement(2947200, legacy, bounded)
            assert "'parameter_sequence'" in sql and "'parameter_batch'" in sql
            assert "'parameter_risk'" in sql and "'parameter_transition'" in sql
            assert "'test-board'" in sql and "'lab'" in sql and "2947200" in sql
            assert "NULL AS parameter_sequence" not in sql
            assert "NULL AS parameter_sequence" in statement(None, legacy, bounded)
