"""双板原反例的字段级回放。时间均为合成固定值，真实错误码另由 C++ 枚举验证。"""

import json
from copy import deepcopy
from dataclasses import asdict

import pytest

from app.adapters.ohos_probe import event_clock, server
from app.adapters.ohos_probe.command import device_mac, message_mac
from app.adapters.ohos_probe.translator import build_source_alert, translate_security_event
from app.ingestion.probe_signals import interpret
from app.ingestion.probe_telemetry import requires_security_event

BOOT = "11111111-2222-3333-4444-555555555555"
OBSERVER = "42-1200"
NOW = 1797691673845
STEP = 188181192261
MONTH = 30 * 86400000


def registration():
    return {
        "msgType": "SECURITY_EVENT",
        "schemaVersion": "1.1",
        "deviceId": "rk-a",
        "eventId": "reg",
        "bootId": BOOT,
        "processObserverId": OBSERVER,
        "timestampMs": NOW - 10,
        "osVersion": "OpenHarmony-7.0",
        "category": "B1_DSOFTBUS",
        "source": {"layer": "HISYSEVENT", "domain": "DSOFTBUS", "eventName": "TRANSPORT_BEHAVIOR"},
        "subject": {"uid": 3058, "pid": 599},
        "payload": {
            "FUNC": "TransCreateSessionServer",
            "STAGE_RES": 2,
            "ERROR_CODE": 426442736,
            "BIZ_SCENE": 10,
            "BIZ_STAGE": 1,
            "stageOutcome": "failed",
            "softbusStageSchema": "ohos-7.0",
        },
        "detection": {"severity": "HIGH", "confidence": 0, "iocMatched": False},
    }


def normalized(frame):
    return build_source_alert(translate_security_event(frame)).normalized


def test_registration_requires_all_fields_and_no_independent_evidence():
    for group, key, value in [
        ("payload", "FUNC", "another"),
        ("payload", "ERROR_CODE", 426442715),
        ("payload", "ERROR_CODE", "426442736"),
        ("payload", "ERROR_CODE", -426442736),
        ("payload", "STAGE_RES", "2"),
        ("payload", "BIZ_STAGE", True),
        ("payload", "BIZ_SCENE", 9),
        ("payload", "stageOutcome", "success"),
        ("payload", "softbusStageSchema", "ohos-8.0"),
        ("source", "domain", "other"),
        ("source", "layer", "HILOG"),
        ("detection", "confidence", 50),
        ("detection", "iocMatched", True),
        ("detection", "ruleMatched", True),
        ("detection", "alert", True),
        ("detection", "ruleId", "another"),
        ("detection", "severity", "CRITICAL"),
        ("payload", "explicitAlert", True),
        ("payload", "chainRuleId", "independent"),
        ("payload", "chainRuleIds", ["independent"]),
    ]:
        frame = registration()
        frame["payload"]["stageReason"] = "same_process_registration"
        frame[group][key] = value
        result = normalized(frame)
        assert result["severity"] in ("high", "critical") and requires_security_event(result), (
            group,
            key,
        )
        assert result["auto_investigate"]
    for field, value in (("schemaVersion", "2.0"), ("osVersion", "OpenHarmony-17.0")):
        assert normalized({**registration(), field: value})["severity"] == "high"
    auth = registration()
    auth["source"].update(layer="HILOG", eventName="DSOFTBUS_AUTH_FAIL")
    auth["payload"] = {"authOutcome": "failure", "ERROR_CODE": 426442736}
    result = normalized(auth)
    assert result["action"] == "authentication_failure" and result["auto_investigate"]
    assert "stage_reason" not in result
    legacy = registration()
    legacy["payload"].pop("softbusStageSchema")
    assert interpret(legacy, "high")["current"] == "low"
    assert (
        normalized(legacy)["priority_delivery"]
        and not normalized(legacy)["attributes"]["priority_reported"]
    )
    assert not requires_security_event(normalized(legacy))
    legacy.pop("osVersion")
    assert normalized(legacy)["severity"] == "high"


def summary():
    return dict(
        registration(),
        category="A2_FILE",
        source={"layer": "RANSOMWARE_RULE", "domain": "FS", "eventName": "RANSOMWARE_ACTIVITY"},
        detection={"ruleId": "ransomware_bulk_rename", "severity": "MEDIUM", "iocMatched": True},
        payload={
            "reason": "bulk_rename",
            "reviewOnly": True,
            "renameCount": 24,
            "extensionUnchanged": 24,
        },
    )


def test_indicator_semantics_keep_rule_and_priority_independent():
    old = summary()
    new = summary()
    new["detection"].update(iocMatched=False, ruleMatched=True, priorityDelivery=True)
    for frame in (old, new):
        record = normalized(frame)
        assert record["match_kind"] == "behavior" and record["rule_matched"]
        assert (
            record["priority_delivery"]
            and not record["ioc_matched"]
            and not record["auto_investigate"]
        )
        assert record["attributes"]["reported_ioc_matched"] == frame["detection"]["iocMatched"]
        assert record["action"] == "ransomware_signal" and requires_security_event(record)
    chain = registration()
    chain["payload"].update(chainRuleId="chain", chainRuleIds=["chain"])
    chain["detection"].update(ruleId="chain", ruleIds=["chain"], iocMatched=True)
    assert normalized(chain)["match_kind"] == "chain" and normalized(chain)["auto_investigate"]
    malformed = deepcopy(chain)
    malformed["detection"]["ruleIds"] = [["nested"]]
    assert normalized(malformed)["ioc_matched"]
    chain["detection"]["ruleIds"].append("independent")
    assert normalized(chain)["ioc_matched"] and normalized(chain)["chain_rule_id"] == "chain"
    chain["detection"].update(ruleMatched=True, iocMatched=True, ruleId="ioc")
    assert normalized(chain)["match_kind"] == "indicator"
    priority = registration()
    priority["detection"].update(severity="LOW", priorityDelivery=True, ruleMatched=False)
    assert normalized(priority)["priority_delivery"] and not requires_security_event(
        normalized(priority)
    )


def alert(event_id, age=10, replay=False):
    frame = registration()
    frame.update(
        eventId=event_id,
        category="A8_HAP_PERM",
        timestampMs=NOW - age,
        source={
            "layer": "HISYSEVENT",
            "domain": "BUNDLEMANAGER",
            "eventName": "BUNDLE_INSTALL_EXCEPTION",
        },
        payload={},
        eventClock={"wallMs": NOW - age, "monoMs": 8 * MONTH - age, "segment": 2},
        deliveryClock={
            "wallMs": NOW,
            "monoMs": 8 * MONTH,
            "segment": 2,
            "replay": replay,
            "observer": OBSERVER,
            "bootId": BOOT,
        },
    )
    return frame


def test_clock_segments_and_long_offline_no_age_threshold():
    sample = event_clock.observe(alert("real"), NOW)
    assert event_clock.finish(sample, NOW + 7, 5, 7).elapsed == 17
    assert event_clock.finish(sample, NOW + 7000, 5, 7).reason == "receiver_step"
    assert event_clock.observe(alert("late"), NOW, True).reason == "replay"
    for field, value, reason in [
        ("bootId", "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "different_boot"),
        ("segment", 4, "clock_step"),
        ("wallMs", NOW - 60000, "offset_changed"),
        ("monoMs", 99, "reversed_monotonic"),
        ("replay", 0, "missing_anchor"),
        ("observer", "44-12", "different_observer"),
    ]:
        frame = alert("bad")
        frame["deliveryClock"][field] = value
        assert event_clock.observe(frame, NOW).reason == reason
    frame = alert("old", 6 * MONTH, True)
    frame["deliveryClock"].update(observer="45-4400", segment=1)
    replay = event_clock.observe(frame, NOW)
    assert replay.trusted and replay.age == 6 * MONTH and replay.elapsed is None
    assert event_clock.observe(frame, NOW + STEP).reason == "sender_skew"
    frame["timestampMs"] -= STEP
    assert event_clock.observe(frame, NOW).reason == "source_skew"
    frame["timestampMs"] = 2**63
    assert translate_security_event(frame).event.attributes["timestamp_missing"]
    assert event_clock.observe(frame, NOW).reason == "source_skew"
    frame["eventClock"]["monoMs"] = True
    assert event_clock.observe(frame, NOW).reason == "missing_anchor"
    legacy = event_clock.restore([[NOW, STEP, 3], {}, "bad"])
    stats = event_clock.status(legacy, 0, 0)
    assert stats["recent_untrusted_count"] == 1 and stats["last_soc_ingest_ms"] == 3
    assert stats["recent_p95_event_to_commit_ms"] is None
    assert len(event_clock.restore([asdict(replay)] * 120)) == 64


def test_old_session_latency_migration_is_idempotent(tmp_path):
    path = tmp_path / "legacy.json"
    path.write_text(
        json.dumps(
            {
                "sessions": [
                    {
                        "device_id": "rk-a",
                        "alert_ingest_clock_invalid": 1,
                        "alert_ingest_samples": [[NOW, None, 7], [NOW, 31, 5], [NOW, STEP, 4]],
                    }
                ]
            }
        )
    )
    gateway = server.OhosProbeSessionManager(state_path=str(path))
    record = gateway.get_session("rk-a")
    metrics = record.alert_ingest_status()
    assert metrics["invalid_clock_total"] == 3 and metrics["recent_untrusted_reasons"] == {
        "legacy": 3
    }
    assert metrics["last_event_at_ms"] == NOW - STEP and metrics["last_soc_ingest_ms"] == 4
    assert (
        metrics["recent_realtime_count"] == 0 and metrics["recent_p95_event_to_commit_ms"] is None
    )
    path.write_text(json.dumps({"sessions": [record.to_dict()]}))
    reopened = server.OhosProbeSessionManager(state_path=str(path)).get_session("rk-a")
    assert reopened.alert_ingest_status() == metrics


@pytest.mark.asyncio
async def test_signed_dual_replay_skew_duplicate_restart(tmp_path, monkeypatch):
    state = str(tmp_path / "state.json")
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    monkeypatch.setenv("OHOS_PROBE_TOKEN", "soc-test")
    monkeypatch.setattr(
        server, "load_device_registry", lambda: {"rk-a": "a-test", "rk-b": "b-test"}
    )
    monkeypatch.setattr(server, "time_ns", lambda: NOW * 1000000)
    clock = server.datetime

    class Fixed(clock):
        @classmethod
        def now(cls, tz=None):
            return clock.fromtimestamp(NOW / 1000, tz=tz)

    monkeypatch.setattr(server, "datetime", Fixed)
    stored = {}

    async def commit(translated):
        assert "deliveryClock" not in translated.raw_payload
        if translated.idempotency_key in stored:
            return False
        stored[translated.idempotency_key] = build_source_alert(translated)
        return True

    def gateway():
        manager = server.OhosProbeSessionManager(state_path=state)
        manager.set_event_ingest_callback(commit, durable=True)
        return manager

    def sign(frame):
        frame = deepcopy(frame)
        frame["deviceMac"] = device_mac(
            "a-test" if frame["deviceId"] == "rk-a" else "b-test", frame
        )
        frame["mac"] = message_mac("soc-test", frame)
        return frame

    manager = gateway()

    async def send(frame, **kw):
        response = await manager.handle_message(sign(frame), conn_token=frame["deviceId"], **kw)
        assert response["status"] == "ingested", response

    bad = sign(alert("forged"))
    bad["deliveryClock"]["replay"] = True
    assert (await manager.handle_message(bad))["reason"] == "bad_mac"
    for device in ("rk-a", "rk-b"):
        for index in range(1 if device == "rk-a" else 3):
            await send(dict(registration(), eventId=f"repeat-{index}", deviceId=device))
        await send(dict(summary(), eventId="24-renames", deviceId=device))
    for name in ("BUNDLE_INSTALL_EXCEPTION", "HIGH_RISK_EVENT"):
        before = alert(name, 3000, True)
        before["timestampMs"] = NOW - STEP
        before["eventClock"].update(wallMs=NOW - STEP, segment=1)
        before["source"]["eventName"] = name
        await send(before)
    heartbeat = {
        "msgType": "HEARTBEAT",
        "deviceId": "rk-a",
        "bootId": BOOT,
        "timestampMs": NOW,
        "stats": {"ruleMatchedTotal": 1, "iocMatchedTotal": 0},
    }
    assert (await manager.handle_message(sign(heartbeat), conn_token="rk-a"))["status"] == "ok"
    session = manager.get_session("rk-a")
    assert session.stats_json["ruleMatchedTotal"] == 1
    initial = session.alert_ingest_status()
    assert initial["recent_count"] == initial["invalid_clock_total"] == 2
    assert (
        initial["recent_p95_event_to_commit_ms"] is None
        and initial["last_clock_reason"] == "clock_step"
    )
    assert initial["last_event_at_ms"] == NOW - STEP and initial["rule_only_total"] == 1
    assert manager.get_session("rk-b").alert_ingest_status()["recent_count"] == 0
    assert manager.get_session("rk-b").alert_ingest_status()["rule_only_total"] == 1
    assert (
        sum(
            v.normalized.get("clock_at_receive", {}).get("reason") == "clock_step"
            for v in stored.values()
        )
        == 2
    )
    await send(alert("real", 17))
    await send(alert("five", 5 * MONTH, True))
    await send(alert("one", MONTH, False), replay_envelope=True)
    await send(alert("six", 6 * MONTH, True))
    true_ioc = alert("ioc", 13)
    true_ioc["detection"].update(severity="LOW", iocMatched=True, ruleId="ioc-id", ruleMatched=True)
    await send(true_ioc)
    stats = session.alert_ingest_status()
    assert stats["recent_count"] == 7 and stats["recent_realtime_count"] == 2
    assert stats["recent_p95_event_to_commit_ms"] == 17 and stats["last_event_to_commit_ms"] == 13
    assert stats["recent_replay_count"] == 5 and stats["recent_max_replay_age_ms"] == 6 * MONTH
    assert stats["recent_valid_clock_count"] == 5 and stats["recent_untrusted_count"] == 2
    manager.flush_state()
    manager = gateway()
    assert (await manager.handle_message(sign(alert("real", 17, True))))["status"] == "duplicate"
    assert manager.get_session("rk-a").alert_ingest_status() == stats
    print(
        "DUAL_CALIBRATION_PASS registration=4 alerts=0 skew=2 live=2 replay=5 p95_ms=17 restart=1"
    )
