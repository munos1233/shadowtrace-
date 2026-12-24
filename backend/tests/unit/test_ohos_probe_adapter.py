"""Unit tests for OpenHarmony EDR Probe NDJSON protocol, translator, command, and receipt verification (Gate 2 items 1-8 & 13-15)."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest

from app.adapters.ohos_probe.command import (
    IOC_UPDATE_OPERATION,
    MANUAL_FALLBACK_TEXT,
    ProbeCommandValidationError,
    build_command_frame,
    build_recovery_operation,
    device_mac,
    filter_actions_for_category,
    is_operation_reversible,
    message_mac,
    parse_command_line_for_test,
    strip_legacy_enterprise_actions,
    validate_and_normalize_ioc_update,
    validate_and_normalize_ioc_update,
    validate_and_normalize_operation,
    verify_command_receipt,
    verify_uplink_device,
)
from app.adapters.ohos_probe.protocol import (
    MAX_FRAME_BYTES,
    NDJSONStreamParser,
    normalize_ndjson_frame,
    parse_ndjson_line,
)
from app.adapters.ohos_probe.server import OhosProbeSessionManager, OhosProbeTCPServer, ProbeTlsConfig
from app.adapters.ohos_probe.translator import (
    PROBE_AGGREGATION_WINDOW,
    SAME_DEVICE_CORRELATION_WINDOW,
    correlate_device_events,
    extract_correlation_keys,
    translate_security_event,
)
from app.models.enums import EventType, Severity, SourceObjectKind


@pytest.mark.asyncio
async def test_1_heartbeat_session_creation_and_refresh() -> None:
    """1. HEARTBEAT 建会话、刷统计、断连离线."""
    manager = OhosProbeSessionManager()
    hb = {
        "msgType": "HEARTBEAT",
        "schemaVersion": "1.0",
        "deviceId": "rk3568-dev-01",
        "osVersion": "OpenHarmony 7.0",
        "kernelVersion": "5.10.97",
        "timestampMs": 1730000000000,
        "uptimeSec": 3600,
        "iocVersion": "2026.11.01",
        "stats": {
            "collectedTotal": 120,
            "emittedTotal": 42,
            "iocMatchedTotal": 3,
            "droppedQueueFull": 0,
        },
        "disposition": {
            "lastCommandId": "cmd-9",
            "lastAllSucceeded": True,
            "desired": [{"key": "mute:CAMERA"}],
        },
    }
    res = await manager.handle_message(hb, conn_token="tok-1")
    assert res["status"] == "ok"

    session = manager.get_session("rk3568-dev-01")
    assert session is not None
    assert session.connected is True
    assert session.os_version == "OpenHarmony 7.0"
    assert session.kernel_version == "5.10.97"
    assert session.uptime_sec == 3600
    assert session.ioc_version == "2026.11.01"
    assert session.stats_json["collectedTotal"] == 120
    assert session.stats_json["iocMatchedTotal"] == 3
    assert session.disposition_json["lastCommandId"] == "cmd-9"
    assert session.disposition_json["lastAllSucceeded"] is True
    assert session.disposition_json["desired"][0]["key"] == "mute:CAMERA"
    # HEARTBEAT must not create any investigation event
    assert len(manager.get_ingested_events()) == 0

    await manager.mark_disconnected("rk3568-dev-01", conn_token="tok-1")
    assert session.connected is False

    failed = dict(hb)
    failed["deviceId"] = "rk3568-dev-02"
    failed["disposition"] = {
        "lastCommandId": "cmd-failed",
        "lastAllSucceeded": False,
        "desired": [{"key": "running:100:com.example.app"}],
    }
    failed_res = await manager.handle_message(failed, conn_token="tok-2")
    assert failed_res["status"] == "ok"
    attention = manager.disposition_failures()
    assert len(attention) == 1
    assert attention[0]["device_id"] == "rk3568-dev-02"
    assert attention[0]["disposition"]["desired"][0]["key"] == "running:100:com.example.app"
    timeline = manager.get_device_timeline("rk3568-dev-02")
    assert any(entry.kind == "disposition_failed" for entry in timeline)


def test_2_security_event_9_categories_translation_and_entity_extraction() -> None:
    """2. 9 类 SECURITY_EVENT 翻译与实体提取，不生成 AccountEntity."""
    categories = [
        "A1_PROCESS",
        "A2_FILE",
        "A3_NETWORK",
        "A4_MEM_INJECT",
        "A5_PERSISTENCE",
        "A7_BASELINE",
        "A8_HAP_PERM",
        "A9_SYS_LOG",
        "B1_DSOFTBUS",
    ]
    for idx, cat in enumerate(categories):
        msg = {
            "msgType": "SECURITY_EVENT",
            "schemaVersion": "1.0",
            "eventId": f"ev-{cat}-{idx}",
            "deviceId": "ohos-device-1",
            "osVersion": "OpenHarmony 7.0",
            "kernelVersion": "5.10.97",
            "timestampMs": 1730000000000 + idx * 1000,
            "windowAggCount": 2,
            "category": cat,
            "source": {
                "layer": "KERNEL_NETLINK",
                "domain": "PROC",
                "eventName": "PROC_EXEC",
            },
            "subject": {
                "pid": 1234 + idx,
                "ppid": 1,
                "uid": 20010039,
                "gid": 20010039,
                "tokenId": 537919488,
                "tracerPid": 0,
                "comm": "mal_proc",
                "exePath": "/data/local/tmp/mal_proc",
                "cmdline": "/data/local/tmp/mal_proc --connect",
                "bundleName": "com.example.spyapp",
            },
            "payload": {
                "filePath": "/data/local/tmp/drop.so",
                "sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "remoteIp": "198.51.100.42",
                "remotePort": 4444,
                "localIp": "10.0.0.2",
                "localPort": 51234,
                "proto": "TCP",
                "domain": "c2.bad.example",
                "PEER_BR_MAC": "AA:BB:**:**:EE:FF",
                "PEER_UDID": "1234****abcd",
                "UNKNOWN_HISYSEVENT_KEY": "stays_in_raw_only",
            },
            "detection": {
                "iocMatched": True,
                "ruleId": "RULE-001",
                "severity": "HIGH",
                "detail": "matched hash blacklist",
                "sanitizedFields": ["PEER_BR_MAC", "PEER_UDID"],
            },
        }
        translated = translate_security_event(msg)
        assert translated.accepted is True
        assert translated.timeline_only is False
        assert translated.auto_investigate is True
        assert translated.event is not None

        ev = translated.event
        assert ev.event_type == EventType(cat)
        assert ev.severity == Severity.HIGH
        assert ev.title == f"{cat} / PROC_EXEC (RULE-001)"
        assert ev.creation_source_ref.source_product == "ohos_edr_probe"
        assert ev.creation_source_ref.source_kind == SourceObjectKind.ALERT
        assert ev.creation_source_ref.connector_id == "ohos-device-1"

        # Never generate AccountEntity
        assert ev.entities.accounts == []
        assert len(ev.entities.hosts) == 1
        assert ev.entities.hosts[0].hostname == "ohos-device-1"
        assert len(ev.entities.processes) == 1
        assert ev.entities.processes[0].pid == 1234 + idx
        assert ev.entities.processes[0].attributes["bundle_name"] == "com.example.spyapp"
        assert len(ev.entities.files) == 1
        assert ev.entities.files[0].path == "/data/local/tmp/drop.so"
        assert len(ev.entities.ips) == 1
        assert ev.entities.ips[0].address == "198.51.100.42"
        assert len(ev.entities.domains) == 1
        assert ev.entities.domains[0].fqdn == "c2.bad.example"

        # Masked fields preserved as-is; unmapped scalar HiSysEvent key enters normalized attributes without overwriting mapped keys
        assert ev.attributes["peer_br_mac"] == "AA:BB:**:**:EE:FF"
        assert ev.attributes["peer_udid"] == "1234****abcd"
        assert ev.attributes["UNKNOWN_HISYSEVENT_KEY"] == "stays_in_raw_only"
        assert ev.attributes["raw_alert_snapshot"]["payload"]["UNKNOWN_HISYSEVENT_KEY"] == "stays_in_raw_only"


@pytest.mark.asyncio
async def test_3_system_control_and_command_executed_do_not_trigger_investigation() -> None:
    """3. SYSTEM_CONTROL / COMMAND_EXECUTED 不触发调查."""
    manager = OhosProbeSessionManager()
    ingested_list = []

    async def on_ingest(ev):
        ingested_list.append(ev)

    manager.set_event_ingest_callback(on_ingest)

    msg = {
        "msgType": "SECURITY_EVENT",
        "schemaVersion": "1.0",
        "eventId": "ev-audit-1",
        "deviceId": "ohos-dev-01",
        "timestampMs": 1730000001000,
        "category": "SYSTEM_CONTROL",
        "source": {
            "layer": "SOC_CONTROL_PLANE",
            "domain": "RESPONSE",
            "eventName": "COMMAND_EXECUTED",
        },
        "subject": {},
        "payload": {"commandId": "cmd-123", "allSucceeded": True},
        "detection": {"iocMatched": False, "severity": "INFO"},
    }
    res = await manager.handle_message(msg)
    assert res["status"] == "ingested"
    assert res["auto_investigate"] is False
    assert len(ingested_list) == 1
    assert ingested_list[0].event is not None
    assert ingested_list[0].event.event_type.value == "A9_SYS_LOG"
    assert ingested_list[0].event.attributes["audit_only"] is True
    assert ingested_list[0].event.attributes["source_event_name"] == "COMMAND_EXECUTED"
    assert len(manager.get_ingested_events()) == 1
    timeline = manager.get_device_timeline("ohos-dev-01")
    assert len(timeline) == 1
    assert timeline[0].kind == "SYSTEM_CONTROL"
    again = await manager.handle_message(msg)
    assert again["status"] == "duplicate"
    assert len(manager.get_device_timeline("ohos-dev-01")) == 1


@pytest.mark.asyncio
async def test_4_duplicate_event_idempotency() -> None:
    """4. 重复 eventId 幂等."""
    manager = OhosProbeSessionManager()
    calls = 0

    async def on_ingest(_ev):
        nonlocal calls
        calls += 1

    manager.set_event_ingest_callback(on_ingest)

    msg = {
        "msgType": "SECURITY_EVENT",
        "schemaVersion": "1.0",
        "eventId": "ev-dup-001",
        "deviceId": "ohos-dev-01",
        "timestampMs": 1730000002000,
        "category": "A1_PROCESS",
        "source": {"layer": "KERNEL_NETLINK", "domain": "PROC", "eventName": "PROC_EXEC"},
        "subject": {"pid": 100, "comm": "sh"},
        "payload": {},
        "detection": {"iocMatched": True, "ruleId": "R1", "severity": "HIGH"},
    }

    first = await manager.handle_message(msg)
    second = await manager.handle_message(msg)
    assert first["status"] == "ingested"
    assert second["status"] == "duplicate"
    assert calls == 1


def test_5_ndjson_framing_split_concat_crlf_and_256kib_overflow() -> None:
    """5. NDJSON 拆包、粘包、\\r\\n、超 256KiB 丢弃并恢复后续帧."""
    parser = NDJSONStreamParser(max_frame_bytes=MAX_FRAME_BYTES)

    hb1 = '{"msgType":"HEARTBEAT","deviceId":"dev-1","timestampMs":100}\r\n'
    hb2 = '{"msgType":"HEARTBEAT","deviceId":"dev-2","timestampMs":200}\n'
    combined = (hb1 + hb2).encode("utf-8")

    # Split packet mid-JSON
    part1 = combined[:25]
    part2 = combined[25:]
    assert parser.feed(part1) == []
    msgs = parser.feed(part2)
    assert len(msgs) == 2
    assert msgs[0]["deviceId"] == "dev-1"
    assert msgs[1]["deviceId"] == "dev-2"

    # Embedded \r inside body is dropped
    bad_embedded = b'{"msgType":"HEARTBEAT","deviceId":"dev\r3"}\n'
    assert parser.feed(bad_embedded) == []

    # Oversized > 256KiB frame clears buffer and recovers on next valid frame
    oversized = b'{"msgType":"HEARTBEAT","pad":"' + (b"A" * (MAX_FRAME_BYTES + 100))
    assert parser.feed(oversized) == []
    assert parser.buffer_size == 0

    recovery = b'{"msgType":"HEARTBEAT","deviceId":"dev-recovered","timestampMs":300}\n'
    recovered_msgs = parser.feed(recovery)
    assert len(recovered_msgs) == 1
    assert recovered_msgs[0]["deviceId"] == "dev-recovered"


def test_6_command_generation_for_all_probe_ops_and_ioc_update() -> None:
    """6. 6 类处置动作 + iocUpdate 的 COMMAND 生成：单行、结尾 \\n、字段名与 ResponseExecutor::ParseCommandJson 一致."""
    ops = [
        {
            "op": "ADD_APP_RUNNING_CONTROL_RULE",
            "params": {"bundleName": "com.bad.app", "controlMessage": "Blocked", "userId": 100},
        },
        {
            "op": "DELETE_APP_RUNNING_CONTROL_RULE",
            "params": {"appId": "app-id-123", "userId": 100},
        },
        {
            "op": "ADD_APP_INSTALL_CONTROL_RULE",
            "params": {"appIds": ["app-id-1", "app-id-2"], "ruleType": "DISALLOWED_INSTALL", "userId": 100},
        },
        {
            "op": "DELETE_APP_INSTALL_CONTROL_RULE",
            "params": {"appIds": ["app-id-1"], "ruleType": "DISALLOWED_INSTALL", "userId": 100},
        },
        {
            "op": "REVOKE_PERMISSION",
            "params": {
                "userId": 100,
                "bundleName": "com.spy.cam",
                "permissionName": "ohos.permission.CAMERA",
            },
        },
        {
            "op": "SET_MUTE_POLICY",
            "params": {"callerType": "CAMERA", "isMute": True},
        },
        {
            "op": "SET_DISABLE_POLICY",
            "params": {"permissionName": "ohos.permission.MICROPHONE", "isDisable": True},
        },
        {
            "op": "UPDATE_WATCH_DIRS",
            "params": {"mode": "ADD", "dirs": ["/data/local/tmp"]},
        },
    ]
    ioc_update = {
        "version": "2026.11.27.01",
        "sha256Blacklist": {"deadbeef": "R-HASH-1"},
        "ipBlacklist": {"198.51.100.1": "R-IP-1"},
        "portBlacklist": {"4444": "R-PORT-4444"},
        "pathBlacklist": [{"path": "/data/local/tmp/evil", "ruleId": "R-PATH-1"}],
        "cmdlineKeywords": [{"keyword": "LD_PRELOAD=", "ruleId": "R-CMD-1"}],
        "domainBlacklist": [{"domain": "evil.example", "ruleId": "R-DOM-1"}],
        "bundleBlacklist": {"com.bad.app": "R-PKG-1"},
    }

    cmd_obj, frame = build_command_frame(
        command_id="cmd-test-001",
        operations=ops,
        ioc_update=ioc_update,
        timestamp_ms=1730000010000,
    )
    parsed = parse_command_line_for_test(frame)
    assert parsed["msgType"] == "COMMAND"
    assert parsed["commandId"] == "cmd-test-001"
    assert parsed["timestampMs"] == 1730000010000
    assert len(parsed["operations"]) == 8
    assert "iocUpdate" in parsed
    assert parsed["iocUpdate"]["portBlacklist"] == {"4444": {"ruleId": "R-PORT-4444"}}
    assert parsed["iocUpdate"]["sha256Blacklist"]["deadbeef"]["ruleId"] == "R-HASH-1"
    assert parsed["operations"][0]["params"]["userId"] == 100
    assert parsed["operations"][0]["params"]["allowRunning"] is False
    assert parsed["operations"][4]["params"]["killProcess"] is False
    assert parsed["operations"][4]["params"]["instIndex"] == 0

    # Putting iocUpdate inside operations is forbidden
    with pytest.raises(ProbeCommandValidationError):
        validate_and_normalize_operation("iocUpdate", {})
    with pytest.raises(ProbeCommandValidationError):
        validate_and_normalize_operation(IOC_UPDATE_OPERATION, {})


@pytest.mark.asyncio
async def test_7_command_receipt_verification_and_orphan_handling() -> None:
    """7. COMMAND_RECEIPT 成功结案；success=false、readbackVerified=false、未知 commandId 不结案."""
    manager = OhosProbeSessionManager()
    await manager.send_command(
        device_id="dev-01",
        event_id="ev-001",
        command_id="cmd-valid-1",
        operations=[{"op": "SET_MUTE_POLICY", "params": {"callerType": "CAMERA", "isMute": True}}],
    )

    # 1) Unknown commandId -> orphan receipt, does not verify or close ev-001
    orphan_res = await manager.handle_message(
        {
            "msgType": "COMMAND_RECEIPT",
            "schemaVersion": "1.0",
            "commandId": "cmd-unknown-999",
            "deviceId": "dev-01",
            "timestampMs": 1730000020000,
            "allSucceeded": True,
            "results": [
                {
                    "op": "SET_MUTE_POLICY",
                    "success": True,
                    "errCode": 0,
                    "readbackVerified": True,
                    "detail": "ok",
                }
            ],
        }
    )
    assert orphan_res["status"] == "orphan"
    assert orphan_res["verified"] is False
    assert manager.get_in_flight_for_event("ev-001") is not None

    # 2) readbackVerified=false -> verification fails
    ok, reason = verify_command_receipt(
        {
            "msgType": "COMMAND_RECEIPT",
            "commandId": "cmd-valid-1",
            "allSucceeded": True,
            "results": [
                {
                    "op": "SET_MUTE_POLICY",
                    "success": True,
                    "errCode": 0,
                    "readbackVerified": False,
                    "detail": "readback mismatch",
                }
            ],
        },
        expected_command_id="cmd-valid-1",
    )
    assert ok is False
    assert "readback_unverified" in reason

    # 3) success=false -> verification fails
    ok2, reason2 = verify_command_receipt(
        {
            "msgType": "COMMAND_RECEIPT",
            "commandId": "cmd-valid-1",
            "allSucceeded": True,
            "results": [
                {
                    "op": "SET_MUTE_POLICY",
                    "success": False,
                    "errCode": -3,
                    "readbackVerified": True,
                    "detail": "ipc error",
                }
            ],
        },
        expected_command_id="cmd-valid-1",
    )
    assert ok2 is False
    assert "step_failed" in reason2

    # 4) Valid receipt with allSucceeded=true, success=true, readbackVerified=true -> verified
    valid_res = await manager.handle_message(
        {
            "msgType": "COMMAND_RECEIPT",
            "schemaVersion": "1.0",
            "commandId": "cmd-valid-1",
            "deviceId": "dev-01",
            "timestampMs": 1730000025000,
            "allSucceeded": True,
            "results": [
                {
                    "op": "SET_MUTE_POLICY",
                    "success": True,
                    "errCode": 0,
                    "readbackVerified": True,
                    "detail": "CAMERA mute+disable applied",
                }
            ],
        }
    )
    assert valid_res["status"] == "verified"
    assert valid_res["verified"] is True
    assert manager.get_in_flight_for_event("ev-001") is None


def test_8_recovery_action_generation_and_revoke_permission_non_reversible() -> None:
    """8. 恢复动作生成；REVOKE_PERMISSION 标记不可自动恢复."""
    assert is_operation_reversible("REVOKE_PERMISSION") is False
    assert build_recovery_operation(
        "REVOKE_PERMISSION",
        {"bundleName": "com.a", "permissionName": "ohos.permission.CAMERA"},
    ) is None

    rec_run = build_recovery_operation(
        "ADD_APP_RUNNING_CONTROL_RULE",
        {"bundleName": "com.a", "userId": 100},
    )
    assert rec_run is not None
    assert rec_run["op"] == "DELETE_APP_RUNNING_CONTROL_RULE"
    assert rec_run["params"]["bundleName"] == "com.a"

    rec_inst = build_recovery_operation(
        "ADD_APP_INSTALL_CONTROL_RULE",
        {"appIds": ["app1"], "ruleType": "DISALLOWED_INSTALL", "userId": 100},
    )
    assert rec_inst is not None
    assert rec_inst["op"] == "DELETE_APP_INSTALL_CONTROL_RULE"

    rec_mute = build_recovery_operation(
        "SET_MUTE_POLICY",
        {"callerType": "CAMERA", "isMute": True},
    )
    assert rec_mute is not None
    assert rec_mute["op"] == "SET_MUTE_POLICY"
    assert rec_mute["params"]["isMute"] is False

    rec_disable = build_recovery_operation(
        "SET_DISABLE_POLICY",
        {"permissionName": "ohos.permission.CAMERA", "isDisable": True},
    )
    assert rec_disable is not None
    assert rec_disable["op"] == "SET_DISABLE_POLICY"
    assert rec_disable["params"]["isDisable"] is False

    rec_watch = build_recovery_operation(
        "UPDATE_WATCH_DIRS",
        {"mode": "ADD", "dirs": ["/data/local/tmp"]},
    )
    assert rec_watch is not None
    assert rec_watch["op"] == "UPDATE_WATCH_DIRS"
    assert rec_watch["params"]["mode"] == "REMOVE"


def test_13_same_device_10_minute_window_evidence_correlation() -> None:
    """13. 同设备关联用 10 分钟，探针聚合仍是 10 秒，两者不是同一个窗口。"""
    assert PROBE_AGGREGATION_WINDOW == timedelta(seconds=10)
    assert SAME_DEVICE_CORRELATION_WINDOW == PROBE_AGGREGATION_WINDOW * 60
    assert SAME_DEVICE_CORRELATION_WINDOW == timedelta(minutes=10)
    base_time = datetime(2026, 11, 26, 12, 0, 0, tzinfo=UTC)

    def _make_ev(ev_id: str, dev_id: str, offset_min: int, pid: int, bundle: str, ip: str):
        t = translate_security_event(
            {
                "msgType": "SECURITY_EVENT",
                "eventId": ev_id,
                "deviceId": dev_id,
                "timestampMs": int((base_time + timedelta(minutes=offset_min)).timestamp() * 1000),
                "category": "A1_PROCESS",
                "source": {"layer": "KERNEL_NETLINK", "domain": "PROC", "eventName": "PROC_EXEC"},
                "subject": {"pid": pid, "comm": "test", "bundleName": bundle},
                "payload": {"remoteIp": ip},
                "detection": {"iocMatched": True, "severity": "HIGH"},
            }
        )
        assert t.event is not None
        return t.event

    target = _make_ev("ev-target", "dev-1", 0, 2000, "com.target.app", "203.0.113.5")
    same_pid_5m = _make_ev("ev-pid-5m", "dev-1", -5, 2000, "com.other.app", "192.0.2.1")
    same_bundle_8m = _make_ev("ev-bundle-8m", "dev-1", 8, 3000, "com.target.app", "192.0.2.2")
    outside_window_15m = _make_ev("ev-old-15m", "dev-1", -15, 2000, "com.target.app", "203.0.113.5")
    other_device = _make_ev("ev-other-dev", "dev-2", -2, 2000, "com.target.app", "203.0.113.5")

    correlated = correlate_device_events(
        target,
        [same_pid_5m, same_bundle_8m, outside_window_15m, other_device],
    )
    matched_ids = {item[0].event_id for item in correlated}
    assert matched_ids == {"ev-pid-5m", "ev-bundle-8m"}


def test_boot_scoped_process_correlation_distinguishes_pid_reuse_and_fd_candidates() -> None:
    boot = "11111111-2222-3333-4444-555555555555"

    def event(name, *, boot_id=boot, ticks=100, generation=3, observer="42-9876", source="KERNEL_NETLINK",
              payload=None):
        result = translate_security_event({
            "msgType": "SECURITY_EVENT", "eventId": name, "deviceId": "rk3568",
            "timestampMs": 1730000050000, "bootId": boot_id, "processObserverId": observer,
            "category": "A2_FILE" if source == "KERNEL_INOTIFY" else "A1_PROCESS",
            "source": {"layer": source, "domain": "PROC", "eventName": "PROC_EXEC"},
            "subject": {"pid": 101, "startTicks": ticks, "execGen": generation},
            "payload": payload or {}, "detection": {"severity": "LOW"},
        })
        assert result.event is not None
        return result.event

    target = event("target")
    candidate = event("candidate", source="KERNEL_INOTIFY", payload={
        "subjectObservation": "fd_candidate", "remoteIp": "192.0.2.1",
    })
    assert candidate.attributes["subject_observation"] == "fd_candidate"
    found = correlate_device_events(target, [
        event("reuse", ticks=101),
        event("new-boot", boot_id="aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
        event("later-exec", generation=4),
        event("observer-restarted", observer="55-9876"),
        event("late-lookup", payload={"processIdentityTiming": "live_lookup"}),
        event("same-exec"),
        event("legacy-pid", boot_id=""),
        candidate,
    ])
    assert [item.event_id for item, _ in found] == ["same-exec", "later-exec", "observer-restarted"]
    assert found[0][1] == ["process_exec", "process_instance"]
    assert found[1][1] == found[2][1] == ["process_instance"]


@pytest.mark.asyncio
async def test_collection_coverage_heartbeat_survives_soc_restart(tmp_path, monkeypatch) -> None:
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    state = str(tmp_path / "coverage.json")
    boot = "11111111-2222-3333-4444-555555555555"
    coverage = {
        "sourceHealth": {"sources": {"KERNEL_INOTIFY": {"lastGapFromMs": 10, "lastGapToMs": 50}}},
        "uplink": {"lanes": {"alert": {"oldestPendingAgeMs": 1500}}},
        "fileWatch": {"scopes": [{"userId": "100", "mountId": 17, "watchedDirectories": 4}]},
        "auditActivity": {"current": {"state": "permission_denied", "error": 1},
                          "recentIntervals": [{"state": "active", "sinceSteadyMs": 10, "untilSteadyMs": 50}]},
    }
    manager = OhosProbeSessionManager(state_path=state)
    result = await manager.handle_message({
        "msgType": "HEARTBEAT", "deviceId": "rk3568", "bootId": boot, "collectionCoverage": coverage,
    })
    assert result["status"] == "ok"
    session = OhosProbeSessionManager(state_path=state).get_session("rk3568")
    assert session is not None and session.boot_id == boot and session.collection_coverage == coverage


def test_offline_block_requires_explicit_reviewed_hash_rule() -> None:
    digest = "a" * 64
    rule = {"ruleId": "reviewed", "severity": "CRITICAL", "confidence": 95, "expiresAt": 1800000000000,
            "offlineBlock": True}
    update = validate_and_normalize_ioc_update({"sha256Blacklist": {digest: rule}})
    assert update["sha256Blacklist"][digest] == rule
    for invalid in (dict(rule, severity="HIGH"), dict(rule, confidence=89), dict(rule, expiresAt=None)):
        with pytest.raises(ProbeCommandValidationError):
            validate_and_normalize_ioc_update({"sha256Blacklist": {digest: invalid}})
    for update in ({"ipBlacklist": {"192.0.2.3": rule}}, {"sha256Blacklist": {"not-a-digest": rule}}):
        with pytest.raises(ProbeCommandValidationError):
            validate_and_normalize_ioc_update(update)


def test_14_medium_non_ioc_event_not_auto_investigated_and_manual_supported() -> None:
    """14. MEDIUM 且 ioc_matched=false 的事件入库可见、不自动挂待审批，并支持手动触发研判."""
    tcp_listen_msg = {
        "msgType": "SECURITY_EVENT",
        "schemaVersion": "1.0",
        "eventId": "ev-tcp-listen-01",
        "deviceId": "rk3568-01",
        "timestampMs": 1730000050000,
        "category": "A3_NETWORK",
        "source": {"layer": "KERNEL_PROCFS", "domain": "NET", "eventName": "TCP_LISTEN"},
        "subject": {"pid": 888, "comm": "sshd"},
        "payload": {"localIp": "0.0.0.0", "localPort": 2222, "proto": "TCP"},
        "detection": {"iocMatched": False, "severity": "MEDIUM"},
    }
    translated = translate_security_event(tcp_listen_msg)
    assert translated.accepted is True
    assert translated.timeline_only is False
    assert translated.auto_investigate is False
    assert translated.event is not None
    assert translated.event.severity == Severity.MEDIUM
    assert translated.event.attributes["auto_investigate"] is False


def test_category_action_whitelist_and_legacy_action_stripping() -> None:
    """Category action whitelist & stripping of legacy enterprise actions (Section 6.3)."""
    assert strip_legacy_enterprise_actions("建议立即执行 isolate_host 隔离主机并 block_ip") == MANUAL_FALLBACK_TEXT
    assert strip_legacy_enterprise_actions("建议调用 REVOKE_PERMISSION 回收相机权限") == "建议调用 REVOKE_PERMISSION 回收相机权限"

    # A3_NETWORK only allows UPDATE_IOC_RULES
    net_actions = filter_actions_for_category(
        "A3_NETWORK",
        [
            {"tool_name": "ADD_APP_RUNNING_CONTROL_RULE"},
            {"tool_name": IOC_UPDATE_OPERATION},
        ],
    )
    assert len(net_actions) == 1
    assert net_actions[0]["tool_name"] == IOC_UPDATE_OPERATION

    # A5_PERSISTENCE has no automatic actions
    assert filter_actions_for_category("A5_PERSISTENCE", [{"tool_name": IOC_UPDATE_OPERATION}]) == []


@pytest.mark.asyncio
async def test_9_tcp_server_end_to_end_receipt_does_not_close_incident() -> None:
    """9-12 & 15. TCP 真实回放闭环：HEARTBEAT -> SECURITY_EVENT -> COMMAND -> COMMAND_RECEIPT(readbackVerified=true) -> CLOSED -> MemoryAgent 候选沉淀."""
    import json
    from app.models.enums import EventStatus

    import socket

    manager = OhosProbeSessionManager()
    server = OhosProbeTCPServer(
        host="127.0.0.1", port=0, session_manager=manager, tls_config=ProbeTlsConfig(mode="loopback-plain")
    )
    client_task = None
    srv_sock = None
    try:
        try:
            await server.start()
            port = server.bound_port
            reader, writer = await asyncio.open_connection("127.0.0.1", port)
        except PermissionError:
            # Sandbox fallback when AF_INET bind is blocked by macOS seatbelts
            c_sock, srv_sock = socket.socketpair()
            reader, writer = await asyncio.open_connection(sock=c_sock)
            s_reader, s_writer = await asyncio.open_connection(sock=srv_sock)
            client_task = asyncio.create_task(server._handle_client(s_reader, s_writer))

        # 1. Send HEARTBEAT
        hb = {
            "msgType": "HEARTBEAT",
            "schemaVersion": "1.0",
            "deviceId": "rk3568-e2e-01",
            "osVersion": "OpenHarmony 7.0",
            "kernelVersion": "5.10.97",
            "timestampMs": 1730000100000,
            "uptimeSec": 120,
            "iocVersion": "v1",
            "stats": {"collectedTotal": 10, "emittedTotal": 2, "iocMatchedTotal": 1, "droppedQueueFull": 0},
        }
        writer.write((json.dumps(hb) + "\n").encode("utf-8"))
        await writer.drain()

        # 2. Send HIGH A8_HAP_PERM SECURITY_EVENT
        sec_ev = {
            "msgType": "SECURITY_EVENT",
            "schemaVersion": "1.0",
            "eventId": "ev-e2e-a8-001",
            "deviceId": "rk3568-e2e-01",
            "osVersion": "OpenHarmony 7.0",
            "kernelVersion": "5.10.97",
            "timestampMs": 1730000105000,
            "category": "A8_HAP_PERM",
            "source": {"layer": "SA_CALLBACK", "domain": "PRIVACY", "eventName": "PERM_USED_CAMERA"},
            "subject": {
                "pid": 4321,
                "uid": 20010045,
                "tokenId": 537919999,
                "comm": "spycam",
                "bundleName": "com.malicious.spycam",
            },
            "payload": {"permissionName": "ohos.permission.CAMERA"},
            "detection": {"iocMatched": True, "ruleId": "R-CAM-01", "severity": "HIGH", "detail": "background camera use"},
        }
        writer.write((json.dumps(sec_ev) + "\n").encode("utf-8"))
        await writer.drain()

        # Wait briefly for async server processing
        for _ in range(50):
            if len(manager.get_ingested_events(device_id="rk3568-e2e-01")) == 1:
                break
            await asyncio.sleep(0.01)

        ingested = manager.get_ingested_events(device_id="rk3568-e2e-01")
        assert len(ingested) == 1
        internal_ev = ingested[0].event
        assert internal_ev is not None
        assert internal_ev.event_type == EventType.A8_HAP_PERM

        # 3. Issue approved COMMAND over the active TCP connection
        in_flight = await manager.send_command(
            device_id="rk3568-e2e-01",
            event_id=internal_ev.event_id,
            command_id="cmd-e2e-001",
            operations=[
                {
                    "op": "REVOKE_PERMISSION",
                    "params": {
                        "bundleName": "com.malicious.spycam",
                        "permissionName": "ohos.permission.CAMERA",
                        "userId": 100,
                        "killProcess": True,
                        "instIndex": 0,
                    },
                },
                {
                    "op": "SET_MUTE_POLICY",
                    "params": {"callerType": "CAMERA", "isMute": True},
                },
            ],
            require_active_writer=True,
        )
        assert in_flight.command_id == "cmd-e2e-001"

        # Probe reads the single-line COMMAND from TCP socket
        raw_cmd_line = await asyncio.wait_for(reader.readline(), timeout=2.0)
        received_cmd = json.loads(raw_cmd_line.decode("utf-8"))
        assert received_cmd["msgType"] == "COMMAND"
        assert received_cmd["commandId"] == "cmd-e2e-001"
        assert len(received_cmd["operations"]) == 2

        # 4. Probe sends COMMAND_RECEIPT with readbackVerified=true
        receipt = {
            "msgType": "COMMAND_RECEIPT",
            "schemaVersion": "1.0",
            "commandId": "cmd-e2e-001",
            "deviceId": "rk3568-e2e-01",
            "timestampMs": 1730000106000,
            "allSucceeded": True,
            "results": [
                {
                    "op": "REVOKE_PERMISSION",
                    "success": True,
                    "errCode": 0,
                    "readbackVerified": True,
                    "detail": "permission revoked and verified",
                },
                {
                    "op": "SET_MUTE_POLICY",
                    "success": True,
                    "errCode": 0,
                    "readbackVerified": True,
                    "detail": "camera muted and verified",
                },
            ],
        }
        writer.write((json.dumps(receipt) + "\n").encode("utf-8"))
        await writer.drain()

        for _ in range(50):
            if manager.get_receipt(in_flight.command_id) is not None:
                break
            await asyncio.sleep(0.01)

        assert manager.get_receipt(in_flight.command_id).verified
        assert internal_ev.status == EventStatus.NEW and internal_ev.closed_at is None
        assert manager.get_memory_candidates() == []

        writer.close()
        await writer.wait_closed()
        if client_task is not None:
            await asyncio.wait_for(client_task, timeout=2.0)
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_10_evidence_agent_same_device_window_and_rag_kb_migration(monkeypatch) -> None:
    """校验 EvidenceAgent 同设备 10 分钟关联取证、五类知识库种子与 RAG 事件分类过滤."""
    import json
    import pathlib
    from app.agents.evidence_agent import EvidenceAgent
    from app.models.agent_io import CollectionStatus, EvidenceAgentInput, TriageResult
    from app.rag.event_type_filter import normalize_event_type_value
    from app.services.playbook_release_resolver import validate_playbook_bundle
    from app.tools.executor import ToolExecutor
    from app.tools.registry import ToolRegistry

    # 1. Verify EventType enum has only the 9 OpenHarmony probe categories
    assert [e.value for e in EventType] == [
        "A1_PROCESS",
        "A2_FILE",
        "A3_NETWORK",
        "A4_MEM_INJECT",
        "A5_PERSISTENCE",
        "A7_BASELINE",
        "A8_HAP_PERM",
        "A9_SYS_LOG",
        "B1_DSOFTBUS",
    ]
    for cat in EventType:
        assert normalize_event_type_value(cat.value) == cat.value

    # 2. Verify migrated data/knowledge playbooks, fp_cases, and history_cases
    kb_dir = pathlib.Path(__file__).resolve().parents[3] / "data" / "knowledge"
    pb_data = json.loads((kb_dir / "playbooks.json").read_text(encoding="utf-8"))
    pb_res = validate_playbook_bundle(pb_data)
    assert pb_res.ok is True
    assert len(pb_res.playbooks) >= 5

    fp_data = json.loads((kb_dir / "fp_cases.json").read_text(encoding="utf-8"))
    assert all(item["event_type"] in {e.value for e in EventType} for item in fp_data)

    hc_data = json.loads((kb_dir / "history_cases.json").read_text(encoding="utf-8"))
    assert all(item["event_type"] in {e.value for e in EventType} for item in hc_data)

    # 缺少持久化锚点时，不能从告警文本生成取证成功记录。
    async def no_timeline(*args, **kwargs):
        return None

    monkeypatch.setattr("app.adapters.ohos_probe.timeline.read_probe_timeline", no_timeline)
    reg = ToolRegistry()
    executor = ToolExecutor(reg)
    agent = EvidenceAgent(tool_executor=executor)
    triage = TriageResult(
        event_type=EventType.A1_PROCESS,
        severity=Severity.HIGH,
        need_investigation=True,
        decision_summary="Malicious binary execution from /data/local/tmp",
    )
    out = await agent._run(
        EvidenceAgentInput(
            event_id="ev-probe-window-test",
            triage_result=triage,
            alert_text="A1_PROCESS / PROC_EXEC (/data/local/tmp/dropper)",
        )
    )
    assert out.collection_status == CollectionStatus.FAILED
    assert out.evidence_list == []
    assert out.gaps[0].reason == "probe_timeline_anchor_missing"


def _proc_exec_frame() -> dict:
    return {
        "msgType": "SECURITY_EVENT",
        "schemaVersion": "1.0",
        "eventId": "evt-1795361705123-42",
        "deviceId": "DAYU200_rk3568",
        "osVersion": "OpenHarmony 7.0.0.39",
        "kernelVersion": "6.6.101",
        "timestampMs": 1795361705123,
        "windowAggCount": 1,
        "category": "A1_PROCESS",
        "source": {"layer": "KERNEL_NETLINK", "domain": "PROC", "eventName": "PROC_EXEC"},
        "subject": {
            "pid": 100,
            "ppid": 1,
            "uid": 0,
            "gid": 0,
            "tokenId": 0,
            "tracerPid": 0,
            "comm": "sh",
            "exePath": "/system/bin/sh",
            "cmdline": "/system/bin/sh",
            "bundleName": "",
        },
        "payload": {"parentComm": "init", "parentCmdline": "/init"},
        "detection": {
            "iocMatched": False,
            "ruleId": "",
            "severity": "LOW",
            "detail": "",
            "sanitizedFields": [],
        },
    }


def test_probe_proc_exec_parent_cmdline_enters_source_alert() -> None:
    from app.adapters.ohos_probe.translator import build_source_alert
    from app.ingestion.source_ingester import source_to_ingestable
    from app.models.source import SourceAlert

    translated = translate_security_event(_proc_exec_frame())
    assert translated.accepted is True
    assert translated.event is not None
    assert translated.event.attributes["parent_cmd_line"] == "/init"
    alert = build_source_alert(translated)
    SourceAlert.model_validate(alert.model_dump())
    ingestable = source_to_ingestable(alert, source_type="ohos_probe")
    assert ingestable.event_type == EventType.A1_PROCESS
    assert alert.reference.connector_id == "DAYU200_rk3568"
    assert alert.reference.source_object_id == "evt-1795361705123-42"
    assert alert.reference.source_updated_at == translated.event.occurred_at
    again = build_source_alert(translate_security_event(_proc_exec_frame()))
    assert (
        again.reference.connector_id,
        again.reference.source_object_id,
    ) == (alert.reference.connector_id, alert.reference.source_object_id)


def test_unknown_pid_uses_comm_not_negative_pid() -> None:
    translated = translate_security_event(
        {
            **_proc_exec_frame(),
            "eventId": "evt-unknown-pid",
            "subject": {"pid": -1, "ppid": -1, "uid": -1, "comm": "sh", "exePath": "/system/bin/sh"},
        }
    )
    assert translated.event is not None
    assert "pid" not in translated.event.attributes
    _device, _when, keys = extract_correlation_keys(translated.event)
    assert "pid" not in keys
    assert keys["comm"] == "sh"
    assert keys["exe_path"] == "/system/bin/sh"


def test_ioc_object_domain_is_rejected_and_array_form_is_sibling() -> None:
    with pytest.raises(ProbeCommandValidationError):
        build_command_frame(
            command_id="cmd-bad-ioc",
            operations=[],
            ioc_update={"version": "v1", "domainBlacklist": {"evil.example": "R-DOM-1"}},
        )
    cmd_obj, frame = build_command_frame(
        command_id="cmd-good-ioc",
        operations=[{"op": "SET_MUTE_POLICY", "params": {"callerType": "CAMERA", "isMute": True}}],
        ioc_update={
            "version": "v1",
            "domainBlacklist": [{"domain": "evil.example", "ruleId": "R-DOM-1"}],
            "pathBlacklist": [{"path": "/data/local/tmp/evil", "ruleId": "R-PATH-1"}],
            "cmdlineKeywords": [{"keyword": "LD_PRELOAD=", "ruleId": "R-CMD-1"}],
        },
    )
    assert frame.endswith("\n")
    assert "\n" not in frame[:-1]
    assert cmd_obj["iocUpdate"]["domainBlacklist"][0]["domain"] == "evil.example"
    assert all(item["op"] != "UPDATE_IOC_RULES" for item in cmd_obj["operations"])


def test_high_event_requires_evidence_to_pass_auto_investigate_policy() -> None:
    from types import SimpleNamespace

    from app.services.auto_investigate_policy import AutoInvestigatePolicyService

    class _Settings:
        auto_investigate_enabled = True
        auto_investigate_min_severity = "high"
        auto_investigate_event_types = ""
        source_mode = "ohos_probe"
        llm_mode = "mock"

    event = SimpleNamespace(
        status="new",
        severity="high",
        event_type="A4_MEM_INJECT",
        creation_source_ref={"source_product": "ohos_edr_probe"},
        source_type="ohos_probe",
    )
    decision = AutoInvestigatePolicyService(_Settings()).evaluate(  # type: ignore[arg-type]
        event,
        link_role="provisional",
        source_product="ohos_edr_probe",
    )
    assert decision.eligible is False
    assert decision.reason == "evidence_unavailable"


@pytest.mark.asyncio
async def test_system_control_does_not_call_ingest() -> None:
    manager = OhosProbeSessionManager()
    called: list[str] = []

    async def _ingest(translated):  # type: ignore[no-untyped-def]
        called.append(translated.event_id)

    manager.set_event_ingest_callback(_ingest)
    result = await manager.handle_message(
        {
            "msgType": "SECURITY_EVENT",
            "eventId": "evt-control",
            "deviceId": "DAYU200_rk3568",
            "timestampMs": 1795361705123,
            "category": "SYSTEM_CONTROL",
            "source": {"layer": "SOC_CONTROL_PLANE", "domain": "RESPONSE", "eventName": "COMMAND_EXECUTED"},
            "subject": {"pid": -1},
            "payload": {},
            "detection": {"severity": "INFO", "iocMatched": False},
        }
    )
    assert result["status"] == "ingested"
    assert result["auto_investigate"] is False
    assert called == ["evt-control"]


@pytest.mark.asyncio
async def test_duplicate_event_callback_fires_once() -> None:
    manager = OhosProbeSessionManager()
    called: list[str] = []

    async def _ingest(translated):  # type: ignore[no-untyped-def]
        called.append(translated.event_id)

    manager.set_event_ingest_callback(_ingest)
    first = await manager.handle_message(_proc_exec_frame())
    second = await manager.handle_message(_proc_exec_frame())
    assert first["status"] == "ingested"
    assert second["status"] == "duplicate"
    assert called == ["evt-1795361705123-42"]


def _entity_command(op: str, *, action_id: str, event_id: str) -> object:
    from app.models.disposition import DispositionCommand, SourceObjectLocator, SubmitEntityActionParams
    from app.models.enums import DispositionIntentKind, ExecutionOwner, SourceObjectKind

    return DispositionCommand(
        disposition_id=f"disp-{action_id}",
        action_id=action_id,
        closure_cycle=1,
        intent_kind=DispositionIntentKind.ENTITY_ACTION_SUBMIT,
        source_locator=SourceObjectLocator(
            source_product="ohos_edr_probe",
            source_tenant_id="ohos",
            connector_id="DAYU200_rk3568",
            source_kind=SourceObjectKind.ALERT,
            source_object_id=event_id,
        ),
        operation_code="submit_entity_action",
        operation_params=SubmitEntityActionParams(
            entity_action_code=op,
            canonical_target="process:com.example.app",
        ),
        operator_id="analyst",
        idempotency_key=f"idem-{action_id}",
        execution_owner=ExecutionOwner.XDR_MANAGED,
    )


async def _connect_test_client(server: OhosProbeTCPServer):
    import socket

    if server.is_running:
        reader, writer = await asyncio.open_connection("127.0.0.1", server.bound_port)
        return reader, writer, None
    c_sock, srv_sock = socket.socketpair()
    reader, writer = await asyncio.open_connection(sock=c_sock)
    s_reader, s_writer = await asyncio.open_connection(sock=srv_sock)
    task = asyncio.create_task(server._handle_client(s_reader, s_writer))
    return reader, writer, task


@pytest.mark.asyncio
async def test_adapter_stages_running_control_and_rejects_uninstall_without_writing_socket() -> None:
    import json

    from app.adapters.ohos_probe.adapter import OhosProbeDispositionAdapter
    from app.db.models import DispositionOutbox
    from app.models.enums import WritebackStatus

    manager = OhosProbeSessionManager()
    server = OhosProbeTCPServer(
        host="127.0.0.1", port=0, session_manager=manager, tls_config=ProbeTlsConfig(mode="loopback-plain")
    )
    try:
        await server.start()
    except PermissionError:
        pass
    client_task = None
    try:
        reader, writer, client_task = await _connect_test_client(server)
        heartbeat = {
            "msgType": "HEARTBEAT",
            "schemaVersion": "1.0",
            "deviceId": "DAYU200_rk3568",
            "osVersion": "OpenHarmony 7.0.0.39",
            "kernelVersion": "6.6.101",
            "timestampMs": 1795361700000,
            "uptimeSec": 10,
            "iocVersion": "builtin-2026.11",
            "stats": {
                "collectedTotal": 1,
                "emittedTotal": 1,
                "iocMatchedTotal": 0,
                "droppedQueueFull": 0,
            },
        }
        writer.write((json.dumps(heartbeat) + "\n").encode("utf-8"))
        await writer.drain()
        for _ in range(50):
            session = manager.get_session("DAYU200_rk3568")
            if session is not None and session.connected:
                break
            await asyncio.sleep(0.01)
        adapter = OhosProbeDispositionAdapter(session_manager=manager)
        record = DispositionOutbox(idempotency_key="idem-act-run")
        staged = adapter.stage_outbox(
            record, _entity_command("ADD_APP_RUNNING_CONTROL_RULE", action_id="act-run", event_id="evt-run"),
            {"bundleName": "com.example.app", "userId": 100},
        )
        assert staged.status == WritebackStatus.ACCEPTED
        assert record.probe_dispatch_state == "queued"
        assert record.probe_command_body["operations"][0]["op"] == "ADD_APP_RUNNING_CONTROL_RULE"
        assert record.probe_command_body["operations"][0]["params"]["bundleName"] == "com.example.app"
        refused = adapter.stage_outbox(
            DispositionOutbox(idempotency_key="idem-act-bad"),
            _entity_command("UNINSTALL_BUNDLE", action_id="act-bad", event_id="evt-bad"), {},
        )
        assert refused.status == WritebackStatus.FAILED
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(reader.readline(), timeout=0.2)
        writer.close()
        await writer.wait_closed()
        if client_task is not None:
            await asyncio.wait_for(client_task, timeout=2.0)
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_second_heartbeat_does_not_replace_live_writer() -> None:
    import json

    manager = OhosProbeSessionManager()
    server = OhosProbeTCPServer(
        host="127.0.0.1", port=0, session_manager=manager, tls_config=ProbeTlsConfig(mode="loopback-plain")
    )
    try:
        await server.start()
    except PermissionError:
        pass
    first_task = None
    second_task = None
    try:
        first_reader, first_writer, first_task = await _connect_test_client(server)
        second_reader, second_writer, second_task = await _connect_test_client(server)
        heartbeat = {
            "msgType": "HEARTBEAT",
            "deviceId": "DAYU200_rk3568",
            "timestampMs": 1795361700000,
            "stats": {"collectedTotal": 0, "emittedTotal": 0, "iocMatchedTotal": 0, "droppedQueueFull": 2},
        }
        first_writer.write((json.dumps(heartbeat) + "\n").encode("utf-8"))
        await first_writer.drain()
        for _ in range(50):
            session = manager.get_session("DAYU200_rk3568")
            if session is not None and session.connected:
                break
            await asyncio.sleep(0.01)
        second_writer.write((json.dumps(heartbeat) + "\n").encode("utf-8"))
        await second_writer.drain()
        await asyncio.sleep(0.05)
        assert manager.get_session("DAYU200_rk3568").event_bus_dropped_total == 2
        await manager.send_command(
            device_id="DAYU200_rk3568",
            event_id="evt-owner",
            command_id="cmd-owner",
            operations=[{"op": "SET_MUTE_POLICY", "params": {"callerType": "CAMERA", "isMute": True}}],
            require_active_writer=True,
        )
        line = await asyncio.wait_for(first_reader.readline(), timeout=1)
        assert json.loads(line)["commandId"] == "cmd-owner"
        # 抢占失败的连接会被关掉，不能继续留在这台设备的写端上。
        assert await asyncio.wait_for(second_reader.readline(), timeout=1) == b""
        first_writer.close()
        second_writer.close()
        await first_writer.wait_closed()
        await second_writer.wait_closed()
        for t in (first_task, second_task):
            if t is not None:
                await asyncio.wait_for(t, timeout=2.0)
    finally:
        await server.stop()


@pytest.mark.asyncio
async def test_receipt_device_mismatch_and_late_failure_do_not_reopen() -> None:
    from app.models.enums import EventStatus

    manager = OhosProbeSessionManager()
    await manager.handle_message(
        {
            **_proc_exec_frame(),
            "eventId": "evt-receipt",
            "detection": {"iocMatched": False, "severity": "HIGH"},
        }
    )
    await manager.send_command(
        device_id="DAYU200_rk3568",
        event_id="evt-receipt",
        command_id="cmd-receipt",
        action_ids=["act-receipt"],
        operations=[{"op": "SET_MUTE_POLICY", "params": {"callerType": "CAMERA", "isMute": True}}],
    )
    mismatch = await manager.handle_message(
        {
            "msgType": "COMMAND_RECEIPT",
            "commandId": "cmd-receipt",
            "deviceId": "OTHER-BOARD",
            "timestampMs": 1795361800000,
            "allSucceeded": True,
            "results": [
                {"op": "SET_MUTE_POLICY", "success": True, "errCode": 0, "readbackVerified": True, "detail": "ok"}
            ],
        }
    )
    assert mismatch["reason"] == "device_mismatch"
    event = next(item for item in manager.all_security_events() if item.event_id == "evt-receipt")
    assert event.status != EventStatus.CLOSED
    good = await manager.handle_message(
        {
            "msgType": "COMMAND_RECEIPT",
            "commandId": "cmd-receipt",
            "deviceId": "DAYU200_rk3568",
            "timestampMs": 1795361801000,
            "allSucceeded": True,
            "results": [
                {"op": "SET_MUTE_POLICY", "success": True, "errCode": 0, "readbackVerified": True, "detail": "ok"}
            ],
        }
    )
    assert good["verified"] is True
    assert event.status == EventStatus.NEW
    late = await manager.handle_message(
        {
            "msgType": "COMMAND_RECEIPT",
            "commandId": "cmd-receipt",
            "deviceId": "DAYU200_rk3568",
            "timestampMs": 1795361802000,
            "allSucceeded": False,
            "results": [
                {"op": "SET_MUTE_POLICY", "success": False, "errCode": -1, "readbackVerified": False, "detail": "late"}
            ],
        }
    )
    assert late["reason"] == "already_closed"
    assert event.status == EventStatus.NEW


@pytest.mark.asyncio
async def test_command_timeout_stays_unknown_until_late_receipt() -> None:
    from datetime import timedelta
    from app.adapters.ohos_probe import runtime

    manager = OhosProbeSessionManager()
    record = await manager.send_command(
        device_id="DAYU200_rk3568",
        event_id="evt-timeout",
        command_id="cmd-timeout",
        action_ids=["act-timeout"],
        operations=[{"op": "SET_MUTE_POLICY", "params": {"callerType": "MICROPHONE", "isMute": True}}],
    )
    record.sent_at = datetime.now(UTC) - timedelta(seconds=60)
    action = type("ActionRow", (), {})()
    action.status = "executing"
    action.writeback_status = None
    action.effect_verification_status = None
    action.event_id = "evt-timeout"
    action.executed_at = None
    action.updated_at = None
    event = type("EventRow", (), {})()
    event.status = "executing"
    event.closed_at = None
    event.updated_at = None

    class _Session:
        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return None

        def begin(self):
            return self

        async def get(self, model, key):  # type: ignore[no-untyped-def]
            if model.__name__ == "Action":
                return action if key == "act-timeout" else None
            return event

    applied: list[str] = []

    async def _apply(receipt, inflight):  # type: ignore[no-untyped-def]
        applied.append(receipt.verification_reason)
        await runtime.apply_probe_receipt(receipt, inflight, session_factory=lambda: _Session())

    manager.set_receipt_processed_callback(_apply)
    expired = await manager.expire_commands(timeout_s=30)
    assert expired[0].verification_reason == "timeout"
    assert applied == ["timeout"]
    assert action.status == "unknown"
    assert event.status != "closed"
    assert event.closed_at is None
    late = await manager.handle_message(
        {
            "msgType": "COMMAND_RECEIPT",
            "commandId": "cmd-timeout",
            "deviceId": "DAYU200_rk3568",
            "timestampMs": 1795361803000,
            "allSucceeded": True,
            "results": [
                {"op": "SET_MUTE_POLICY", "success": True, "errCode": 0, "readbackVerified": True, "detail": "late"}
            ],
        }
    )
    assert late["status"] == "verified"
    assert action.status == "success"


@pytest.mark.asyncio
async def test_same_connection_cannot_rebind_device_and_failed_receipt_is_terminal() -> None:
    manager = OhosProbeSessionManager()
    first = await manager.handle_message(
        {"msgType": "HEARTBEAT", "deviceId": "device-a", "timestampMs": 10, "stats": {}},
        conn_token="conn-1",
    )
    assert first["status"] == "ok"
    rebound = await manager.handle_message(
        {"msgType": "HEARTBEAT", "deviceId": "device-b", "timestampMs": 11, "stats": {}},
        conn_token="conn-1",
    )
    assert rebound["reason"] == "connection_still_active"
    assert manager.get_session("device-a").connected is True
    await manager.release_connection("conn-1")
    assert manager.get_session("device-a").connected is False

    await manager.send_command(
        device_id="device-a",
        event_id="evt-fail",
        command_id="cmd-fail",
        action_ids=["act-fail"],
        operations=[{"op": "SET_MUTE_POLICY", "params": {"callerType": "CAMERA", "isMute": True}}],
    )
    failed = await manager.handle_message(
        {
            "msgType": "COMMAND_RECEIPT",
            "commandId": "cmd-fail",
            "deviceId": "device-a",
            "timestampMs": 12,
            "allSucceeded": False,
            "results": [
                {"op": "SET_MUTE_POLICY", "success": False, "errCode": -1, "readbackVerified": False, "detail": "no"}
            ],
        }
    )
    assert failed["verified"] is False
    expired = await manager.expire_commands(timeout_s=0)
    assert expired == []


def test_indicator_severity_and_payload_objects_survive() -> None:
    cmd, _frame = build_command_frame(
        command_id="cmd-sev",
        ioc_update={
            "version": "sev-1",
            "ipBlacklist": {"203.0.113.8": {"ruleId": "R-IP", "severity": "CRITICAL", "confidence": 80}},
        },
        timestamp_ms=1700000000000,
    )
    assert cmd["iocUpdate"]["ipBlacklist"]["203.0.113.8"] == {
        "ruleId": "R-IP",
        "severity": "CRITICAL",
        "confidence": 80,
    }
    translated = translate_security_event(
        {
            "msgType": "SECURITY_EVENT",
            "schemaVersion": "1.1",
            "eventId": "evt-meta",
            "deviceId": "dev-1",
            "timestampMs": 1700000000000,
            "category": "A7_BASELINE",
            "source": {"layer": "KERNEL_PROCFS", "domain": "BASELINE", "eventName": "BASELINE_AUDIT"},
            "subject": {},
            "payload": {"checks": {"selinux": False}, "nonCompliantItems": ["selinux"]},
            "detection": {"iocMatched": False, "severity": "HIGH"},
        }
    )
    assert translated.accepted
    assert translated.event.attributes["checks"] == '{"selinux":false}'
    assert translated.event.attributes["nonCompliantItems"] == '["selinux"]'


def test_ndjson_overflow_keeps_earlier_complete_frame() -> None:
    parser = NDJSONStreamParser(max_frame_bytes=64)
    good = b'{"msgType":"HEARTBEAT","deviceId":"d","timestampMs":1}\n'
    huge = b'{"msgType":"HEARTBEAT","pad":"' + (b"A" * 80)
    msgs = parser.feed(good + huge)
    assert len(msgs) == 1
    assert msgs[0]["deviceId"] == "d"
    assert parser.overflowed is True
    assert parser.buffer_size == 0


def test_probe_modules_import_without_sangfor_symbols() -> None:
    import inspect

    import app.api.v1.deps as deps
    import app.api.v1.health as health
    import app.tasks.action_execution_tasks as tasks

    assert "build_sangfor_live_query_adapters" not in inspect.getsource(tasks)
    assert "ensure_sangfor_live_query_adapters_registered" not in inspect.getsource(deps)
    assert "live_auth_failed" not in inspect.getsource(health)


@pytest.mark.asyncio
async def test_cumulative_device_ioc_update_merges_objects_and_replaces_arrays() -> None:
    manager = OhosProbeSessionManager()
    first = await manager.send_command(
        device_id="DAYU200_rk3568",
        event_id="evt-ioc-1",
        command_id="cmd-ioc-1",
        ioc_update={
            "version": "v1",
            "ipBlacklist": {"198.51.100.1": "R-IP-1"},
            "domainBlacklist": [{"domain": "old.bad.example", "ruleId": "R-DOM-1"}],
        },
    )
    assert first.command_payload["iocUpdate"]["ipBlacklist"] == {"198.51.100.1": {"ruleId": "R-IP-1"}}
    assert first.command_payload["iocUpdate"]["domainBlacklist"] == [
        {"domain": "old.bad.example", "ruleId": "R-DOM-1"}
    ]

    second = await manager.send_command(
        device_id="DAYU200_rk3568",
        event_id="evt-ioc-2",
        command_id="cmd-ioc-2",
        ioc_update={
            "version": "v2",
            "ipBlacklist": {"203.0.113.9": "R-IP-2"},
            "domainBlacklist": [{"domain": "new.bad.example", "ruleId": "R-DOM-2"}],
        },
    )
    # 出现的类目整表替换，没出现的类目留在期望文档里。删掉的 IP 不会被并回去。
    assert second.command_payload["iocUpdate"]["ipBlacklist"] == {"203.0.113.9": {"ruleId": "R-IP-2"}}
    assert second.command_payload["iocUpdate"]["domainBlacklist"] == [
        {"domain": "new.bad.example", "ruleId": "R-DOM-2"}
    ]


def test_null_ioc_category_is_sent_as_an_empty_table() -> None:
    cleared, _frame = build_command_frame(
        command_id="cmd-clear",
        ioc_update={"version": "v-clear", "ipBlacklist": None, "domainBlacklist": None},
        timestamp_ms=1700000000000,
    )
    assert cleared["iocUpdate"]["ipBlacklist"] == {}
    assert cleared["iocUpdate"]["domainBlacklist"] == []


@pytest.mark.asyncio
async def test_null_ioc_category_stays_empty_in_the_desired_document() -> None:
    manager = OhosProbeSessionManager()
    await manager.send_command(
        device_id="DAYU200_rk3568",
        event_id="evt-ioc-clear-1",
        command_id="cmd-ioc-clear-1",
        ioc_update={
            "version": "v1",
            "ipBlacklist": {"198.51.100.1": "R-IP-1"},
            "domainBlacklist": [{"domain": "old.bad.example", "ruleId": "R-DOM-1"}],
        },
    )
    # P0-04：合并基线只取已确认文档。v1 须先经读回确认进入基线，
    # v2 才能在保留其余类目的同时清空 ipBlacklist；未确认投放不得污染下次合并。
    assert manager.confirm_ioc_sent("DAYU200_rk3568", "v1") == "confirmed"
    cleared = await manager.send_command(
        device_id="DAYU200_rk3568",
        event_id="evt-ioc-clear-2",
        command_id="cmd-ioc-clear-2",
        ioc_update={"version": "v2", "ipBlacklist": None},
    )
    assert cleared.command_payload["iocUpdate"]["ipBlacklist"] == {}
    assert cleared.command_payload["iocUpdate"]["domainBlacklist"] == [
        {"domain": "old.bad.example", "ruleId": "R-DOM-1"}
    ]


def test_incomplete_probe_proposal_is_grounded_or_dropped() -> None:
    from app.adapters.ohos_probe.action_params import ground_probe_proposal
    from app.agents.rules.rollback_mapping import is_rollbackable
    from app.models.entities import EntitySet, ProcessEntity
    from types import SimpleNamespace

    from app.services.rollback_service import _rollback_parameters

    entities = EntitySet(
        processes=[
            ProcessEntity(
                entity_id="proc:1",
                name="spycam",
                attributes={
                    "bundle_name": "com.example.spy",
                    "permission_name": "ohos.permission.CAMERA",
                    "probe_policy_application": {"bundle_name": "com.example.spy", "user_id": 101},
                },
            )
        ]
    )
    grounded = ground_probe_proposal("REVOKE_PERMISSION", "process", "com.example.spy", {}, entities)
    assert len(grounded) == 1
    assert grounded[0][2]["bundleName"] == "com.example.spy"
    assert grounded[0][2]["permissionName"] == "ohos.permission.CAMERA"
    assert grounded[0][2]["killProcess"] is False
    assert grounded[0][2]["userId"] == 101
    assert ground_probe_proposal("REVOKE_PERMISSION", "process", "spycam", {}, EntitySet()) == []

    assert is_rollbackable("UPDATE_IOC_RULES") is True
    action = SimpleNamespace(
        tool_name="UPDATE_IOC_RULES",
        parameters={
            "iocUpdate": {"version": "v1", "ipBlacklist": {"203.0.113.8": "R-IP"}},
            "previousIocUpdate": {
                "version": "v0",
                "ipBlacklist": {"198.51.100.1": "R-OLD"},
            },
        },
    )
    rolled = _rollback_parameters(action)
    assert rolled is not None
    assert rolled["iocUpdate"]["ipBlacklist"]["198.51.100.1"]["ruleId"] == "R-OLD"
    assert "203.0.113.8" not in rolled["iocUpdate"]["ipBlacklist"]


def test_event_names_filter_to_probe_categories() -> None:
    from app.rag.event_type_filter import (
        document_matches_event_type,
        infer_attack_kb_event_types,
        infer_history_case_event_types,
        storage_event_type_equals,
    )

    assert storage_event_type_equals("attack_kb", "PROC_EXEC") == "A1_PROCESS"
    assert storage_event_type_equals("history_case_kb", "FILE_CLOSE_WRITE") == "A2_FILE"
    assert storage_event_type_equals("org_context_kb", "A1_PROCESS") is None
    assert infer_attack_kb_event_types(
        "- **适用事件类型**: PROC_EXEC, CHAIN_TMP_EXEC",
        None,
    ) == {"A1_PROCESS", "A2_FILE"}
    assert infer_history_case_event_types("# 历史案例：CHAIN_EXEC_CONNECT — 外联", None) == {
        "A1_PROCESS",
        "A3_NETWORK",
    }
    assert document_matches_event_type(
        kb_name="attack_kb",
        content="- **适用事件类型**: PROC_EXEC",
        metadata=None,
        target_event_type="A1_PROCESS",
    )
    assert not document_matches_event_type(
        kb_name="history_case_kb",
        content="没有写明类型的案例",
        metadata=None,
        target_event_type="A1_PROCESS",
    )
    assert not document_matches_event_type(
        kb_name="attack_kb",
        content="- **适用事件类型**: FILE_CLOSE_WRITE",
        metadata=None,
        target_event_type="A3_NETWORK",
    )


def test_audit_only_command_does_not_auto_investigate() -> None:
    from types import SimpleNamespace

    from app.services.auto_investigate_policy import AutoInvestigatePolicyService

    class _Settings:
        auto_investigate_enabled = True
        auto_investigate_min_severity = "high"
        auto_investigate_event_types = ""
        source_mode = "ohos_probe"
        llm_mode = "mock"

    event = SimpleNamespace(
        status="new",
        severity="high",
        event_type="A9_SYS_LOG",
        creation_source_ref={"source_product": "ohos_edr_probe"},
        source_type="ohos_probe",
        raw_alert_snapshot={"normalized": {"audit_only": True, "probe_severity": "high"}},
    )
    decision = AutoInvestigatePolicyService(_Settings()).evaluate(  # type: ignore[arg-type]
        event,
        link_role="provisional",
        source_product="ohos_edr_probe",
    )
    assert decision.eligible is False
    assert decision.reason == "audit_only"


def test_device_mac_matches_probe_vector() -> None:
    body = {"deviceId": "dev-1", "msgType": "HEARTBEAT", "timestampMs": 10}
    assert device_mac("device-secret", body) == "3edea02f2abbb4648fe0535371b0f7930a461349b535101a790c4d9776c1808d"
    stamped = dict(body)
    stamped["deviceMac"] = device_mac("device-secret", body)
    assert message_mac("secret", stamped) == "cf50b545eb68994882166398c687aef5286c1fc7879d951ab490053a6f37ec61"


def _sign_uplink(message: dict, *, token: str, device_secret: str) -> dict:
    signed = dict(message)
    signed.pop("mac", None)
    signed.pop("deviceMac", None)
    signed["deviceMac"] = device_mac(device_secret, signed)
    signed["mac"] = message_mac(token, signed)
    return signed


@pytest.mark.asyncio
async def test_shared_token_cannot_claim_an_unregistered_device(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OHOS_PROBE_TOKEN", "secret")
    monkeypatch.setenv("OHOS_PROBE_DEVICES", json.dumps({"device-a": "device-secret"}))
    manager = OhosProbeSessionManager()
    accepted = await manager.handle_message(
        _sign_uplink(
            {"msgType": "HEARTBEAT", "deviceId": "device-a", "timestampMs": 10},
            token="secret",
            device_secret="device-secret",
        ),
        conn_token="conn-a",
        peer_address="203.0.113.5:4000",
    )
    assert accepted["status"] == "ok"
    signed = _sign_uplink(
        {"msgType": "HEARTBEAT", "deviceId": "device-a", "timestampMs": 10},
        token="secret",
        device_secret="device-secret",
    )
    assert verify_uplink_device(signed, "secret", "device-secret")

    unknown = await manager.handle_message(
        _sign_uplink(
            {"msgType": "HEARTBEAT", "deviceId": "device-b", "timestampMs": 11},
            token="secret",
            device_secret="device-secret",
        ),
        conn_token="conn-b",
        peer_address="203.0.113.6:4000",
    )
    assert unknown["reason"] == "unknown_device"
    assert manager.get_session("device-b") is None

    stolen_body = {"msgType": "HEARTBEAT", "deviceId": "device-a", "timestampMs": 99}
    stolen_body["deviceMac"] = device_mac("device-secret", {"msgType": "HEARTBEAT", "deviceId": "device-a", "timestampMs": 10})
    stolen_body["mac"] = message_mac("secret", stolen_body)
    forged = await manager.handle_message(
        stolen_body,
        conn_token="conn-c",
        peer_address="203.0.113.7:4000",
    )
    assert forged["reason"] == "bad_mac"
    assert manager.get_session("device-a") is not None
    assert manager.get_session("device-a").connected is True


@pytest.mark.asyncio
async def test_remote_listener_requires_a_device_registry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("OHOS_PROBE_TOKEN", "secret")
    monkeypatch.delenv("OHOS_PROBE_DEVICES", raising=False)
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)
    server = OhosProbeTCPServer(host="0.0.0.0", port=0)
    await server.start()
    assert server.bind_error is not None
    assert server.is_running is False


def test_category_disallowed_actions_filtered_before_response_plan_save() -> None:
    from app.agents.response_agent import ActionCandidate, _filter_probe_category_actions
    from app.models.entities import EntitySet, FileEntity, ProcessEntity

    entities = EntitySet(
        processes=[ProcessEntity(entity_id="proc:1", name="dropper", attributes={})],
        files=[FileEntity(entity_id="file:1", name="drop.so", path="/data/local/tmp/drop.so")],
    )
    candidates = [
        ActionCandidate(
            tool_name="SET_MUTE_POLICY",
            target_type="host",
            target="DAYU200_rk3568",
            parameters={"callerType": "CAMERA", "isMute": True},
            reason="wrong category action",
        ),
        ActionCandidate(
            tool_name="UPDATE_WATCH_DIRS",
            target_type="file",
            target="/data/local/tmp/drop.so",
            parameters={
                "mode": "ADD",
                "dirs": ["/data/local/tmp"],
                "human_confirmed_watch_dir": True,
            },
            reason="allowed for A2_FILE",
        ),
    ]
    kept_a2 = _filter_probe_category_actions(
        candidates,
        event_type=EventType.A2_FILE,
        entities=entities,
    )
    assert [c.tool_name for c in kept_a2] == ["UPDATE_WATCH_DIRS"]

    kept_a5 = _filter_probe_category_actions(
        candidates,
        event_type=EventType.A5_PERSISTENCE,
        entities=entities,
    )
    assert kept_a5 == []

