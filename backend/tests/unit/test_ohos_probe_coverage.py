import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import Response

from app.adapters.ohos_probe import server
from app.adapters.ohos_probe.adapter import OhosProbeDispositionAdapter, OhosProbeSourceAdapter
from app.adapters.ohos_probe.coverage import (
    RETENTION_COLD_MS,
    RETENTION_HOT_MS,
    RETENTION_WARM_MS,
    coverage_view,
    online_status,
    retention_action,
)
from app.adapters.ohos_probe.observations import retention_reduce
from app.api.v1 import connectors
from app.core.auth import Principal
from app.core.config import get_settings
from app.models.enums import ConnectorStatus

SAMPLED = 1_780_000_000_000
USER_ROOT = "/data/app/el2"
VOLUME_ROOT = "/mnt/media_rw"
DISABLED = {"imageRoot": "", "execMmapUid": -1, "ptraceAttach": False}


@pytest.fixture
def heartbeat_coverage():
    return {
        "framework": {"hisyseventRegistered": True, "cesSubscribed": False},
        "sourceHealth": {
            "sampledAtMs": SAMPLED,
            "sources": {
                "KERNEL_INOTIFY": {
                    "lastSuccessfulCheckAtMs": SAMPLED - 500,
                    "lastAcceptedEventAtMs": SAMPLED - 12_000,
                    "lastGapFromMs": SAMPLED - 8_000,
                    "lastGapToMs": SAMPLED - 6_000,
                    "lastGapReason": "watch_limit",
                    "lastQueueDropFromMs": SAMPLED - 3_000,
                    "lastQueueDropToMs": SAMPLED - 2_000,
                    "queueDroppedTotal": 15,
                },
                "BMS_INVENTORY": {
                    "lastSuccessfulCheckAtMs": SAMPLED - 7_300_000,
                    "lastGapToMs": SAMPLED - 1_000,
                    "lastGapReason": "inventory_query_failed",
                },
                "NET_SNAPSHOT": {"lastAcceptedEventAtMs": SAMPLED - 3_000},
            },
        },
        "fileWatch": {
            "available": True,
            "sampledAtMs": SAMPLED,
            "watchLimit": 512,
            "extendedWatchLimit": 256,
            "extendedWatches": 19,
            "roots": [
                {
                    "root": USER_ROOT,
                    "rootWatched": True,
                    "watchedDirectories": 19,
                    "depthLimit": 3,
                    "watchLimit": 24,
                    "openError": 0,
                },
                {
                    "root": VOLUME_ROOT,
                    "rootWatched": False,
                    "watchedDirectories": 0,
                    "openError": 13,
                },
            ],
            "scopes": [
                {
                    "root": USER_ROOT,
                    "entry": "100",
                    "userId": "100",
                    "device": 9,
                    "mountId": 17,
                    "watchedDirectories": 8,
                    "maxWatchedDepth": 2,
                },
                {
                    "root": USER_ROOT,
                    "entry": "101",
                    "userId": "101",
                    "device": 9,
                    "mountId": 17,
                    "watchedDirectories": 7,
                    "maxWatchedDepth": 3,
                },
                {
                    "root": USER_ROOT,
                    "entry": "100",
                    "userId": "100",
                    "device": 102,
                    "mountId": 87,
                    "watchedDirectories": 3,
                    "maxWatchedDepth": 1,
                },
            ],
            "lastFailures": [{"root": USER_ROOT, "entry": "100", "lastError": 13}],
            "canaries": [
                {
                    "path": "/data/local/tmp/edr_canary",
                    "known": False,
                    "parentWatched": True,
                    "present": False,
                    "openError": 13,
                },
            ],
        },
        "auditActivity": {
            "sampledAtMs": SAMPLED,
            "sampledSteadyMs": 60_000,
            "current": {
                "state": "permission_denied",
                "error": 1,
                "sinceSteadyMs": 58_000,
                "requested": {**DISABLED, "imageRoot": "/data/local/tmp"},
            },
            "recentIntervals": [
                {
                    "state": "active",
                    "windowMs": 2000,
                    "kernelRecordsPerSecond": 64,
                    "sinceSteadyMs": 50_000,
                    "untilSteadyMs": 58_000,
                    "effective": {
                        **DISABLED,
                        "ptraceAttach": True,
                        "architectures": ["aarch64", "arm"],
                    },
                },
            ],
        },
        "uplink": {
            "lastGapFromMs": SAMPLED - 5000,
            "lastGapToMs": SAMPLED - 4000,
            "lanes": {
                "alert": {"diskPending": True, "memoryPending": False, "oldestPendingAgeMs": 61_000}
            },
        },
    }


def test_coverage_tracks_check_enqueue_and_distinct_gaps(heartbeat_coverage):
    view = coverage_view(
        heartbeat_coverage, connected=True, received_at_ms=SAMPLED + 100, now_ms=SAMPLED + 300
    )
    rows = {row["source"]: row for row in view["sources"]}
    file = rows["KERNEL_INOTIFY"]
    assert view["heartbeat_freshness"] == "fresh"
    assert file["state"] == "degraded"
    assert file["freshness"] == "event_driven"
    assert file["last_success_at_ms"] == SAMPLED - 500
    assert file["last_accepted_at_ms"] == SAMPLED - 12_000
    assert file["last_gap"] == {
        "from_ms": SAMPLED - 8000,
        "to_ms": SAMPLED - 6000,
        "reason": "watch_limit",
    }
    assert file["last_queue_drop"]["from_ms"] == SAMPLED - 3000
    assert file["queue_dropped_total"] == 15
    assert view["uplink_gap"]["to_ms"] == SAMPLED - 4000
    assert view["uplink_lanes"][0]["oldest_pending_age_ms"] == 61_000
    assert rows["HISYSEVENT"]["freshness"] == "event_driven"
    assert rows["HISYSEVENT"]["last_success_at_ms"] is None
    assert rows["CES"]["state"] == "unavailable"
    assert rows["KERNEL_PROCFS"]["state"] == "unknown"
    assert rows["BMS_INVENTORY"]["freshness"] == "stale"
    assert rows["BMS_INVENTORY"]["last_gap"]["from_ms"] is None
    assert rows["NET_SNAPSHOT"]["freshness"] == "fresh"
    assert rows["NET_SNAPSHOT"]["data_age_ms"] == 3200
    assert rows["NET_SNAPSHOT"]["last_success_at_ms"] is None


def test_file_roots_users_volumes_and_audit_scope(heartbeat_coverage):
    view = coverage_view(heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED)
    files = view["file_watch"]
    assert (files["watch_limit"], files["extended_watch_limit"], files["extended_watches"]) == (
        512,
        256,
        19,
    )
    assert [(root["root"], root["status"]) for root in files["roots"]] == [
        (USER_ROOT, "watched"),
        (VOLUME_ROOT, "permission_denied"),
    ]
    assert [
        (row["user_id"], row["mount_id"], row["max_watched_depth"]) for row in files["scopes"]
    ] == [("100", 17, 2), ("101", 17, 3), ("100", 87, 1)]
    assert files["last_failures"][0]["user_id"] == "100"
    assert files["last_failures"][0]["permission_denied"]
    assert files["canaries"][0]["parent_watched"]
    assert files["canaries"][0]["present"] is None
    audit = view["audit_activity"]
    assert audit["current"]["requested"]["image_root"] == "/data/local/tmp"
    assert audit["current"]["requested"]["ptrace_attach"] is False
    assert audit["current"]["state"] == "permission_denied"
    assert audit["current"]["effective"] is None
    historical = audit["recent_intervals"][0]
    assert (historical["from_ms"], historical["to_ms"]) == (SAMPLED - 10_000, SAMPLED - 2_000)
    assert historical["effective"]["ptrace_attach"]
    assert historical["records_per_second"] == 64
    assert historical["window_ms"] == 2000


@pytest.mark.parametrize("bad", [None, True, -1, 18, "17", 2**53])
def test_audit_wire_counts_are_complete_and_consistent(heartbeat_coverage, bad):
    audit = heartbeat_coverage["auditActivity"]

    def snapshot():
        view = coverage_view(
            heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
        )
        return view["audit_activity"]["wire"]

    assert snapshot() is None
    audit["wire"] = {
        "received": 17,
        "legacyUnicast": 1,
        "standard": 3,
        "invalid": 9,
        "truncated": 1,
        "senderRejected": 3,
        "serialRecords": 1,
        "invalidRecords": 3,
    }
    assert snapshot() == {
        "received": 17,
        "legacy_unicast": 1,
        "standard": 3,
        "invalid": 9,
        "truncated": 1,
        "sender_rejected": 3,
        "serial_records": 1,
        "invalid_records": 3,
    }
    audit["wire"]["received"] = bad
    assert snapshot() is None


def test_coverage_bounds_invalid_time_and_older_wire_payloads(heartbeat_coverage):
    raw = heartbeat_coverage
    files = raw["fileWatch"]
    files["roots"] *= 30
    files["scopes"] *= 30
    files["lastFailures"] *= 100
    audit = raw["auditActivity"]
    audit["current"] = {"state": "disabled", "requested": DISABLED}
    audit["recentIntervals"][0]["untilSteadyMs"] = 49_999
    raw["sourceHealth"]["sources"].update({f"source{i}": {} for i in range(80)})
    view = coverage_view(
        raw, connected=True, received_at_ms=SAMPLED + 301_000, now_ms=SAMPLED + 301_000
    )
    assert view["heartbeat_freshness"] == "fresh"
    assert view["clock_untrusted"] and view["sources_truncated"]
    assert all(row["freshness"] == "clock_untrusted" for row in view["sources"])
    assert view["file_watch"]["truncated"]
    assert len(view["file_watch"]["roots"]) == 24
    assert len(view["file_watch"]["scopes"]) == len(view["file_watch"]["last_failures"]) == 64
    assert view["audit_activity"]["recent_intervals"][0]["to_ms"] is None
    assert view["audit_activity"]["current"]["requested"]["image_enabled"] is False
    assert view["audit_activity"]["current"]["effective"] is None
    assert (
        coverage_view(raw, connected=True, received_at_ms=None, now_ms=SAMPLED)[
            "heartbeat_freshness"
        ]
        == "age_unknown"
    )
    assert (
        coverage_view({}, connected=True, received_at_ms=None, now_ms=SAMPLED)[
            "heartbeat_freshness"
        ]
        == "not_reported"
    )


@pytest.mark.asyncio
async def test_api_preserves_coverage_age_after_soc_restart(
    tmp_path, monkeypatch, heartbeat_coverage
):
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    state = str(tmp_path / "coverage.json")
    manager = server.OhosProbeSessionManager(state_path=state)
    if path := os.getenv("EDR_AUDIT_WIRE_FILE"):
        heartbeat_coverage["auditActivity"]["wire"] = json.loads(Path(path).read_text())
    heartbeat = {
        "msgType": "HEARTBEAT",
        "deviceId": "board",
        "iocVersion": "2.0",
        "iocTrustState": "degraded_unmigrated",
        "collectionCoverage": heartbeat_coverage,
    }
    assert (await manager.handle_message(heartbeat))["status"] == "ok"
    received = manager.get_session("board").collection_coverage_received_at_ms
    restored = server.OhosProbeSessionManager(state_path=state)
    # F4：规则信任态随心跳上报、落盘并跨重启恢复（degraded 不再仅本地日志）。
    board = restored.get_session("board")
    assert board is not None
    assert board.ioc_version == "2.0"
    assert board.ioc_trust_state == "degraded_unmigrated"
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: restored)
    monkeypatch.setattr(
        connectors, "time", SimpleNamespace(time_ns=lambda: (received + 91_000) * 1_000_000)
    )

    first = await connectors.probe_collection_coverage("board", Principal(subject="ops"))
    assert first["collection_coverage"] == heartbeat_coverage
    if path:
        assert first["coverage_view"]["audit_activity"]["wire"] == {
            "received": 17,
            "legacy_unicast": 1,
            "standard": 3,
            "invalid": 9,
            "truncated": 1,
            "sender_rejected": 3,
            "serial_records": 1,
            "invalid_records": 3,
        }
    assert first["coverage_view"]["received_at_ms"] == received
    assert first["coverage_view"]["heartbeat_freshness"] == "stale"
    # 连接恢复或其他消息刷新在线状态，不能把已保存的采集快照变成新采样。
    restored.get_session("board").connected = True
    online = await connectors.probe_collection_coverage("board", Principal(subject="ops"))
    assert online["connected"]
    assert online["coverage_view"]["heartbeat_freshness"] == "stale"
    assert all(row["freshness"] == "stale" for row in online["coverage_view"]["sources"])


@pytest.mark.asyncio
@pytest.mark.parametrize("production", [True, False])
async def test_mock_xdr_is_development_only(tmp_path, monkeypatch, production):
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    manager = server.OhosProbeSessionManager(state_path=str(tmp_path / "fleet.json"))
    assert (await manager.handle_message({"msgType": "HEARTBEAT", "deviceId": "board"}))[
        "status"
    ] == "ok"
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    monkeypatch.setattr(connectors, "probe_access_policy", lambda: None)
    settings = get_settings().model_copy(
        update={"app_env": "production" if production else "development", "soc_device_grants": None}
    )
    fleet = await connectors.list_connectors(
        Principal(subject="ops", tenant_id="ohos"), Response(), settings
    )
    assert [item.connector_id for item in fleet.items] == (
        ["board"] if production else ["conn-mock-1", "board"]
    )


def test_open_uplink_gap_not_hidden_by_closed_last_gap(heartbeat_coverage):
    # P1-12：进行中的开放缺口（有起点无终点）不得退化为 None 而被历史闭合缺口掩盖。
    heartbeat_coverage["uplink"]["openGapFromMs"] = SAMPLED - 1000
    heartbeat_coverage["uplink"].pop("openGapToMs", None)
    heartbeat_coverage["uplink"]["openGapReason"] = "uplink_disconnected"
    view = coverage_view(
        heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
    )
    gap = view["uplink_gap"]
    assert gap["open"] is True
    assert gap["from_ms"] == SAMPLED - 1000
    assert gap["to_ms"] is None
    assert gap["reason"] == "uplink_disconnected"
    # 真实 spool 在累计时同时写首末时间，清空当前窗口才表示已入队。
    uplink = heartbeat_coverage["uplink"]
    uplink["openGapToMs"] = SAMPLED - 200
    active = coverage_view(
        heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
    )
    assert active["uplink_gap"]["open"] is True
    assert active["uplink_gap"]["to_ms"] == SAMPLED - 200
    uplink.update(lastGapFromMs=SAMPLED - 1000, lastGapToMs=SAMPLED - 200,
                  openGapFromMs=0, openGapToMs=0, lossReportPending=True)
    queued = coverage_view(
        heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
    )
    assert set(queued["uplink_gap_reports"]) == {"pending"}
    uplink.update(lossReportPending=False, lastGapResult="confirmed",
                  confirmedGap={"reportId": "test", "fromMs": SAMPLED - 1000,
                                "toMs": SAMPLED - 200, "ackAtMs": SAMPLED})

    recovered = coverage_view(
        heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
    )
    assert recovered["uplink_gap"]["to_ms"] == SAMPLED - 200
    assert "open" not in recovered["uplink_gap"]
    assert set(recovered["uplink_gap_reports"]) == {"confirmed"}


def test_retention_thresholds_drive_actions_and_plan(heartbeat_coverage):
    # P1-12：阈值不止计数，须驱动具体动作并列出待执行源（周期源才有可计算年龄）。
    src = heartbeat_coverage["sourceHealth"]["sources"]
    src["NET_SNAPSHOT"] = {"lastAcceptedEventAtMs": SAMPLED - 1000}  # hot
    src["KERNEL_AUDIT"] = {"lastSuccessfulCheckAtMs": SAMPLED - RETENTION_HOT_MS - 1000}  # warm
    # expired
    src["BMS_INVENTORY"] = {"lastSuccessfulCheckAtMs": SAMPLED - RETENTION_COLD_MS - 1000}
    view = coverage_view(
        heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
    )
    rows = {row["source"]: row for row in view["sources"]}
    assert rows["NET_SNAPSHOT"]["retention_action"] == "keep_full"
    assert rows["KERNEL_AUDIT"]["retention_action"] == "downsample"
    assert rows["BMS_INVENTORY"]["retention_action"] == "reclaim"
    plan = view["retention"]["plan"]
    assert "BMS_INVENTORY" in plan["reclaim"]
    assert "KERNEL_AUDIT" in plan["downsample"]
    assert plan["sampling"] == "full"
    assert retention_action("cold") == "aggregate_only"
    assert retention_action("unknown") == "retain_unknown"


def _snap(age_ms):
    return {"snapshot": {"timestampMs": SAMPLED - age_ms, "interfaces": [1, 2, 3],
                         "defaultRoutes": [1], "status": "current", "source": "procfs"}}


def test_retention_reduce_reclaims_expired_preserves_held():
    # P1-12：执行器真实驱动回收/降采样/仅聚合，保全例外不回收，年龄未知不臆造。
    hot = _snap(1000)
    assert retention_reduce(hot, now_ms=SAMPLED)["action"] == "keep_full"
    assert hot["snapshot"]["interfaces"] == [1, 2, 3]

    warm = _snap(RETENTION_HOT_MS + 1000)
    assert retention_reduce(warm, now_ms=SAMPLED)["action"] == "downsample"
    assert "interfaces" not in warm["snapshot"] and warm["snapshot"]["interfaceCount"] == 3

    cold = _snap(RETENTION_WARM_MS + 1000)
    assert retention_reduce(cold, now_ms=SAMPLED)["action"] == "aggregate_only"
    assert cold["snapshot"]["downsampled"] is True

    expired = _snap(RETENTION_COLD_MS + 1000)
    expired["pending"] = {"x": {}}
    result = retention_reduce(expired, now_ms=SAMPLED)
    assert result["action"] == "reclaim" and result["reclaimed"] is True
    assert expired["snapshot"]["reclaimed"] is True
    assert expired["snapshot"]["lastObservedMs"] == SAMPLED - RETENTION_COLD_MS - 1000
    assert expired["pending"] == {}

    held = _snap(RETENTION_COLD_MS + 1000)
    held_result = retention_reduce(held, now_ms=SAMPLED, held=True)
    assert held_result["action"] == "hold" and held_result["reclaimed"] is False
    assert held["snapshot"]["interfaces"] == [1, 2, 3]  # 保全例外保留全量

    unknown = {"snapshot": {"interfaces": [1]}}
    assert retention_reduce(unknown, now_ms=SAMPLED)["action"] == "retain_unknown"
    assert unknown["snapshot"]["interfaces"] == [1]


def _fresh_view(**uplink):
    raw = {
        "sourceHealth": {
            "sampledAtMs": SAMPLED,
            "sources": {
                "BMS_INVENTORY": {"lastSuccessfulCheckAtMs": SAMPLED},
                "KERNEL_AUDIT": {
                    "lastSuccessfulCheckAtMs": SAMPLED,
                    "lastGapReason": "audit_group_full",
                    "lastGapFromMs": SAMPLED - 50,
                    "lastGapToMs": SAMPLED - 40,
                },
                "SIGNATURE": {
                    "lastSuccessfulCheckAtMs": SAMPLED,
                    "lastGapReason": "signature_budget",
                    "lastGapFromMs": SAMPLED - 30,
                    "lastGapToMs": SAMPLED - 20,
                },
            },
        },
        "uplink": {
            "lanes": {
                "alert": {"diskPending": False},
                "receipt": {"diskPending": False},
                "gap": {"diskPending": False},
            },
            **uplink,
        },
    }
    return coverage_view(raw, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED)


def test_transport_only_heartbeat_preserves_source_history_and_current_uplink():
    view = _fresh_view(
        primaryGateway={"sa": 3597, "observerLive": False},
        lanes={"alert": {"diskPending": True}},
    )
    assert view["heartbeat_freshness"] == "stale"
    assert all(row["freshness"] == "stale" for row in view["sources"])
    audit = next(row for row in view["sources"] if row["source"] == "KERNEL_AUDIT")
    assert audit["last_success_at_ms"] == SAMPLED
    assert audit["last_gap"]["reason"] == "audit_group_full"
    assert online_status(view, connected=True) == {
        "status": "degraded",
        "reasons": ["collector_unavailable", "uplink_backlog:alert"],
    }
    assert online_status(view, connected=False) == {
        "status": "offline",
        "reasons": ["tcp_disconnected"],
    }
    for normal in (
        _fresh_view(),
        _fresh_view(gatewayComparison={"observerLive": False}),
        _fresh_view(primaryGateway={"sa": 3597, "observerLive": True}),
    ):
        assert normal["heartbeat_freshness"] == "fresh"
        assert online_status(normal, connected=True) == {"status": "online", "reasons": []}


@pytest.mark.asyncio
async def test_primary_gateway_recovery_health_in_api_and_adapters(monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    manager = server.OhosProbeSessionManager(state_path="")
    source = OhosProbeSourceAdapter(manager)
    response = OhosProbeDispositionAdapter(manager)
    principal = Principal(subject="ops", tenant_id="ohos")
    monkeypatch.setattr(server, "get_ohos_probe_session_manager", lambda: manager)
    settings = get_settings().model_copy(update={"soc_device_grants": None})
    for tick, live in enumerate((False, True, False, True, False), start=1):
        primary = {"sa": 3597, "observerLive": live, "instance": "G", "sampledBootUs": tick}
        msg = {
            "msgType": "HEARTBEAT", "deviceId": "board",
            "bootId": "11111111-2222-3333-4444-555555555555",
            "collectionCoverage": {"uplink": {"primaryGateway": primary}},
        }
        if live:
            msg["processObserverId"] = "C"
            msg["collectionCoverage"]["sourceHealth"] = {"sampledSteadyMs": tick}
        result = await manager.handle_message(msg, conn_token="test")
        assert result["status"] == "ok" and not result.get("stale")
        detail = await connectors.probe_collection_coverage("board", principal)
        assert detail["coverage_view"]["collector_unavailable"] is not live
        assert detail["coverage_view"]["heartbeat_freshness"] == ("fresh" if live else "stale")
        expected = ConnectorStatus.ONLINE if live else ConnectorStatus.DEGRADED
        assert (await source.list_connectors())[0].status == expected
        assert await source.health_check() == await response.health_check() == expected
        fleet = await connectors.list_connectors(principal, Response(), settings)
        item = next(item for item in fleet.items if item.connector_id == "board")
        assert item.health == expected.value
        assert item.health_reasons == ([] if live else ["collector_unavailable"])
    await manager.mark_disconnected("board", conn_token="test")
    assert (await source.list_connectors())[0].status == ConnectorStatus.OFFLINE
    assert await source.health_check() == await response.health_check() == ConnectorStatus.OFFLINE
    offline = (await connectors.probe_collection_coverage("board", principal))["coverage_view"]
    assert not offline["collector_unavailable"]
    assert offline["heartbeat_freshness"] == "stale"


def test_historical_spool_loss_is_not_a_current_outage():
    historical = _fresh_view(
        lastGapFromMs=SAMPLED - 5000, lastGapToMs=SAMPLED - 4000, lastGapReason="uplink_spool_loss",
        lastCounts={"alert_full": 2, "receipt_full": 1}, lossReportPending=False,
    )
    assert historical["uplink_gap"]["to_ms"] == SAMPLED - 4000
    assert historical["uplink_gap"].get("open") is not True
    assert historical["uplink_loss_counts"] == {"alert_full": 2, "receipt_full": 1}
    assert "audit_group_full" not in historical["uplink_loss_counts"]
    assert "signature_budget" not in historical["uplink_loss_counts"]
    assert online_status(historical, connected=True)["status"] == "online"

    open_gap = _fresh_view(openGapFromMs=SAMPLED - 1000, openGapReason="alert_full",
                           counts={"alert_full": 1})
    assert open_gap["uplink_gap"]["open"] is True
    open_status = online_status(open_gap, connected=True)
    assert open_status["status"] == "degraded"
    assert "uplink_rejected:alert" in open_status["reasons"]
    assert "uplink_gap_open" in open_status["reasons"]

    unacked = _fresh_view(
        lossReportPending=True,
        lanes={
            "alert": {"diskPending": False},
            "receipt": {"diskPending": False},
            "gap": {"diskPending": True},
        },
    )
    unacked_status = online_status(unacked, connected=True)
    assert unacked_status["status"] == "degraded"
    assert "uplink_loss_unacked" in unacked_status["reasons"]
    assert "uplink_rejected:alert" not in unacked_status["reasons"]

    backlog = _fresh_view(lanes={"alert": {"diskPending": True}, "receipt": {"diskPending": False}})
    assert "uplink_backlog:alert" in online_status(backlog, connected=True)["reasons"]

    stale = coverage_view({
        "sourceHealth": {"sampledAtMs": SAMPLED, "sources": {
            "BMS_INVENTORY": {"lastSuccessfulCheckAtMs": SAMPLED - 9_000_000},
        }},
        "uplink": {"lastGapFromMs": SAMPLED - 80, "lastGapToMs": SAMPLED - 70,
                   "lastCounts": {"receipt_full": 4}, "lanes": {}},
    }, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED)
    reasons = online_status(stale, connected=True)["reasons"]
    assert "source_stale:BMS_INVENTORY" in reasons
    assert "uplink_rejected:receipt" not in reasons
    assert stale["uplink_loss_counts"]["receipt_full"] == 4


def test_hap_watch_counts_are_scoped_and_bounded(heartbeat_coverage):
    raw = heartbeat_coverage["fileWatch"]
    raw["hapReclaims"] = 3
    first = raw["scopes"][0]
    first.update(
        watchedApps=2, minAppWatches=2, maxAppWatches=4, maxWatchedDepth=4, packageName="not-public"
    )

    def read():
        return coverage_view(
            heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
        )["file_watch"]

    files = read()
    row = files["scopes"][0]
    assert files["hap_reclaims"] == 3
    assert (row["watched_apps"], row["min_app_watches"], row["max_app_watches"]) == (2, 2, 4)
    assert "not-public" not in str(row)
    assert "watched_apps" not in files["scopes"][1]
    for key, value in (
        ("userId", "101"),
        ("maxWatchedDepth", 2),
        ("entry", "com.example"),
        ("minAppWatches", 0),
    ):
        original = first[key]
        first[key] = value
        assert "watched_apps" not in read()["scopes"][0]
        first[key] = original
    for bad in (True, -1, 513, 8):
        first["watchedApps"] = bad
        assert "watched_apps" not in read()["scopes"][0]
    first.update(watchedApps=0)
    assert read()["scopes"][0]["watched_apps"] == 0
    first["root"] = VOLUME_ROOT
    assert "watched_apps" not in read()["scopes"][0]


def test_hap_patrol_is_partial_before_next_page(heartbeat_coverage):
    raw = heartbeat_coverage["fileWatch"]
    raw.update(roots=raw["roots"][:1], pendingScans=0, lastFailures=[])

    def read():
        view = coverage_view(
            heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
        )
        state = next(row["state"] for row in view["sources"] if row["source"] == "KERNEL_INOTIFY")
        return state, view["file_watch"]["deferred_hap_scans"]

    assert read() == ("enabled", None)
    raw["deferredHapScans"] = 1
    assert read() == ("degraded", 1)
    raw["deferredHapScans"] = 0
    assert read() == ("enabled", 0)
    raw["deferredHapScans"] = 9
    assert read()[1] is None


def test_business_canary_recovery_and_unknown_seed(heartbeat_coverage):
    raw = heartbeat_coverage["fileWatch"]
    raw.update(roots=raw["roots"][:1], pendingScans=0, truncated=False, deferredHapScans=0)
    canary = raw["canaries"][0]
    canary.update(path="/data/service/el1/public/edr_canary_100/Quarterly-Report.txt",
                  business=True, known=True, present=True, openError=0, seedChanged=True)

    def sample():
        view = coverage_view(
            heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
        )
        row = next(r for r in view["sources"] if r["source"] == "KERNEL_INOTIFY")
        return row["state"], view["file_watch"]["canaries"][0]["seed_changed"]

    assert sample() == ("degraded", True)
    canary.update(seedChanged=False)
    assert sample() == ("enabled", False)
    canary.update(known=False, openError=13)
    assert sample() == ("degraded", None)
    canary.update(known=True, parentWatched=False, openError=0)
    assert sample() == ("degraded", False)


def test_business_demand_and_label_contract(heartbeat_coverage):
    raw = heartbeat_coverage["fileWatch"]
    raw["roots"][0].update(
        observedDirectories=355, demandComplete=True, borrowLimit=124, borrowedWatches=32
    )
    raw["roots"].append(
        dict(
            root="/data/app/el1/bundle/public",
            rootWatched=False,
            openError=13,
            labelState="generic_el1",
            inventoryRecheckRequired=True,
        )
    )
    user = dict(
        userId="100",
        observedApps=41,
        watchedApps=41,
        watchedDirectories=187,
        observedDirectories=289,
        watchedBusinessDirectories=41,
        businessDirectories=41,
        oldestPatrolAgeMs=244000,
    )
    raw["hapUsers"] = [
        user,
        dict(user, userId="secret"),
        dict(user, userId="1", observedApps=40),
        dict(user, userId="0", watchedDirectories=True),
    ]
    files = coverage_view(
        heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
    )["file_watch"]
    assert len(files["hap_users"]) == 1 and files["hap_users"][0]["oldest_patrol_age_ms"] == 244000
    assert files["roots"][0]["status"] == "partial" and not files["roots"][0]["demand_complete"]
    assert files["roots"][0]["borrowed"] == 32
    bundle = files["roots"][-1]
    assert bundle["status"] == "permission_denied" and bundle["label_state"] == "generic_el1"
    assert bundle["inventory_recheck_required"]
    raw["roots"][-1].pop("labelState")
    files = coverage_view(
        heartbeat_coverage, connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED
    )["file_watch"]
    assert files["roots"][-1]["label_state"] is None


def test_busy_disk_sample_does_not_replace_current_lane_age():
    previous = {"sampledAtMs": SAMPLED - 10000, "lanes": {
        "gap": {"diskPending": True, "diskOldestAgeMs": 61000},
        "unknown": {"diskPending": True, "diskOldestAgeMs": 120000},
    }}
    lanes = {"gap": {"memoryPending": False}}
    busy = _fresh_view(available=False, reason="spool_busy", lastKnown=previous, lanes=lanes)
    assert busy["uplink_busy"] and busy["uplink_last_disk_sample_ms"] == SAMPLED - 10000
    assert busy["uplink_last_disk_ages"] == {"gap": 61000}
    assert busy["uplink_lanes"][0]["disk_pending"] is None
    assert busy["uplink_lanes"][0]["oldest_pending_age_ms"] is None
    assert not _fresh_view(available=True, lastKnown=previous)["uplink_last_disk_ages"]


@pytest.mark.asyncio
async def test_writer_recovery_survives_old_heartbeat_and_restart(tmp_path, monkeypatch):
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    monkeypatch.delenv("OHOS_PROBE_ACCESS_POLICY", raising=False)
    state = str(tmp_path / "progress.json")
    manager = server.OhosProbeSessionManager(state_path=state)

    async def send(tick, wall, status, observer="42-1"):
        health = {
            "sampledSteadyMs": tick, "sampledAtMs": wall, "sources": {"KERNEL_PROCFS": {
                "workState": status, "lastWorkSuccessAtMs": wall - 20, "lastRecoveryAtMs": wall - 10,
                "lastGapReason": "writer_truncated", "lastGapFromMs": wall - 100, "lastGapToMs": wall,
            }},
        }
        result = await manager.handle_message({
            "msgType": "HEARTBEAT", "deviceId": "board",
            "bootId": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", "processObserverId": observer,
            "collectionCoverage": {"sourceHealth": health, "fileWatch": {"sampledAtMs": wall}},
        })
        assert result["status"] == "ok"
        return manager.get_session("board")

    live = await send(20, SAMPLED, "active")
    received = live.collection_coverage_received_at_ms
    manager = server.OhosProbeSessionManager(state_path=state)
    for tick in (10, 20):
        replay = await send(tick, SAMPLED + 500, "degraded")
        assert replay.collection_coverage_received_at_ms == received
        assert replay.collection_coverage["fileWatch"]["sampledAtMs"] == SAMPLED
        view = coverage_view(replay.collection_coverage, connected=True, received_at_ms=received, now_ms=received)
        writer = next(row for row in view["sources"] if row["source"] == "KERNEL_PROCFS")
        assert writer["state"] == "enabled" and writer["last_gap"]["reason"] == "writer_truncated"
    newer = await send(21, SAMPLED - 1000, "degraded")
    assert newer.collection_coverage["fileWatch"]["sampledAtMs"] == SAMPLED - 1000
    restarted = await send(1, SAMPLED - 2000, "paused", "42-2")
    assert restarted.collection_coverage["sourceHealth"]["sampledSteadyMs"] == 1


def test_spool_origin_preserved_across_boot():
    boot = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
    view = _fresh_view(
        openGapFromMs=SAMPLED - 50, openGapToMs=SAMPLED, openGapReason="alert_full",
        openGapOrigin={"lossOrigin": "multiple"},
        lastGapFromMs=SAMPLED - 100, lastGapToMs=SAMPLED - 60,
        lastGapOrigin={"bootId": boot, "processObserverId": "42-2"},
        lastGapReason="uplink_spool_loss", lossReportPending=True,
        confirmedGap={
            "reportId": "archived", "fromMs": SAMPLED - 200,
            "toMs": SAMPLED - 150, "ackAtMs": SAMPLED - 120,
            "bootId": boot, "processObserverId": "42-1",
        },
    )
    reports = view["uplink_gap_reports"]
    assert reports["confirmed"]["process_observer_id"] == "42-1"
    assert reports["pending"]["process_observer_id"] == "42-2"
    assert reports["active"]["loss_origin"] == "multiple" and "boot_id" not in reports["active"]
    assert reports["confirmed"]["boot_id"] == reports["pending"]["boot_id"] == boot


def test_delivery_wait_health_and_rejection_details():
    for name in ("gap", "normal", "medium", "alert", "receipt"):
        for age in (95, 20300, 29999, 30000, None):
            sample = _fresh_view(lanes={name: {"diskPending": True, "oldestPendingAgeMs": age}})
            result = online_status(sample, connected=True)
            wait = name in ("gap", "normal", "medium") and age is not None and age < 30000
            assert (f"uplink_backlog:{name}" in result["reasons"]) is not wait
    busy = coverage_view(
        {"uplink": {"available": False, "reason": "spool_busy"}},
        connected=True, received_at_ms=SAMPLED, now_ms=SAMPLED,
    )
    assert "uplink_unavailable" in online_status(busy, connected=True)["reasons"]
    for count in (1, 2, True, -1):
        row = _fresh_view(
            lossReportPending=True, lastGapFromMs=SAMPLED - 5000, lastGapToMs=SAMPLED,
            lastGapReason="uplink_spool_loss", lastCounts={"gap_full": 1},
            lastGapOrigin={"gapRejections": {"KERNEL_INOTIFY/directory_attach_window": count}},
        )
        pending = row["uplink_gap_reports"]["pending"]
        assert ("gap_rejections" in pending) is (type(count) is int and count == 1)
