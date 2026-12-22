"""覆盖可靠观测 ACK 边界与清单重同步。"""

import asyncio
import base64
import hashlib
import importlib
import json
import os
import ssl
import uuid
import zlib
from contextlib import asynccontextmanager
from pathlib import Path

import pytest
import pytest_asyncio
from alembic.migration import MigrationContext
from alembic.operations import Operations
from sqlalchemy import text
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from test_ohos_probe_tls import DEVICE, config, signed
from test_ohos_probe_tls import authentication as authentication
from test_ohos_probe_tls import certificates as certificates

from app.adapters.ohos_probe import observations as obs
from app.adapters.ohos_probe import server as probe_server
from app.adapters.ohos_probe.server import OhosProbeSessionManager, OhosProbeTCPServer
from app.api.v1.connectors import probe_inventory


def _frame(kind, payload, name, timestamp=1_780_000_000_000):
    return {
        "msgType": "SECURITY_EVENT",
        "deviceId": DEVICE,
        "eventId": name,
        "timestampMs": timestamp,
        "deliveryId": hashlib.sha256(name.encode()).hexdigest(),
        "source": {"eventName": kind},
        "payload": payload,
    }


def _page(scan, number, *, parent="", version=1, total=100):
    start = (number - 1) * 64
    end = min(start + 64, total)
    return _frame(
        obs.INVENTORY,
        {
            "scanId": scan,
            "page": number,
            "lastPage": end == total,
            "baseline": not parent,
            "previousScanId": parent,
            "total": total,
            "added": [{"name": f"app.{i}", "versionCode": version} for i in range(start, end)]
            if not parent
            else [],
            "updated": [{"name": f"app.{i}", "from": 1, "to": version} for i in range(start, end)]
            if parent
            else [],
            "removed": [],
        },
        f"{scan}/{number}",
    )


def test_out_of_order_pending_parent_and_failed_query_preserves_baseline():
    state = {}
    older, newer = "1780000000000-11", "1780000000001-12"
    second = _page(older, 2)
    assert obs.reduce_observation(state, obs.INVENTORY, second, 1000) == "accepted"
    assert obs.reduce_observation(state, obs.INVENTORY, second, 2000) == "duplicate"
    assert not state.get("snapshot")
    assert obs.inventory_health(state["sync"], older, now_ms=2000)["pending"][0][
        "missingPages"
    ] == [1]
    for page in (1, 2):
        obs.reduce_observation(
            state, obs.INVENTORY, _page(newer, page, parent=older, version=2), 2000
        )
    assert not state.get("snapshot")
    obs.reduce_observation(state, obs.INVENTORY, _page(older, 1), 3000)
    assert state["snapshot"]["scanId"] == newer
    assert state["snapshot"]["bundles"] == {f"app.{i}": 2 for i in range(100)}
    # 查询失败没有清单页。错把空列表当清单会因基线/总数不一致而被拒绝发布。
    missing = _page("1780000000002-13", 1, parent=newer, total=0)
    obs.reduce_observation(state, obs.INVENTORY, missing, 3001)
    assert state["snapshot"]["total"] == 100
    assert (
        obs.inventory_health(state["sync"], missing["payload"]["scanId"], now_ms=3001)["reason"]
        == "invalid_scan"
    )


def test_missing_last_page_and_stale_replay_are_bounded():
    state = {}
    for index in range(6):
        scan = f"{1780000000000 + index}-12"
        obs.reduce_observation(state, obs.INVENTORY, _page(scan, 1), index)
    assert len(state["pending"]) == obs.MAX_PENDING_SCANS
    health = obs.inventory_health(state["sync"], scan, now_ms=obs.PAGE_WAIT_MS + 20)
    assert health["reason"] == "missing_final_page"
    assert health["afterScanEpochMs"] == 1780000000005
    full = "1780000000006-13"
    for page in (2, 1):
        obs.reduce_observation(state, obs.INVENTORY, _page(full, page), 200_000)
    assert not state["pending"]
    assert obs.inventory_health(state["sync"], full, now_ms=200_000)["status"] == "current"

    network = {}
    for index in range(obs.MAX_DELIVERIES + 2):
        frame = _frame(obs.NETWORK, {"interfaces": [], "defaultRoutes": []}, str(index), index + 1)
        obs.reduce_observation(network, obs.NETWORK, frame, 42)
    assert len(network["deliveries"]) == obs.MAX_DELIVERIES
    obs.reduce_observation(
        network, obs.NETWORK, _frame(obs.NETWORK, {"interfaces": []}, "0", 1), 500
    )
    assert network["snapshot"]["timestampMs"] == obs.MAX_DELIVERIES + 2


@pytest_asyncio.fixture
async def observation_db():
    url = os.environ.get("EDR_OBSERVATION_PG_URL")
    if not url:
        pytest.skip("set EDR_OBSERVATION_PG_URL for PostgreSQL observation tests")
    admin = create_async_engine(url)
    schema = f"obs_{uuid.uuid4().hex}"
    async with admin.begin() as conn:
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": schema}})
    migration = importlib.import_module("migrations.versions.0042_probe_observation")

    def upgrade(conn):
        with Operations.context(MigrationContext.configure(conn)):
            migration.upgrade()

    try:
        async with engine.begin() as conn:
            await conn.run_sync(upgrade)
        yield async_sessionmaker(engine)
    finally:
        await engine.dispose()
        async with admin.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await admin.dispose()


class _DropAck(OhosProbeTCPServer):
    async def _send_uplink_ack(self, writer, delivery_id):
        writer.close()
        await writer.wait_closed()


@asynccontextmanager
async def _listener(db, certificates, cls=OhosProbeTCPServer, *, fail_commit=False):
    sessions = OhosProbeSessionManager()

    async def persist(msg, kind):
        return await obs.persist_observation(msg, kind, session_factory=db)

    async def sync(device, last_scan, boot):
        return obs.inventory_health(
            await obs.read_observation(device, obs.INVENTORY, attribute="sync", session_factory=db),
            last_scan, device_boot=boot,
        )

    async def network(device, boot, event_id):
        return await obs.network_sync_status(device, boot, event_id, session_factory=db)

    sessions.set_observation_callbacks(persist, sync, network)
    if fail_commit:
        # 只在真实 PostgreSQL 提交阶段失败，确保不会提前返回 ACK。
        async with db() as session, session.begin():
            await session.execute(
                text("""
                CREATE FUNCTION reject_observation() RETURNS trigger LANGUAGE plpgsql AS $$
                BEGIN RAISE EXCEPTION 'injected deferred commit failure'; END;
                $$
            """)
            )
            await session.execute(
                text("""
                CREATE CONSTRAINT TRIGGER fail_observation_commit
                AFTER INSERT ON probe_observation DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW EXECUTE FUNCTION reject_observation()
            """)
            )
    listener = cls(port=0, session_manager=sessions, tls_config=config(certificates, "tls"))
    await listener.start()
    assert listener.is_running, listener.bind_error
    try:
        tls = ssl.create_default_context(cafile=str(certificates / "root.pem"))
        reader, writer = await asyncio.open_connection("127.0.0.1", listener.bound_port, ssl=tls)
        assert json.loads(await reader.readline())["msgType"] == "TLS_READY"
        try:
            yield reader, writer
        finally:
            writer.close()
            await writer.wait_closed()
    finally:
        await listener.stop()


async def _send(writer, frame, *, replay=False):
    wire = signed(dict(frame)) + b"\n"
    if replay:
        data = base64.b64encode(zlib.compress(wire)).decode()
        wire = (
            json.dumps({"msgType": "SPOOL_REPLAY", "codec": "zlib", "data": data}).encode() + b"\n"
        )
    writer.write(wire)
    await writer.drain()


async def _ack(reader, frame):
    return json.loads(await asyncio.wait_for(reader.readline(), 3)) == {
        "msgType": "UPLINK_ACK",
        "deliveryId": frame["deliveryId"],
        "status": "committed",
    }


@pytest.mark.asyncio
async def test_inventory_host_restart_tls_api(observation_db, certificates, monkeypatch):
    path = os.environ.get("EDR_INVENTORY_RESTART_FRAMES")
    if not path:
        pytest.skip("run tools/test_soc_review_batch1.sh for C++ inventory frames")
    frames = [json.loads(line) for line in Path(path).read_text().splitlines()]
    assert len(frames) == 3
    db = observation_db
    monkeypatch.setattr(obs, "get_session_factory", lambda: db)
    monkeypatch.setattr(probe_server, "get_ohos_probe_session_manager", OhosProbeSessionManager)
    for index, frame in enumerate(frames):
        assert frame["source"]["eventName"] == obs.INVENTORY and frame["eventId"]
        frame["deviceId"] = DEVICE
        frame["deliveryId"] = hashlib.sha256(frame["eventId"].encode()).hexdigest()
        async with _listener(db, certificates) as (reader, writer):
            await _send(writer, frame)
            assert await _ack(reader, frame)
            await _send(writer, frame, replay=True)
            assert await _ack(reader, frame)
        view = await probe_inventory(DEVICE, None)
        snap = view["software_inventory"]
        assert snap["scanId"] == frame["payload"]["scanId"]
        assert snap["bundles"] == {"app.stable": 7, "app.unknown": 2}
        assert snap["bundleDetails"]["app.stable"] == {
            "userId": 101,
            "installSource": "store.new" if index else "store.old",
            "disabled": bool(index),
            "signatureState": "unknown" if index else "verified",
        }
        assert len(snap["updated"]) == (1 if index == 1 else 0)


@pytest.mark.asyncio
async def test_inventory_and_network_tls_postgres_restart(
    observation_db, certificates, monkeypatch
):
    db = observation_db
    now = [1_780_000_000_000]
    monkeypatch.setattr(obs, "_now_ms", lambda: now[0])
    baseline, missing, full = "1780000000000-1", "1780000000001-2", "1780000000002-3"
    second = _page(baseline, 2)
    async with _listener(db, certificates, _DropAck) as (reader, writer):
        await _send(writer, second)
        assert await asyncio.wait_for(reader.readline(), 3) == b""
    state = await obs.read_observation(DEVICE, obs.INVENTORY, attribute="sync", session_factory=db)
    assert state["pending"][0]["missingPages"] == [1]

    async with _listener(db, certificates) as (reader, writer):
        await _send(writer, second, replay=True)
        assert await _ack(reader, second)
        first = _page(baseline, 1)
        await _send(writer, first, replay=True)
        assert await _ack(reader, first)
        committed = await obs.read_observation(DEVICE, obs.INVENTORY, session_factory=db)
        assert committed["pageCount"] == 2 and len(committed["bundles"]) == 100

        newest = _frame(obs.NETWORK, {"interfaces": [{"name": "wlan0"}]}, "net-new", now[0])
        stale = _frame(obs.NETWORK, {"interfaces": []}, "net-old", now[0] - 1)
        for frame in (newest, stale, newest):
            await _send(writer, frame, replay=True)
            assert await _ack(reader, frame)
        lost_first_page = _page(missing, 2, parent=baseline, version=3)
        await _send(writer, lost_first_page)
        assert await _ack(reader, lost_first_page)
        assert await obs.read_observation(DEVICE, obs.INVENTORY, session_factory=db) == committed

    now[0] += obs.PAGE_WAIT_MS + 1
    async with _listener(db, certificates) as (reader, writer):
        await _send(
            writer,
            {"msgType": "HEARTBEAT", "deviceId": DEVICE, "inventorySync": {"lastScanId": missing}},
        )
        assert json.loads(await asyncio.wait_for(reader.readline(), 3)) == {
            "msgType": "INVENTORY_RESYNC",
            "deviceId": DEVICE,
            "afterScanEpochMs": 1780000000001,
        }
        for frame in (_page(full, 2, version=3), _page(full, 1, version=3), lost_first_page):
            await _send(writer, frame, replay=True)
            assert await _ack(reader, frame)

    state = await obs.read_observation(DEVICE, obs.INVENTORY, attribute=None, session_factory=db)
    assert state["snapshot"]["bundles"] == {f"app.{i}": 3 for i in range(100)}
    assert obs.inventory_health(state["sync"], full)["status"] == "current"
    net = await obs.read_observation(DEVICE, obs.NETWORK, session_factory=db)
    assert net["interfaces"] == [{"name": "wlan0"}]


@pytest.mark.asyncio
async def test_failed_postgres_transaction_never_acknowledges_observation(
    observation_db, certificates
):
    async with _listener(observation_db, certificates, fail_commit=True) as (reader, writer):
        await _send(writer, _frame(obs.NETWORK, {"interfaces": []}, "fail-write"))
        assert await asyncio.wait_for(reader.readline(), 3) == b""
    assert not await obs.read_observation(DEVICE, obs.NETWORK, session_factory=observation_db)


def test_inventory_query_stages_do_not_replace_a_baseline_or_invent_one():
    from app.api.v1.connectors import _apply_inventory_gap

    current = {"status": "current"}
    _apply_inventory_gap(current, {
        "lastGapReason": "bms_query_failed",
        "lastGapToMs": 20,
        "lastSuccessfulCheckAtMs": 10,
        "lastGapErrorCode": 17,
    })
    assert current == {
        "status": "stale", "collectorGap": "bms_query_failed", "lastAttemptMs": 20,
        "lastSuccessMs": 10, "queryErrorCode": 17,
    }
    missing = {"status": "no_baseline"}
    _apply_inventory_gap(missing, {"lastGapReason": "sam_unavailable", "lastGapToMs": 5})
    assert missing["status"] == "no_baseline"
    assert missing["collectorGap"] == "sam_unavailable"
    recovered = {"status": "current"}
    _apply_inventory_gap(recovered, {
        "lastGapReason": "bms_proxy_unavailable", "lastGapToMs": 4, "lastSuccessfulCheckAtMs": 9,
    })
    assert recovered == {"status": "current"}


@pytest.mark.asyncio
async def test_inventory_api_retains_confirmed_snapshot_on_bms_failure(observation_db, monkeypatch):
    db = observation_db
    stamp = 1_780_000_000_000
    monkeypatch.setattr(obs, "_now_ms", lambda: stamp + 10)
    monkeypatch.setattr(obs, "get_session_factory", lambda: db)
    scan = "1780000000000-1"
    for page in (1, 2):
        await obs.persist_observation(_page(scan, page), obs.INVENTORY, session_factory=db)

    sessions = OhosProbeSessionManager()
    monkeypatch.setattr(probe_server, "get_ohos_probe_session_manager", lambda: sessions)
    # SOC 重启后，仅靠数据库就能查询上一次完整清单。
    original = await probe_inventory(DEVICE, None)
    assert original["inventory_health"]["status"] == "current"
    failure = {
        "msgType": "HEARTBEAT",
        "deviceId": DEVICE,
        "inventorySync": {"lastScanId": scan},
        "collectionCoverage": {
            "sourceHealth": {
                "sources": {
                    "BMS_INVENTORY": {
                        "lastSuccessfulCheckAtMs": stamp,
                        "lastGapToMs": stamp + 1,
                        "lastGapReason": "inventory_query_failed",
                    }
                }
            }
        },
    }
    assert (await sessions.handle_message(json.loads(signed(failure))))["status"] == "ok"
    result = await probe_inventory(DEVICE, None)
    assert result["software_inventory"] == original["software_inventory"]
    assert result["inventory_health"]["status"] == "stale"
    assert result["inventory_health"]["collectorGap"] == "inventory_query_failed"


DAY = 86400000
STAMP = 1780000000000


@pytest.mark.parametrize("days", [2, 8, 31])
@pytest.mark.asyncio
async def test_retention_restart_resync_and_ack(observation_db, certificates, monkeypatch, days):
    """从实际投递到留存及重连，检查重复清理、读回、乱序、差量和旧帧重放。"""
    db = observation_db
    now = [STAMP]
    monkeypatch.setattr(obs, "_now_ms", lambda: now[0])
    scan = f"{STAMP}-1"
    network = _frame(obs.NETWORK, {"interfaces": [{"name": "eth0"}], "defaultRoutes": [{}]}, "n1")
    async with _listener(db, certificates) as (reader, writer):
        for frame in (_page(scan, 1), _page(scan, 2), network):
            await _send(writer, frame)
            assert await _ack(reader, frame)
    now[0] += days * DAY
    held = await obs.sweep_retention(session_factory=db, held_devices={DEVICE})
    assert len(held["held"]) == 2 and not held["updated"]
    for iteration in range(3):
        report = await obs.sweep_retention(session_factory=db)
        assert report["updated"] == (2 if iteration == 0 else 0)
    net = await obs.read_observation(DEVICE, obs.NETWORK, session_factory=db)
    inventory = await obs.read_observation(
        DEVICE, obs.INVENTORY, attribute=None, session_factory=db
    )
    if days < 31:
        assert net["interfaceCount"] == net["routeCount"] == 1
        assert inventory["sync"]["status"] == "stale"
        assert len(inventory["snapshot"]["bundleDetails"]) == 100
        assert inventory["snapshot"]["scanId"] == scan
    else:
        assert net["reclaimed"] and inventory["sync"]["status"] == "resync_required"
    latest = f"{now[0]}-2"
    async with _listener(db, certificates) as (reader, writer):
        if days == 31:
            await _send(
                writer,
                {"msgType": "HEARTBEAT", "deviceId": DEVICE, "inventorySync": {"lastScanId": scan}},
            )
            sync = json.loads(await asyncio.wait_for(reader.readline(), 3))
            assert sync["msgType"] == "INVENTORY_RESYNC" and sync["afterScanEpochMs"] == STAMP
        for number in (2, 1):
            page = _page(latest, number, parent=scan if days < 31 else "", version=3)
            page["timestampMs"] = now[0]
            await _send(writer, page, replay=True)
            assert await _ack(reader, page)
            if number == 2:
                await obs.sweep_retention(session_factory=db)
        updated = _frame(obs.NETWORK, {"interfaces": [{"name": "wlan0"}]}, "n2", now[0])
        old = _frame(obs.NETWORK, {"interfaces": []}, "stale", STAMP - 1)
        for frame in (updated, network, old, updated, page):
            await _send(writer, frame, replay=True)
            assert await _ack(reader, frame)
    inventory = await obs.read_observation(
        DEVICE, obs.INVENTORY, attribute=None, session_factory=db
    )
    assert inventory["sync"]["status"] == "current"
    assert inventory["snapshot"]["bundles"] == {f"app.{i}": 3 for i in range(100)}
    assert (await obs.read_observation(DEVICE, obs.NETWORK, session_factory=db))["eventId"] == "n2"


def test_network_per_source_and_old_summary_recovery():
    state = {"snapshot": {"reclaimed": True, "lastObservedMs": STAMP}}
    assert (
        obs._reduce_network(state, {"interfaces": []}, {"timestampMs": STAMP - 1, "eventId": "old"})
        == "old_snapshot"
    )
    for number, good in enumerate((False, True, False)):
        frame = _frame(
            obs.NETWORK,
            {
                "interfaces": [{"name": "en0"}] if good else [],
                "interfacesKnown": good,
                "interfacesValid": good,
                "lastInterfaceSuccessMs": 42 if good else 0,
                "routesValid": True,
                "defaultRoutes": [{"epoch": number}],
            },
            f"net{number}",
            STAMP + number + 1,
        )
        result = obs.reduce_observation(state, obs.NETWORK, frame, STAMP + number + 1)
        assert result == ("applied" if good else "pending")
        assert state["snapshot"]["interfacesKnown"] == (number > 0)
    snap = state["snapshot"]
    assert snap["interfaces"] == [{"name": "en0"}] and not snap["interfacesValid"]
    assert snap["lastInterfaceSuccessMs"] == 42 and snap["interfacesObservedAtMs"] == STAMP + 2
    assert snap["defaultRoutes"] == [{"epoch": 2}] and snap["routesObservedAtMs"] == STAMP + 3


@pytest.mark.parametrize(("field", "prefix", "count", "fresh"), [
    ("interfaces", "interfaces", "interfaceCount", "defaultRoutes"),
    ("defaultRoutes", "routes", "routeCount", "interfaces"),
])
def test_continuous_single_source_failure_retention(field, prefix, count, fresh):
    state = {}
    for day in range(33):
        now = STAMP + day * DAY
        valid = day in (0, 32)
        payload = {
            field: [{"day": day if valid else 0}], fresh: [{"day": day}],
            prefix + "Valid": valid, prefix + "Known": True, prefix + "Stale": valid,
            prefix + "ObservedAtMs": now, prefix + "Tier": "hot", count: 99,
        }
        frame = _frame(obs.NETWORK, payload, f"day-{day}", now)
        status = obs.reduce_observation(state, obs.NETWORK, frame, now)
        assert status == ("applied" if valid else "pending")
        if 2 < day < 32:
            assert field not in state["snapshot"]  # 失败帧不能把已回收的明细写回来
        obs.retention_reduce(state, kind=obs.NETWORK, now_ms=now)
        assert not obs.retention_reduce(state, kind=obs.NETWORK, now_ms=now)["changed"]
        snap = state["snapshot"]
        assert snap[fresh] == [{"day": day}] and not snap.get("downsampled")
        assert snap[prefix + "Valid"] is valid
        assert snap[prefix + "ObservedAtMs"] == (now if valid else STAMP)
        assert snap[prefix + "Known"] is (day <= 1 or valid)
        assert snap[prefix + "Stale"] is (day == 1)
        if valid or day == 1:
            assert snap[field] == [{"day": day if valid else 0}]
            assert count not in snap and prefix + "Tier" not in snap
        elif day <= 30:
            assert field not in snap and snap[count] == 1
            assert snap[prefix + "Tier"] == ("warm" if day <= 7 else "cold")
        else:
            assert field not in snap and count not in snap and snap[prefix + "Tier"] == "expired"


@pytest.mark.asyncio
async def test_partial_retention_tls_restart_hold_and_recovery(observation_db, certificates):
    db = observation_db
    first = _frame(obs.NETWORK, {"interfaces": [{"name": "en0"}], "defaultRoutes": []}, "ok")
    failed = _frame(obs.NETWORK, {
        "interfaces": [{"name": "en0"}], "interfacesKnown": True, "interfacesValid": False,
        "interfacesStale": False, "defaultRoutes": [{"epoch": 31}],
    }, "failed", STAMP + 31 * DAY)
    async with _listener(db, certificates) as (reader, writer):
        for frame in (first, failed):
            await _send(writer, frame)
            assert await _ack(reader, frame)
    now = failed["timestampMs"]
    report = await obs.sweep_retention(session_factory=db, held_devices=[DEVICE], now_ms=now)
    assert not report["updated"]
    held = await obs.read_observation(DEVICE, obs.NETWORK, session_factory=db)
    assert held["interfacesStale"] and held["interfaces"] == first["payload"]["interfaces"]
    report = await obs.sweep_retention(session_factory=db, now_ms=now)
    assert report["updated"] == 1 and report["reclaimed"][0]["sources"] == {"interfaces": "expired"}
    async with _listener(db, certificates) as (reader, writer):
        for frame in (failed, {**failed, "deliveryId": "a" * 64, "timestampMs": now + 1}):
            await _send(writer, frame, replay=True)
            assert await _ack(reader, frame)
        snap = await obs.read_observation(DEVICE, obs.NETWORK, session_factory=db)
        assert "interfaces" not in snap and "interfaceCount" not in snap
        assert not snap["interfacesKnown"] and snap["defaultRoutes"] == [{"epoch": 31}]
        recovered = _frame(obs.NETWORK, {"interfaces": [], "defaultRoutes": []}, "ok2", now + 2)
        await _send(writer, recovered)
        assert await _ack(reader, recovered)
    snap = await obs.read_observation(DEVICE, obs.NETWORK, session_factory=db)
    assert snap["interfacesKnown"] and snap["interfacesValid"] and snap["interfaces"] == []
    assert snap["status"] == "current" and "interfacesTier" not in snap


@pytest.mark.asyncio
async def test_old_cleanup_damage_and_bounded_sweep(observation_db, monkeypatch):
    db = observation_db
    scan = f"{STAMP}-1"
    damaged = {
        "snapshot": {"downsampled": True, "timestampMs": STAMP},
        "sync": {"scanId": scan, "status": "current", "pending": []},
    }
    async with db() as session, session.begin():
        session.add(obs.ProbeObservation(device_id=DEVICE, kind=obs.INVENTORY, state=damaged))
        for i in range(4):
            session.add(
                obs.ProbeObservation(
                    device_id=f"test-{i}",
                    kind=obs.NETWORK,
                    state={"snapshot": {"interfaces": [1], "timestampMs": STAMP, "eventId": "old"}},
                )
            )
    sync = await obs.read_observation(DEVICE, obs.INVENTORY, attribute="sync", session_factory=db)
    assert obs.inventory_health(sync, scan)["reason"] == "baseline_lost"
    monkeypatch.setattr(obs, "RETENTION_BATCH", 2)
    cursor = None
    total = 0
    for _ in range(3):
        batch = await obs.sweep_retention(session_factory=db, now_ms=STAMP + 2 * DAY, cursor=cursor)
        assert batch["scanned"] <= 2
        total += batch["updated"]
        cursor = batch["next_cursor"]
    assert total == 5 and cursor is None
    fresh = f"{STAMP + 1}-2"
    for i in (2, 1):
        await obs.persist_observation(_page(fresh, i), obs.INVENTORY, session_factory=db)
    assert (await obs.read_observation(DEVICE, obs.INVENTORY, session_factory=db))[
        "scanId"
    ] == fresh


def test_inventory_same_boot_order_requires_valid_snapshot_and_matching_clocks():
    boot = "11111111-2222-3333-4444-555555555555"
    other = "77777777-2222-3333-4444-555555555555"
    older, current, next_scan = "1780000000000-10", "1780000000001-11", "1780000000002-12"
    summary = {"bootId": boot, "scanId": current, "observedAtMs": 1780000000001}

    def status(scan, instance=boot, **changes):
        return obs.inventory_health(
            {**summary, **changes}, scan, device_boot=instance, now_ms=1780000000010
        )

    assert status(older)["status"] == status(current)["status"] == "current"
    assert status(next_scan)["reason"] == "unseen_completed_scan"
    assert status(older, other)["status"] == "resync_required"
    assert status(current, other)["reason"] == "inventory_boot_changed"
    assert status("1770000000000-12")["status"] == "resync_required"
    assert status(older, baselineLost=True)["reason"] == "baseline_lost"
    assert status(older, observedAtMs=1)["status"] == "stale"
    assert (
        status(
            older,
            pending=[dict(invalid=False, scanId=next_scan, firstReceivedMs=1, missingPages=[2])],
        )["reason"]
        == "missing_pages"
    )


@pytest.mark.asyncio
async def test_inventory_complete_before_heartbeat_tls_no_false_resync(
    observation_db, certificates, monkeypatch
):
    boot = "11111111-2222-3333-4444-555555555555"
    older, current, newer = "1780000000000-10", "1780000000001-11", "1780000000002-12"
    monkeypatch.setattr(obs, "_now_ms", lambda: 1780000000010)
    monkeypatch.setattr(obs, "get_session_factory", lambda: observation_db)
    managers = []

    class Gateway(OhosProbeTCPServer):
        def __init__(self, **kwargs):
            super().__init__(**kwargs)
            managers.append(self.session_manager)

    monkeypatch.setattr(probe_server, "get_ohos_probe_session_manager", lambda: managers[-1])
    async with _listener(observation_db, certificates, Gateway) as (reader, writer):
        for number in (2, 1):
            page = dict(_page(current, number), bootId=boot)
            await _send(writer, page, replay=True)
            assert await _ack(reader, page)

    async with _listener(observation_db, certificates, Gateway) as (reader, writer):

        async def heartbeat(scan, **diagnostics):
            await _send(
                writer,
                {
                    "deviceId": DEVICE,
                    "bootId": boot,
                    "msgType": "HEARTBEAT",
                    "inventorySync": {"lastScanId": scan, **diagnostics},
                },
            )

        await heartbeat(older, stage="publishing", attemptedAtMs=1779999999999)
        # 以同连接下一次 ACK 做屏障，不靠固定等待时间判断没有收到重同步。
        await _send(writer, page, replay=True)
        assert await _ack(reader, page)
        view = await probe_inventory(DEVICE, None)
        assert view["inventory_health"]["status"] == "current"
        assert view["inventory_health"]["baselineComplete"]
        assert len(view["software_inventory"]["bundles"]) == 100
        await heartbeat(newer)
        assert json.loads(await asyncio.wait_for(reader.readline(), 3)) == {
            "msgType": "INVENTORY_RESYNC",
            "deviceId": DEVICE,
            "afterScanEpochMs": 1780000000002,
        }
        await heartbeat(older)
        assert (
            json.loads(await asyncio.wait_for(reader.readline(), 3))["afterScanEpochMs"]
            == 1780000000002
        )
        assert (await probe_inventory(DEVICE, None))["inventory_health"][
            "reason"
        ] == "unseen_completed_scan"


def test_queued_inventory_requires_exact_boot_scan_and_does_not_hide_expiry():
    now = 1_780_000_000_000
    boot = "11111111-2222-3333-4444-555555555555"
    scan = f"{now}-1"
    uplink = {
        "available": True,
        "sampledAtMs": now,
        "queuedInventory": {"bootId": boot, "scanId": scan},
    }
    deadline = obs.queued_inventory_deadline(uplink, scan, boot, now, 0)
    assert deadline == now + obs.PAGE_WAIT_MS
    assert obs.queued_inventory_deadline(uplink, scan, boot, now + 60000, deadline) == deadline
    assert not obs.queued_inventory_deadline(uplink, scan, "wrong", now, 0)
    assert not obs.queued_inventory_deadline(uplink, scan + "1", boot, now, 0)
    assert not obs.queued_inventory_deadline({**uplink, "available": False}, scan, boot, now, 0)
    assert not obs.queued_inventory_deadline(uplink, scan, boot, now + obs.MAX_CLOCK_SKEW_MS + 1, 0)
    missing = obs.inventory_health({}, scan, now_ms=now, device_boot=boot)
    assert missing["reason"] == "unseen_completed_scan"
    assert (
        obs.inventory_delivery_health(missing, deadline, now_ms=now)["reason"] == "queued_on_device"
    )
    assert obs.inventory_delivery_health(missing, deadline, now_ms=deadline) == missing
    for reason in (
        "invalid_scan",
        "missing_pages",
        "missing_final_page",
        "missing_baseline_or_parent",
        "baseline_lost",
    ):
        failed = {**missing, "reason": reason}
        assert obs.inventory_delivery_health(failed, deadline, now_ms=now) == failed


@pytest.mark.asyncio
async def test_queued_scan_tls_then_database_commit(observation_db, certificates):
    import time

    now = time.time_ns() // 1_000_000
    boot = "11111111-2222-3333-4444-555555555555"
    scan = f"{now}-1"
    heartbeat = {
        "msgType": "HEARTBEAT",
        "deviceId": DEVICE,
        "bootId": boot,
        "inventorySync": {"lastScanId": scan},
        "collectionCoverage": {
            "uplink": {
                "available": True,
                "sampledAtMs": now,
                "queuedInventory": {"bootId": boot, "scanId": scan},
            }
        },
    }
    async with _listener(observation_db, certificates) as (reader, writer):
        await _send(writer, heartbeat)
        for page in (2, 1):
            frame = {**_page(scan, page), "bootId": boot, "timestampMs": now}
            await _send(writer, frame, replay=True)
            # 若心跳抢先触发重同步，这里收到的第一帧将不是该页 ACK。
            assert await _ack(reader, frame)
        heartbeat["inventorySync"]["lastScanId"] = f"{now + 1}-2"
        await _send(writer, heartbeat)
        assert (
            json.loads(await asyncio.wait_for(reader.readline(), 3))["msgType"]
            == "INVENTORY_RESYNC"
        )
    state = await obs.read_observation(DEVICE, obs.INVENTORY, session_factory=observation_db)
    assert state["scanId"] == scan and len(state["bundles"]) == 100


@pytest.mark.asyncio
async def test_network_version_handshake_tls_restart(observation_db, certificates, monkeypatch):
    boot = "11111111-2222-3333-4444-555555555555"
    now = [1_797_827_499_000]
    monkeypatch.setattr(obs, "_now_ms", lambda: now[0])
    frame = _frame(obs.NETWORK, {
        "interfaces": [{"name": "eth0"}], "defaultRoutes": [],
        "interfacesValid": True, "routesValid": True,
    }, "net-21", now[0])
    frame["bootId"] = boot

    async def status(reader, writer, version="net-21", current=boot):
        await _send(writer, {
            "msgType": "HEARTBEAT", "deviceId": DEVICE, "bootId": current,
            "processObserverId": "55-100", "networkSync": {"eventId": version},
        })
        reply = json.loads(await asyncio.wait_for(reader.readline(), 3))
        assert reply["msgType"] == "NETWORK_SYNC" and reply["eventId"] == version
        assert reply["deviceId"] == DEVICE
        return reply["status"]

    db = observation_db
    async with _listener(db, certificates, _DropAck) as (reader, writer):
        assert await status(reader, writer, "") == "refresh"
        assert await status(reader, writer) == "resend"
        await _send(writer, frame, replay=True)
        assert await asyncio.wait_for(reader.readline(), 3) == b""
    now[0] += 15000
    async with _listener(db, certificates) as (reader, writer):
        assert await status(reader, writer) == "current"
        old = _frame(obs.NETWORK, {"interfaces": []}, "old", now[0] - 20000)
        for event in (frame, dict(old, bootId=boot)):
            await _send(writer, event, replay=True)
            assert await _ack(reader, event)
        saved = await obs.read_observation(DEVICE, obs.NETWORK, session_factory=db)
        assert saved["eventId"] == "net-21" and saved["timestampMs"] == frame["timestampMs"]
        assert saved["receivedAtMs"] == frame["timestampMs"]
        assert await status(reader, writer, "net-22") == "resend"
        now[0] += obs.MAX_NETWORK_AGE_MS
        assert await status(reader, writer) == "refresh"
        new_boot = "22222222-2222-3333-4444-555555555555"
        assert await status(reader, writer, current=new_boot) == "refresh"


@pytest.mark.asyncio
async def test_dual_sync_preserves_user_instances(observation_db, certificates, monkeypatch):
    """同一 TLS 会话协商两种快照，乱序补传及重连均不能合并其他用户的同名包。"""
    db = observation_db
    boot = "11111111-2222-3333-4444-555555555555"
    now = 1_780_000_000_000
    scan = f"{now}-1"
    monkeypatch.setattr(obs, "_now_ms", lambda: now)
    first, second = (_page(scan, page, total=65) for page in (1, 2))
    first["payload"]["added"][0]["userId"] = 100
    second["payload"]["added"][0].update(name="app.0", userId=101, versionCode=2)
    network = _frame(obs.NETWORK, {
        "interfaces": [{"name": "eth0"}], "defaultRoutes": [],
        "interfacesValid": True, "routesValid": True,
    }, "net_dual", now)
    for msg in (first, second, network):
        msg["bootId"] = boot
    async with _listener(db, certificates) as (reader, writer):
        for msg in (network, second, first):
            await _send(writer, msg)
            assert await _ack(reader, msg)
    await db.kw["bind"].dispose()
    sync = await obs.read_observation(DEVICE, obs.INVENTORY, attribute="sync", session_factory=db)
    assert obs.inventory_health(sync, scan, device_boot=boot)["status"] == "current"
    view = await obs.read_observation(DEVICE, obs.INVENTORY, attribute=None, session_factory=db)
    obs.retention_reduce(view, kind=obs.INVENTORY, now_ms=now + 2 * DAY)
    assert len(view["snapshot"]["bundleInstances"]) == 65 and not view.get("baselineLost")
    async with _listener(db, certificates) as (reader, writer):
        await _send(writer, {
            "msgType": "HEARTBEAT", "deviceId": DEVICE, "bootId": boot,
            "processObserverId": "55-100", "networkSync": {"eventId": "net_dual"},
            "inventorySync": {"lastScanId": f"{now + 1}-2"},
        })
        replies = [json.loads(await asyncio.wait_for(reader.readline(), 3)) for _ in range(2)]
        by_kind = {row["msgType"]: row for row in replies}
        assert by_kind["NETWORK_SYNC"]["status"] == "current"
        assert by_kind["INVENTORY_RESYNC"]["deviceId"] == DEVICE
        for msg in (first, network, second):
            await _send(writer, msg, replay=True)
            assert await _ack(reader, msg)
        snap = await obs.read_observation(DEVICE, obs.INVENTORY, session_factory=db)
        assert snap["total"] == 65 and snap["pageCount"] == 2
        assert snap["bundleInstances"]["100:app.0"]["versionCode"] == 1
        assert snap["bundleInstances"]["101:app.0"]["versionCode"] == 2
        delta = _page(f"{now + 2}-3", 1, parent=scan, total=64)
        delta.update(bootId=boot, timestampMs=now + 2)
        delta["payload"].update(updated=[], removed=[second["payload"]["added"][0]])
        await _send(writer, delta)
        assert await _ack(reader, delta)
    snap = await obs.read_observation(DEVICE, obs.INVENTORY, session_factory=db)
    assert snap["total"] == 64 and "101:app.0" not in snap["bundleInstances"]
    assert snap["bundleInstances"]["100:app.0"]["versionCode"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("damaged", [False, True])
async def test_legacy_or_invalid_instance_map(observation_db, monkeypatch, damaged):
    """旧版包清单能升级。显式损坏的实例表不能退回同名包摘要冒充完整。"""
    scan = f"{STAMP}-1"
    db = observation_db
    monkeypatch.setattr(obs, "_now_ms", lambda: STAMP)
    snap = {
        "scanId": scan, "timestampMs": STAMP, "total": 1,
        "bundles": {"app.0": 1}, "bundleDetails": {"app.0": {"userId": 100}},
    }
    if damaged:
        snap["bundleInstances"] = None
    state = {"snapshot": snap, "sync": {"scanId": scan, "status": "current", "pending": []}}
    async with db() as session, session.begin():
        session.add(obs.ProbeObservation(device_id=DEVICE, kind=obs.INVENTORY, state=state))
    sync = await obs.read_observation(DEVICE, obs.INVENTORY, attribute="sync", session_factory=db)
    view = await obs.read_observation(DEVICE, obs.INVENTORY, attribute=None, session_factory=db)
    if damaged:
        assert sync["baselineLost"] and view["baselineLost"]
        assert obs.inventory_health(sync, scan)["reason"] == "baseline_lost"
        return
    assert sync["scanId"] == view["snapshot"]["scanId"] == scan
    delta = _page(f"{STAMP + 1}-2", 1, parent=scan, version=2, total=1)
    delta["payload"]["updated"][0]["userId"] = 100
    await obs.persist_observation(delta, obs.INVENTORY, session_factory=db)
    result = await obs.read_observation(DEVICE, obs.INVENTORY, session_factory=db)
    assert result["bundleInstances"]["100:app.0"]["versionCode"] == 2
