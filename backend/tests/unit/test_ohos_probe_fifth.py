"""双板第五批。新进程首次注册、重启和乱序心跳。"""

import os
import subprocess
import sys
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.adapters.ohos_probe import server

BOOT = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OTHER = "bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee"


def heartbeat(tick, *, observer="42-1", boot=BOOT, success=True):
    return {
        "msgType": "HEARTBEAT",
        "deviceId": "board",
        "bootId": boot,
        "processObserverId": observer,
        "uptimeSec": tick,
        "iocVersion": f"v{tick}",
        "stats": {"droppedQueueFull": tick, "iocMatchedTotal": tick, "ruleMatchedTotal": tick * 2},
        "inventorySync": {"lastScanId": "1779999999000-10", "returned": tick},
        "collectionCoverage": {
            "sourceHealth": {"sampledSteadyMs": tick, "sampledAtMs": 1779999999000 - tick}
        },
        "disposition": {
            "lastCommandId": str(tick),
            "lastAllSucceeded": success,
            "lastCommandMs": 1779999999000 + tick,
            "desired": [{"op": str(tick)}],
            "operationCapabilities": {"revision": tick},
            "latestReadbacks": {"version": tick},
        },
    }


@pytest.mark.asyncio
@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("success", [False, True])
async def test_heartbeat_snapshot_order(tmp_path, monkeypatch, restart, success):
    for key in ("OHOS_PROBE_TOKEN", "OHOS_PROBE_ACCESS_POLICY", "OHOS_PROBE_DEVICE_REGISTRY"):
        monkeypatch.delenv(key, raising=False)
    path = str(tmp_path / "state.json")
    manager = server.OhosProbeSessionManager(state_path=path)
    writer = MagicMock()
    writer.is_closing.return_value = False

    async def send(frame):
        result = await manager.handle_message(frame, writer=writer)
        assert result["status"] == "ok"
        return manager.get_session("board")

    first = await send(heartbeat(20, success=success))
    received = first.collection_coverage_received_at_ms
    if restart:
        manager.flush_state()
        manager = server.OhosProbeSessionManager(state_path=path)
    before = manager.get_session("board").heartbeat_received_at
    manager.on_ioc_version = AsyncMock()
    manager._reconcile_ioc = AsyncMock()
    missing_tick = heartbeat(30, success=not success)
    missing_tick["collectionCoverage"]["sourceHealth"].pop("sampledSteadyMs")
    for old in (
        heartbeat(10, success=not success),
        heartbeat(20, success=not success),
        missing_tick,
        heartbeat(30, observer=""),
        heartbeat(30, boot=""),
    ):
        old["iocVersion"] = "old"
        current = await send(old)
        assert current.connected and current.heartbeat_received_at == before
        assert current.collection_coverage_received_at_ms == received
        assert current.ioc_version == "v20" and current.uptime_sec == 20
        assert current.stats_json["iocMatchedTotal"] == current.event_bus_dropped_total == 20
        assert current.inventory_diagnostics["returned"] == 20
        assert current.last_inventory_scan_id == "1779999999000-10"
        assert current.disposition_json == heartbeat(20, success=success)["disposition"]
        assert bool(manager.disposition_failures()) != success
    manager.on_ioc_version.assert_not_awaited()
    manager._reconcile_ioc.assert_not_awaited()
    updated = await send(heartbeat(21))
    assert updated.event_bus_dropped_increase == 1
    manager.on_ioc_version.assert_awaited_once_with("board", "v21")
    manager._reconcile_ioc.assert_awaited_once()
    assert (await send(heartbeat(1, observer="42-2"))).ioc_version == "v1"
    assert (await send(heartbeat(25))).process_observer_id == "42-2"
    assert (await send(heartbeat(2, boot=OTHER))).boot_id == OTHER
    manager.flush_state()
    manager = server.OhosProbeSessionManager(state_path=path)
    assert (await send(heartbeat(30, observer="42-2"))).boot_id == OTHER


@pytest.mark.parametrize("mode", ["live", "mock"])
def test_worker_fresh_process(mode):
    script = """
import asyncio, sys
from app.tasks.action_execution_tasks import _tool_registry_for_settings
registry = asyncio.run(_tool_registry_for_settings())
assert "app.tools.adapters.file_state_firewall" not in sys.modules
names = [m.tool_name for m in registry.list_tools()]
assert "block_ip" not in names and len(set(names)) == len(names)
from app.tools.specs import BASELINE_TOOL_METAS
from app.core.config import get_settings
assert set(names) == {
    meta.tool_name for meta in BASELINE_TOOL_METAS
    if get_settings().tool_mode == "mock" or not meta.executable
}
print("COLD_REGISTRY_PASS", names)
"""
    subprocess.run(
        [sys.executable, "-B", "-c", script],
        check=True,
        env=dict(os.environ, TOOL_MODE=mode, SIMULATION_ENABLED=str(mode == "mock").lower()),
    )


@pytest.mark.asyncio
async def test_explicit_local_adapter(tmp_path):
    from app.models.tool_meta import ToolResultStatus
    from app.tools.adapters import (
        AdapterConfig,
        FileStateFirewallAdapter,
        discover_tool_adapter_classes,
    )
    from app.tools.registry import ToolRegistry, ToolValidationError

    assert discover_tool_adapter_classes()["file_state_firewall"] is FileStateFirewallAdapter
    adapter = FileStateFirewallAdapter(
        AdapterConfig(enabled=True, endpoint=str(tmp_path / "state.json"))
    )
    mixed = ToolRegistry()
    await mixed.auto_discover_for_mode(
        tool_mode="mixed",
        adapters=[adapter],
        mixed_routes={"block_ip": adapter.name},
        simulation_enabled=True,
    )
    assert mixed.get_tool("block_ip").healthy
    for bad in ({"target": "bad"}, {"target": "192.0.2.1", "target_type": "host"}, {"extra": 1}):
        assert (await adapter.execute(bad, "example")).status == ToolResultStatus.VALIDATION_ERROR
    result = await adapter.execute({"target": "192.0.2.1"}, "example")
    assert result.status == ToolResultStatus.SUCCESS and result.data["simulated"]
    with pytest.raises(ToolValidationError):
        await ToolRegistry().auto_discover_for_mode(
            tool_mode="live", adapters=[adapter], allow_live_side_effects=True
        )
    with pytest.raises(ToolValidationError):
        await ToolRegistry().auto_discover_for_mode(
            tool_mode="mixed",
            adapters=[adapter],
            mixed_routes={"block_ip": adapter.name},
            simulation_enabled=False,
        )


async def _cold_reconcile():
    import uuid
    from datetime import UTC, datetime, timedelta

    from sqlalchemy import text
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.db import models as m
    from app.tasks import action_execution_tasks as tasks

    # 只连接定向夹具指定的临时数据库。单独建 schema，不读取现有动作。
    url = os.environ["EDR_PROBE_DISPATCH_PG_URL"]
    schema = "cold_" + uuid.uuid4().hex
    engine = create_async_engine(url, connect_args={"server_settings": {"search_path": schema}})
    factory = async_sessionmaker(engine)
    async with engine.begin() as conn:
        await conn.execute(text(f'CREATE SCHEMA "{schema}"'))
    try:
        async with engine.begin() as conn:
            await conn.run_sync(
                m.Base.metadata.create_all,
                tables=[
                    t.__table__
                    for t in (
                        m.SecurityEvent,
                        m.SourceConnector,
                        m.SourceObject,
                        m.Action,
                        m.ActionExecutionJob,
                        m.ActionTargetResult,
                        m.DispositionOutbox,
                    )
                ],
            )
        async with factory.begin() as db:
            db.add(
                m.SecurityEvent(
                    event_id="e",
                    event_type="A1_PROCESS",
                    title="test",
                    status="executing",
                    creation_source_ref={},
                    raw_alert_snapshot={},
                )
            )
            await db.flush()
            db.add(
                m.Action(
                    event_id="e",
                    action_id="a",
                    action_fingerprint="test",
                    action_category="response",
                    action_level="l2",
                    action_name="sample",
                    tool_name="sample",
                    status="pending",
                    execution_owner="xdr_managed",
                )
            )
            await db.flush()
            db.add(
                m.ActionExecutionJob(
                    event_id="e",
                    action_id="a",
                    job_id="job",
                    provider_name="sample",
                    idempotency_key="cold",
                    status="running",
                    attempt=0,
                    claimed_by="old",
                    lease_expires_at=datetime.now(UTC) - timedelta(seconds=60),
                )
            )
        tasks.get_session_factory = lambda: factory
        assert await tasks._reconcile_once_async() == {"reconciled": 1}
        async with factory() as db:
            job = await db.get(m.ActionExecutionJob, "job")
            assert job.status == "queued" and job.attempt == 1 and not job.claimed_by
        assert await tasks._reconcile_once_async() == {"reconciled": 0}
        print("COLD_RECONCILE_PASS reclaimed=1 repeat=0")
    finally:
        async with engine.begin() as conn:
            await conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        await engine.dispose()


def test_first_worker_reconcile():
    if not os.getenv("EDR_PROBE_DISPATCH_PG_URL"):
        pytest.skip("使用 tools/test_dual_calibration.sh 提供独立的 PostgreSQL")
    for _ in range(2):
        subprocess.run(
            [sys.executable, "-B", __file__],
            check=True,
            env=dict(
                os.environ,
                TOOL_MODE="live",
                SIMULATION_ENABLED="false",
                ACTION_EXECUTION_RECONCILE_ENABLED="true",
                # 镜像内测试依赖单独只读挂载，应用仍优先从当前工作目录加载。
                PYTHONPATH=os.pathsep.join(filter(None, (os.getcwd(), os.getenv("PYTHONPATH")))),
            ),
        )


if __name__ == "__main__":
    import asyncio

    asyncio.run(_cold_reconcile())
