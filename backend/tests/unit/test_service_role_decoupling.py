"""Unit tests for SERVICE_ROLE decoupling, late-evidence durability, and HA compose."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
import yaml
from fastapi import FastAPI, Response

from app import main as main_module
from app.adapters.ohos_probe import server as probe_server_mod
from app.adapters.ohos_probe.server import (
    OhosProbeSessionManager,
    OhosProbeTCPServer,
    ProbeTlsConfig,
)
from app.api.v1 import health as health_module
from app.core.config import get_settings
from app.services import event_service as event_service_mod

REPO_ROOT = Path(__file__).resolve().parents[3]


def _patch_lifespan_externals(monkeypatch: pytest.MonkeyPatch, calls: list[str]) -> None:
    """Replace external DB/Redis/Correlation side effects with lightweight recorders."""
    monkeypatch.setattr(main_module, "configure_logging", lambda **_kwargs: None)
    monkeypatch.setattr(main_module, "assert_orchestration_mode", lambda _settings: None)

    async def _sio_start() -> None:
        calls.append("socketio:start")

    async def _sio_stop() -> None:
        calls.append("socketio:stop")

    monkeypatch.setattr(main_module._socketio_manager, "start", _sio_start)
    monkeypatch.setattr(main_module._socketio_manager, "stop", _sio_stop)
    monkeypatch.setattr(main_module, "shutdown_health_clients", AsyncMock())
    monkeypatch.setattr(main_module, "dispose_session_provider", AsyncMock())

    class _FakeCorrelationWorker:
        def __init__(self, _db_url: str) -> None:
            pass

        def start(self) -> None:
            calls.append("correlation:start")

        async def stop(self) -> None:
            calls.append("correlation:stop")

    monkeypatch.setattr(
        "app.services.correlation_worker.CorrelationWorker",
        _FakeCorrelationWorker,
    )
    monkeypatch.setattr(
        "app.rag.resources.warmup_retrieval_resources",
        lambda: calls.append("rag:warmup"),
    )
    monkeypatch.setattr("app.core.embedding.factory.close_embedding_client", AsyncMock())
    monkeypatch.setattr("app.rag.resources.reset_loaded_retrieval_resources", lambda: None)
    monkeypatch.setattr("app.playbook.resources.reset_playbook_resources_cache", lambda: None)
    monkeypatch.setattr("app.api.v1.deps.shutdown_neo4j_client", AsyncMock())

    async def _idle_wakeup_sub(
        _redis_url: str, _on_wakeup, *, reconnect_delay_s: float = 2.0
    ) -> None:
        calls.append("wakeup_sub:start")
        try:
            await asyncio.sleep(3600)
        except asyncio.CancelledError:
            calls.append("wakeup_sub:stop")
            raise

    monkeypatch.setattr(
        "app.adapters.ohos_probe.gateway_bus.run_outbox_wakeup_subscriber",
        _idle_wakeup_sub,
    )


def test_role_runtime_plan_matrix() -> None:
    all_plan = main_module.build_role_runtime_plan(
        SimpleNamespace(
            service_role="all",
            ohos_probe_enabled=True,
            telemetry_inline_maintenance_enabled=True,
            opensearch_enabled=False,
        )
    )
    assert all_plan.enable_socketio is True
    assert all_plan.enable_probe_gateway is True
    assert all_plan.enable_correlation_worker is True
    assert all_plan.enable_approval_timeout_scan is True
    assert all_plan.enable_readonly_review_loop is True
    assert all_plan.enable_telemetry_board_loop is True
    assert all_plan.single_worker_required is True

    api_plan = main_module.build_role_runtime_plan(
        SimpleNamespace(
            service_role="api",
            ohos_probe_enabled=True,
            telemetry_inline_maintenance_enabled=True,
            opensearch_enabled=False,
        )
    )
    assert api_plan.enable_socketio is True
    assert api_plan.enable_probe_gateway is False
    assert api_plan.enable_outbox_wakeup_bus is False
    assert api_plan.enable_correlation_worker is False
    assert api_plan.enable_approval_timeout_scan is False
    assert api_plan.enable_readonly_review_loop is False
    assert api_plan.enable_telemetry_board_loop is False
    assert api_plan.single_worker_required is False

    gw_plan = main_module.build_role_runtime_plan(
        SimpleNamespace(
            service_role="probe_gateway",
            ohos_probe_enabled=True,
            telemetry_inline_maintenance_enabled=True,
            opensearch_enabled=True,
        )
    )
    assert gw_plan.enable_socketio is False
    assert gw_plan.enable_probe_gateway is True
    assert gw_plan.enable_outbox_wakeup_bus is True
    assert gw_plan.enable_correlation_worker is False
    assert gw_plan.enable_approval_timeout_scan is False
    assert gw_plan.enable_readonly_review_loop is False
    assert gw_plan.enable_telemetry_board_loop is False
    assert gw_plan.single_worker_required is True

    bg_plan = main_module.build_role_runtime_plan(
        SimpleNamespace(
            service_role="background_worker",
            ohos_probe_enabled=True,
            telemetry_inline_maintenance_enabled=True,
            opensearch_enabled=False,
        )
    )
    assert bg_plan.enable_socketio is False
    assert bg_plan.enable_probe_gateway is False
    assert bg_plan.enable_outbox_wakeup_bus is False
    assert bg_plan.enable_correlation_worker is True
    assert bg_plan.enable_approval_timeout_scan is True
    assert bg_plan.enable_readonly_review_loop is True
    assert bg_plan.enable_telemetry_board_loop is True
    assert bg_plan.single_worker_required is True


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("role", "expected_started", "expected_stopped"),
    [
        (
            "api",
            {"socketio", "retrieval_warmup"},
            {"socketio"},
        ),
        (
            "probe_gateway",
            {"probe_gateway", "probe_outbox_wakeup"},
            {"probe_gateway", "probe_outbox_wakeup"},
        ),
        (
            "background_worker",
            {
                "correlation_worker",
                "approval_timeout_scan",
                "readonly_review_loop",
                "telemetry_board_loop",
                "retrieval_warmup",
            },
            {
                "correlation_worker",
                "approval_timeout_scan",
                "readonly_review_loop",
                "telemetry_board_loop",
            },
        ),
        (
            "all",
            {
                "probe_gateway",
                "probe_outbox_wakeup",
                "socketio",
                "approval_timeout_scan",
                "readonly_review_loop",
                "telemetry_board_loop",
                "retrieval_warmup",
                "correlation_worker",
            },
            {
                "probe_gateway",
                "probe_outbox_wakeup",
                "socketio",
                "approval_timeout_scan",
                "readonly_review_loop",
                "telemetry_board_loop",
                "correlation_worker",
            },
        ),
    ],
)
async def test_lifespan_starts_and_stops_exact_components_per_role(
    role: str,
    expected_started: set[str],
    expected_stopped: set[str],
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[str] = []
    _patch_lifespan_externals(monkeypatch, calls)
    monkeypatch.setenv("SERVICE_ROLE", role)
    monkeypatch.setenv("OHOS_PROBE_ENABLED", "true")
    monkeypatch.setenv("OHOS_PROBE_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("OHOS_PROBE_BIND_PORT", "0")
    monkeypatch.setenv("OHOS_PROBE_TLS_MODE", "loopback-plain")
    monkeypatch.setenv("TELEMETRY_INLINE_MAINTENANCE_ENABLED", "true")
    monkeypatch.delenv("UVICORN_WORKERS", raising=False)
    monkeypatch.delenv("WEB_CONCURRENCY", raising=False)
    get_settings.cache_clear()

    # Isolate probe server instance per test run so bind_port=0 allocates a free port.
    manager = OhosProbeSessionManager(state_path=str(tmp_path / f"{role}_state.json"))
    fresh_server = OhosProbeTCPServer(
        host="127.0.0.1",
        port=0,
        session_manager=manager,
        tls_config=ProbeTlsConfig(mode="loopback-plain"),
    )
    monkeypatch.setattr(
        "app.adapters.ohos_probe.get_probe_server",
        lambda **_kwargs: fresh_server,
    )
    monkeypatch.setattr(
        "app.adapters.ohos_probe.runtime.install_probe_hooks",
        lambda _srv: calls.append("probe:hooks"),
    )

    test_app = FastAPI()
    try:
        async with main_module._lifespan(test_app):
            assert test_app.state.runtime_plan.role == role
            assert set(test_app.state.active_components) == expected_started
            if role in {"api", "background_worker"}:
                assert not fresh_server.is_running
            else:
                assert fresh_server.is_running
        assert set(test_app.state.stopped_components) == expected_stopped
        assert not fresh_server.is_running
    finally:
        get_settings.cache_clear()


def test_worker_count_guard_allows_api_scaling_and_protects_single_active_roles() -> None:
    api_settings = SimpleNamespace(
        service_role="api",
        ohos_probe_enabled=True,
        ohos_probe_bind_port=9527,
    )
    # Multi-worker scaling is explicitly permitted on stateless SERVICE_ROLE=api.
    assert (
        main_module._validate_ohos_probe_worker_count(
            api_settings,  # type: ignore[arg-type]
            env={"UVICORN_WORKERS": "4"},
            argv=["uvicorn", "app.main:socket_app", "--workers", "4"],
        )
        == 1
    )

    for role in ("all", "probe_gateway", "background_worker"):
        role_settings = SimpleNamespace(
            service_role=role,
            ohos_probe_enabled=True,
            ohos_probe_bind_port=9527,
        )
        with pytest.raises(RuntimeError, match="UVICORN_WORKERS=2"):
            main_module._validate_ohos_probe_worker_count(
                role_settings,  # type: ignore[arg-type]
                env={"UVICORN_WORKERS": "2"},
                argv=[],
            )


@pytest.mark.asyncio
async def test_ready_endpoint_respects_service_role(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(health_module, "check_postgres", AsyncMock(return_value="ok"))
    monkeypatch.setattr(health_module, "check_redis", AsyncMock(return_value="ok"))
    stopped_listener = SimpleNamespace(is_running=False)
    monkeypatch.setattr(
        probe_server_mod, "get_ohos_probe_server", lambda **_kwargs: stopped_listener
    )

    for role, expected_code in (
        ("api", 200),
        ("background_worker", 200),
        ("probe_gateway", 503),
        ("all", 503),
    ):
        resp = Response()
        settings = SimpleNamespace(
            database_url="postgresql+asyncpg://x",
            redis_url="redis://x",
            ohos_probe_enabled=True,
            service_role=role,
        )
        body = await health_module.ready(settings, resp)  # type: ignore[arg-type]
        assert resp.status_code == expected_code, role
        assert body["status"] == ("ok" if expected_code == 200 else "unavailable")


@pytest.mark.asyncio
async def test_api_restart_keeps_probe_gateway_tcp_session_alive(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """Restarting SERVICE_ROLE=api twice never disconnects a probe on SERVICE_ROLE=probe_gateway."""
    calls: list[str] = []
    _patch_lifespan_externals(monkeypatch, calls)
    monkeypatch.delenv("OHOS_PROBE_TOKEN", raising=False)
    monkeypatch.delenv("OHOS_PROBE_DEVICES", raising=False)
    monkeypatch.delenv("OHOS_PROBE_DEVICE_REGISTRY", raising=False)

    manager = OhosProbeSessionManager(state_path=str(tmp_path / "gw_state.json"))
    gateway_server = OhosProbeTCPServer(
        host="127.0.0.1",
        port=0,
        session_manager=manager,
        tls_config=ProbeTlsConfig(mode="loopback-plain"),
    )
    monkeypatch.setattr(
        "app.adapters.ohos_probe.get_probe_server",
        lambda **_kwargs: gateway_server,
    )
    monkeypatch.setattr(
        "app.adapters.ohos_probe.runtime.install_probe_hooks",
        lambda _srv: None,
    )

    monkeypatch.setenv("SERVICE_ROLE", "probe_gateway")
    monkeypatch.setenv("OHOS_PROBE_ENABLED", "true")
    monkeypatch.setenv("OHOS_PROBE_BIND_HOST", "127.0.0.1")
    monkeypatch.setenv("OHOS_PROBE_BIND_PORT", "0")
    monkeypatch.setenv("OHOS_PROBE_TLS_MODE", "loopback-plain")
    get_settings.cache_clear()

    gw_app = FastAPI()
    try:
        async with main_module._lifespan(gw_app):
            assert gateway_server.is_running
            reader, writer = await asyncio.open_connection("127.0.0.1", gateway_server.bound_port)
            try:
                hb = {
                    "msgType": "HEARTBEAT",
                    "schemaVersion": "1.1",
                    "deviceId": "ha-probe-01",
                    "timestampMs": int(time.time() * 1000),
                }
                writer.write((json.dumps(hb) + "\n").encode("utf-8"))
                await writer.drain()
                async with asyncio.timeout(3.0):
                    while not (
                        (sess := manager.get_session("ha-probe-01")) is not None and sess.connected
                    ):
                        await asyncio.sleep(0.02)

                # Simulate two full API process restarts while probe_gateway stays up.
                monkeypatch.setenv("SERVICE_ROLE", "api")
                get_settings.cache_clear()
                for _ in range(2):
                    api_app = FastAPI()
                    async with main_module._lifespan(api_app):
                        assert "probe_gateway" not in api_app.state.active_components
                        assert gateway_server.is_running
                        assert manager.get_session("ha-probe-01").connected

                # Probe TCP session is still live and accepts another heartbeat seamlessly.
                hb["timestampMs"] = int(time.time() * 1000) + 1000
                writer.write((json.dumps(hb) + "\n").encode("utf-8"))
                await writer.drain()
                await asyncio.sleep(0.05)
                assert gateway_server.is_running
                assert manager.get_session("ha-probe-01").connected
                assert not reader.at_eof()
            finally:
                writer.close()
                await writer.wait_closed()
    finally:
        get_settings.cache_clear()


@pytest.mark.asyncio
async def test_outbox_wakeup_triggers_probe_dispatch_immediately(tmp_path: Path) -> None:
    """trigger_dispatch_wakeup() wakes _dispatch_loop without waiting for the 1s poll timer."""
    tick_times: list[float] = []
    second_tick = asyncio.Event()

    async def _on_tick(_mgr: OhosProbeSessionManager, _timeout: float) -> None:
        tick_times.append(time.monotonic())
        if len(tick_times) >= 2:
            second_tick.set()

    manager = OhosProbeSessionManager(state_path=str(tmp_path / "wakeup_state.json"))
    srv = OhosProbeTCPServer(
        host="127.0.0.1",
        port=0,
        session_manager=manager,
        tls_config=ProbeTlsConfig(mode="loopback-plain"),
    )
    srv._dispatch_poll_interval_s = 10.0  # Long poll fallback to prove wakeup works immediately.
    srv.on_dispatch_tick = _on_tick
    await srv.start()
    try:
        # Wait briefly for initial tick, then wake immediately.
        async with asyncio.timeout(2.0):
            while not tick_times:
                await asyncio.sleep(0.01)
        t_wake = time.monotonic()
        srv.trigger_dispatch_wakeup()
        await asyncio.wait_for(second_tick.wait(), timeout=1.0)
        assert tick_times[1] - t_wake < 0.5
    finally:
        await srv.stop()


@pytest.mark.asyncio
async def test_late_evidence_recheck_celery_durable_and_dev_drain(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sent_tasks: list[tuple[str, dict, str]] = []

    def _fake_send_task(name: str, *, kwargs: dict, queue: str) -> None:
        sent_tasks.append((name, kwargs, queue))

    # 1. Celery mode: durable task dispatch, zero in-process _RECHECK_TASKS created.
    monkeypatch.setenv("TASK_MODE", "celery")
    get_settings.cache_clear()
    monkeypatch.setattr("app.core.celery_app.celery_app.send_task", _fake_send_task)
    try:
        mode = event_service_mod._schedule_late_evidence_recheck(object(), "src-durable-1")
        assert mode == "celery"
        assert sent_tasks == [
            (
                "shadowtrace.recheck_late_evidence",
                {"source_record_id": "src-durable-1"},
                "investigation",
            )
        ]
        assert len(event_service_mod._RECHECK_TASKS) == 0
    finally:
        get_settings.cache_clear()

    # 2. Non-Celery background mode: tracked background task + graceful drain on shutdown.
    monkeypatch.setenv("TASK_MODE", "background")
    get_settings.cache_clear()
    completed: list[str] = []

    async def _slow_recheck(_factory, source_record_id: str) -> dict[str, int]:
        await asyncio.sleep(0.05)
        completed.append(source_record_id)
        return {"planned": 1}

    monkeypatch.setattr("app.services.readonly_review.recheck_source_record", _slow_recheck)
    try:
        mode = event_service_mod._schedule_late_evidence_recheck(object(), "src-dev-1")
        assert mode == "background"
        assert len(event_service_mod._RECHECK_TASKS) == 1
        drained = await event_service_mod.drain_late_evidence_rechecks(timeout_s=2.0)
        assert drained == 1
        assert completed == ["src-dev-1"]
        assert len(event_service_mod._RECHECK_TASKS) == 0
    finally:
        get_settings.cache_clear()


def test_docker_compose_ha_separation_contract() -> None:
    ha_path = REPO_ROOT / "infra" / "docker-compose.ha.yml"
    parsed = yaml.safe_load(ha_path.read_text(encoding="utf-8"))
    services = parsed["services"]

    assert services["api"]["environment"]["SERVICE_ROLE"] == "api"
    assert services["probe-gateway"]["environment"]["SERVICE_ROLE"] == "probe_gateway"
    assert services["probe-gateway"]["environment"]["UVICORN_WORKERS"] == "1"
    assert services["background-worker"]["environment"]["SERVICE_ROLE"] == "background_worker"
    assert services["background-worker"]["environment"]["UVICORN_WORKERS"] == "1"
    # API must NOT publish probe TCP :9527; only probe-gateway owns :9527.
    assert "ports" not in services["api"]
    assert any(":9527" in str(p) for p in services["probe-gateway"]["ports"])
    # Frontend proxies to `backend` network alias on `api`.
    assert "backend" in services["api"]["networks"]["proxy"]["aliases"]
