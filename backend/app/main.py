"""ShadowTrace FastAPI application entrypoint with SERVICE_ROLE decoupling."""

import asyncio
import logging
import os
import sys
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Side-effect import only — do not bind the name ``app`` (clashes with FastAPI instance).
from app import (
    bootstrap as _bootstrap,  # noqa: F401  # ISSUE-223: redacting logging before app imports
)
from app.api.v1 import api_router, health
from app.api.v1.errors import register_exception_handlers
from app.api.v1.health import shutdown_health_clients
from app.core.config import ServiceRole, Settings, get_settings
from app.core.container import get_runtime_container
from app.core.logging_setup import configure_logging
from app.core.redis_client import RedisClient
from app.core.socketio_manager import SocketIOManager
from app.core.telemetry import setup_telemetry
from app.db.session import dispose_session_provider, get_session_provider
from app.orchestration.orchestration_config import assert_orchestration_mode

logger = logging.getLogger(__name__)

APPROVAL_SCAN_INTERVAL_SECONDS = 60

# ---------------------------------------------------------------------------
# Lazy infrastructure singletons (connections established on first use)
# ---------------------------------------------------------------------------

_redis = RedisClient()
_socketio_manager = SocketIOManager(_redis)


@dataclass(frozen=True)
class RoleRuntimePlan:
    """Explicit component activation matrix for each ``SERVICE_ROLE``."""

    role: ServiceRole
    enable_socketio: bool
    enable_probe_gateway: bool
    enable_outbox_wakeup_bus: bool
    enable_correlation_worker: bool
    enable_approval_timeout_scan: bool
    enable_readonly_review_loop: bool
    enable_telemetry_board_loop: bool
    enable_opensearch_init: bool
    enable_retrieval_warmup: bool
    single_worker_required: bool


def build_role_runtime_plan(settings: Any) -> RoleRuntimePlan:
    """Resolve which lifespan subsystems run for ``settings.service_role``."""
    raw_role = str(getattr(settings, "service_role", "all") or "all").strip().lower()
    if raw_role not in {"all", "api", "probe_gateway", "background_worker"}:
        raise RuntimeError(f"Unsupported SERVICE_ROLE={raw_role!r}")
    role: ServiceRole = raw_role  # type: ignore[assignment]
    probe_enabled = bool(getattr(settings, "ohos_probe_enabled", True))
    telemetry_inline = bool(getattr(settings, "telemetry_inline_maintenance_enabled", True))
    opensearch_enabled = bool(getattr(settings, "opensearch_enabled", False))

    if role == "api":
        return RoleRuntimePlan(
            role="api",
            enable_socketio=True,
            enable_probe_gateway=False,
            enable_outbox_wakeup_bus=False,
            enable_correlation_worker=False,
            enable_approval_timeout_scan=False,
            enable_readonly_review_loop=False,
            enable_telemetry_board_loop=False,
            enable_opensearch_init=opensearch_enabled,
            enable_retrieval_warmup=True,
            single_worker_required=False,
        )
    if role == "probe_gateway":
        return RoleRuntimePlan(
            role="probe_gateway",
            enable_socketio=False,
            enable_probe_gateway=probe_enabled,
            enable_outbox_wakeup_bus=probe_enabled,
            enable_correlation_worker=False,
            enable_approval_timeout_scan=False,
            enable_readonly_review_loop=False,
            enable_telemetry_board_loop=False,
            enable_opensearch_init=False,
            enable_retrieval_warmup=False,
            single_worker_required=True,
        )
    if role == "background_worker":
        return RoleRuntimePlan(
            role="background_worker",
            enable_socketio=False,
            enable_probe_gateway=False,
            enable_outbox_wakeup_bus=False,
            enable_correlation_worker=True,
            enable_approval_timeout_scan=True,
            enable_readonly_review_loop=True,
            enable_telemetry_board_loop=telemetry_inline,
            enable_opensearch_init=False,
            enable_retrieval_warmup=True,
            single_worker_required=True,
        )
    return RoleRuntimePlan(
        role="all",
        enable_socketio=True,
        enable_probe_gateway=probe_enabled,
        enable_outbox_wakeup_bus=probe_enabled,
        enable_correlation_worker=True,
        enable_approval_timeout_scan=True,
        enable_readonly_review_loop=True,
        enable_telemetry_board_loop=telemetry_inline,
        enable_opensearch_init=opensearch_enabled,
        enable_retrieval_warmup=True,
        single_worker_required=probe_enabled,
    )


def _parse_positive_worker_count(raw: str, source: str) -> int:
    try:
        count = int(raw.strip())
    except ValueError as exc:
        raise RuntimeError(
            f"Invalid worker count in {source}={raw!r}: must be a positive integer"
        ) from exc
    if count < 1:
        raise RuntimeError(
            f"Invalid worker count in {source}={raw!r}: must be >= 1"
        )
    return count


def _detect_configured_workers(
    env: Mapping[str, str] | None = None,
    argv: Sequence[str] | None = None,
) -> list[tuple[str, int]]:
    """Inspect environment variables and CLI arguments for explicit worker counts."""
    environ = os.environ if env is None else env
    args = sys.argv if argv is None else argv
    detected: list[tuple[str, int]] = []

    for var_name in ("UVICORN_WORKERS", "WEB_CONCURRENCY"):
        raw = (environ.get(var_name) or "").strip()
        if raw:
            detected.append((var_name, _parse_positive_worker_count(raw, var_name)))

    idx = 0
    while idx < len(args):
        token = args[idx]
        if token in {"--workers", "-w"} and idx + 1 < len(args):
            detected.append((f"argv:{token}", _parse_positive_worker_count(args[idx + 1], token)))
            idx += 2
            continue
        if token.startswith("--workers="):
            value = token.split("=", 1)[1]
            detected.append(("argv:--workers", _parse_positive_worker_count(value, "--workers")))
        elif token.startswith("-w="):
            value = token.split("=", 1)[1]
            detected.append(("argv:-w", _parse_positive_worker_count(value, "-w")))
        idx += 1

    return detected


def _validate_ohos_probe_worker_count(
    settings: Settings,
    *,
    env: Mapping[str, str] | None = None,
    argv: Sequence[str] | None = None,
) -> int:
    """Enforce single-worker startup for single-active roles (``all``+probe, gateway, worker)."""
    plan = build_role_runtime_plan(settings)
    if not plan.single_worker_required:
        return 1
    detected = _detect_configured_workers(env=env, argv=argv)
    violations = [(source, count) for source, count in detected if count > 1]
    if violations:
        summary = ", ".join(f"{source}={count}" for source, count in violations)
        if plan.role == "background_worker":
            reason = (
                "SERVICE_ROLE=background_worker runs single-active CorrelationWorker "
                "and maintenance loops"
            )
        else:
            reason = (
                f"OHOS_PROBE_ENABLED=true (SERVICE_ROLE={plan.role}) requires a single "
                f"Uvicorn worker because the embedded TCP/TLS probe listener on "
                f":{settings.ohos_probe_bind_port} cannot share port or in-memory device "
                f"sessions across workers"
            )
        message = (
            f"{reason}, but detected multi-worker configuration: {summary}. "
            f"Set UVICORN_WORKERS=1 (and unset WEB_CONCURRENCY > 1) or run stateless "
            f"HTTP replicas with SERVICE_ROLE=api."
        )
        logger.error(message)
        raise RuntimeError(message)
    return 1


# ---------------------------------------------------------------------------
# Application factory + lifespan
# ---------------------------------------------------------------------------


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    # Uvicorn installs dedicated handlers after ``app.main`` import; refresh once
    # serving starts so access/error logs also pass through RedactingFormatter.
    configure_logging(force=True)

    # Fail-closed (ISSUE-093 §5): validate runtime settings BEFORE serving any
    # traffic. Settings construction raises ConfigurationError if app_env is
    # production and any mock/simulation mode is active.
    settings = get_settings()
    assert_orchestration_mode(settings)
    plan = build_role_runtime_plan(settings)
    _validate_ohos_probe_worker_count(settings)

    if settings.is_production():
        from app.adapters.ohos_probe.server import load_device_registry
        from app.core.probe_access import probe_access_policy

        access_policy = probe_access_policy()
        if access_policy is None or not settings.trusted_auth_proxy_enabled:
            raise RuntimeError("生产探针中控需要设备授权清单与可信身份代理")
        if plan.enable_probe_gateway:
            registry_path = os.environ.get("OHOS_PROBE_DEVICE_REGISTRY", "")
            if (
                settings.ohos_probe_tls_mode not in {"tls", "mtls"}
                or not os.environ.get("OHOS_PROBE_TOKEN")
                or os.environ.get("OHOS_PROBE_DEVICES")
                or not registry_path
                or not Path(registry_path).is_file()
                or set(load_device_registry()) != access_policy.devices
            ):
                raise RuntimeError("生产探针接入需要 TLS、设备凭据文件与一致的授权设备清单")

    active_components: set[str] = set()
    stopped_components: set[str] = set()
    application.state.runtime_plan = plan
    application.state.active_components = active_components
    application.state.stopped_components = stopped_components

    probe_server = None
    outbox_wakeup_task: asyncio.Task[None] | None = None
    if plan.enable_probe_gateway:
        from app.adapters.ohos_probe import get_probe_server
        from app.adapters.ohos_probe.runtime import install_probe_hooks
        from app.adapters.ohos_probe.server import ProbeTlsConfig

        probe_server = get_probe_server(
            bind_host=settings.ohos_probe_bind_host,
            bind_port=settings.ohos_probe_bind_port,
            tls_config=ProbeTlsConfig(
                mode=settings.ohos_probe_tls_mode,
                certificate=settings.ohos_probe_tls_cert,
                private_key=settings.ohos_probe_tls_key,
                client_ca=settings.ohos_probe_tls_client_ca,
            ),
        )
        install_probe_hooks(probe_server)
        try:
            await probe_server.start()
            if settings.is_production() and not probe_server.is_running:
                raise RuntimeError("生产探针 TLS 监听无法启动")
            if probe_server.is_running:
                active_components.add("probe_gateway")
        except OSError as exc:
            if settings.is_production():
                raise
            probe_server.bind_error = str(exc)
            logger.error(
                "OhosProbeServer failed to bind %s:%s: %s",
                settings.ohos_probe_bind_host,
                settings.ohos_probe_bind_port,
                exc,
            )

        if plan.enable_outbox_wakeup_bus and probe_server is not None:
            from app.adapters.ohos_probe.gateway_bus import run_outbox_wakeup_subscriber

            target_server = probe_server
            outbox_wakeup_task = asyncio.create_task(
                run_outbox_wakeup_subscriber(
                    settings.redis_url,
                    lambda _msg: target_server.trigger_dispatch_wakeup(),
                )
            )
            active_components.add("probe_outbox_wakeup")

    if plan.enable_socketio:
        await _socketio_manager.start()
        active_components.add("socketio")

    scan_task: asyncio.Task[None] | None = None
    if plan.enable_approval_timeout_scan:
        async def _approval_timeout_scan_loop() -> None:
            while True:
                await asyncio.sleep(APPROVAL_SCAN_INTERVAL_SECONDS)
                try:
                    from app.api.v1.deps import get_approval_engine

                    engine = await get_approval_engine()
                    await engine.scan_timeouts()
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("approval timeout scan failed")

        scan_task = asyncio.create_task(_approval_timeout_scan_loop())
        active_components.add("approval_timeout_scan")

    readonly_task: asyncio.Task[None] | None = None
    if plan.enable_readonly_review_loop:
        async def _readonly_review_loop() -> None:
            from app.db.session import get_session_factory
            from app.services.readonly_review import consume_readonly_reviews_detached

            while True:
                await asyncio.sleep(15)
                try:
                    await consume_readonly_reviews_detached(get_session_factory())
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("readonly review consume failed")

        readonly_task = asyncio.create_task(_readonly_review_loop())
        active_components.add("readonly_review_loop")

    telemetry_task: asyncio.Task[None] | None = None
    if plan.enable_telemetry_board_loop:
        async def _telemetry_board_loop() -> None:
            from app.db.session import get_session_factory
            from app.services.telemetry_board import run_telemetry_maintenance_once

            while True:
                await asyncio.sleep(2)
                try:
                    factory = get_session_factory()
                    async with factory() as session, session.begin():
                        await run_telemetry_maintenance_once(
                            session, backfill_limit=1000, dirty_limit=32
                        )
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("telemetry board maintenance failed")

        telemetry_task = asyncio.create_task(_telemetry_board_loop())
        active_components.add("telemetry_board_loop")

    if plan.enable_opensearch_init:
        try:
            from app.api.v1.deps import _get_opensearch_client

            opensearch = _get_opensearch_client()
            await opensearch.initialize_indices()
            active_components.add("opensearch")
        except Exception:
            logger.warning("OpenSearch index initialization failed", exc_info=True)

    if plan.enable_retrieval_warmup:
        try:
            from app.rag.resources import warmup_retrieval_resources

            warmup_retrieval_resources()
            active_components.add("retrieval_warmup")
        except Exception:
            logger.warning("Retrieval resource warmup failed", exc_info=True)

    correlation = None
    if plan.enable_correlation_worker:
        from app.services.correlation_worker import CorrelationWorker

        correlation = CorrelationWorker(settings.database_url)
        correlation.start()
        active_components.add("correlation_worker")

    try:
        yield
    finally:
        try:
            from app.services.event_service import drain_late_evidence_rechecks

            await drain_late_evidence_rechecks(timeout_s=5.0)
        except Exception:
            logger.warning("Failed draining dev late-evidence recheck tasks", exc_info=True)

        if correlation is not None:
            await correlation.stop()
            stopped_components.add("correlation_worker")

        if outbox_wakeup_task is not None:
            outbox_wakeup_task.cancel()
            with suppress(asyncio.CancelledError):
                await outbox_wakeup_task
            stopped_components.add("probe_outbox_wakeup")

        if probe_server is not None:
            await probe_server.stop()
            stopped_components.add("probe_gateway")

        for name, task in (
            ("approval_timeout_scan", scan_task),
            ("readonly_review_loop", readonly_task),
            ("telemetry_board_loop", telemetry_task),
        ):
            if task is not None:
                task.cancel()
                with suppress(asyncio.CancelledError):
                    await task
                stopped_components.add(name)

        if plan.enable_socketio:
            await _socketio_manager.stop()
            stopped_components.add("socketio")

        await shutdown_health_clients()
        await get_runtime_container().aclose_all()
        await dispose_session_provider()
        if plan.enable_retrieval_warmup:
            try:
                from app.core.embedding.factory import close_embedding_client
                from app.playbook.resources import reset_playbook_resources_cache
                from app.rag.resources import reset_loaded_retrieval_resources

                await close_embedding_client()
                reset_loaded_retrieval_resources()
                reset_playbook_resources_cache()
            except Exception:
                logger.warning("Retrieval resource shutdown failed", exc_info=True)
        try:
            from app.api.v1.deps import shutdown_neo4j_client

            await shutdown_neo4j_client()
        except Exception:
            logger.warning("Neo4j client shutdown failed", exc_info=True)


def _create_health_only_app(title: str) -> FastAPI:
    """Lightweight internal health ASGI app for ``probe_gateway`` / ``background_worker``."""
    service_app = FastAPI(
        title=title,
        version="0.1.0",
        lifespan=_lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    probe_router = APIRouter()
    probe_router.add_api_route("/live", health.live, methods=["GET"])
    probe_router.add_api_route("/ready", health.ready, methods=["GET"])
    probe_router.add_api_route("/health", health.ready, methods=["GET"])
    service_app.include_router(probe_router, prefix="/api/v1")
    return service_app


_is_production = get_settings().is_production()
app = FastAPI(
    title="ShadowTrace",
    version="0.1.0",
    lifespan=_lifespan,
    docs_url=None if _is_production else "/docs",
    redoc_url=None if _is_production else "/redoc",
    openapi_url=None if _is_production else "/openapi.json",
)
register_exception_handlers(app)

# Compose / local dev serves the Vite frontend on a different origin than the API.
# Use Settings.is_production() (ISSUE-217) so padded APP_ENV cannot widen CORS.
if not get_settings().is_production():
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=["X-Evidence-SHA256", "X-Evidence-Download-Id"],
    )

app.include_router(api_router, prefix="/api/v1")

setup_telemetry(app=app, engine=get_session_provider().engine())

# ---------------------------------------------------------------------------
# Socket.IO wrapper — uvicorn / Docker must target ``socket_app``, not ``app``.
# ``app`` is kept as the inner FastAPI instance so that ``app.openapi()``,
# TestClient, and scripts that import ``from app.main import app`` continue to
# work unchanged.
# ---------------------------------------------------------------------------

socket_app = _socketio_manager.mount(app)

# Lightweight internal ASGI apps for decoupled ``probe_gateway`` / ``background_worker`` containers.
gateway_app = _create_health_only_app("ShadowTrace Probe Gateway")
worker_app = _create_health_only_app("ShadowTrace Background Worker")
