"""ShadowTrace FastAPI application entrypoint."""

import asyncio
import logging
import os
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

# Side-effect import only — do not bind the name ``app`` (clashes with FastAPI instance).
from app import (
    bootstrap as _bootstrap,  # noqa: F401  # ISSUE-223: redacting logging before app imports
)
from app.api.v1 import api_router
from app.api.v1.errors import register_exception_handlers
from app.api.v1.health import shutdown_health_clients
from app.core.config import get_settings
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
    if settings.is_production():
        from app.adapters.ohos_probe.server import load_device_registry
        from app.core.probe_access import probe_access_policy

        access_policy = probe_access_policy()
        if access_policy is None or not settings.trusted_auth_proxy_enabled:
            raise RuntimeError("生产探针中控需要设备授权清单与可信身份代理")
        if settings.ohos_probe_enabled:
            registry_path = os.environ.get("OHOS_PROBE_DEVICE_REGISTRY", "")
            if (settings.ohos_probe_tls_mode not in {"tls", "mtls"}
                    or not os.environ.get("OHOS_PROBE_TOKEN")
                    or os.environ.get("OHOS_PROBE_DEVICES")
                    or not registry_path or not Path(registry_path).is_file()
                    or set(load_device_registry()) != access_policy.devices):
                raise RuntimeError("生产探针接入需要 TLS、设备凭据文件与一致的授权设备清单")

    probe_server = None
    if settings.ohos_probe_enabled:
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

    # Start the Redis→Socket.IO bridge background task.
    await _socketio_manager.start()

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

    async def _readonly_review_loop() -> None:
        from app.db.session import get_session_factory
        from app.services.readonly_review import consume_readonly_reviews

        while True:
            await asyncio.sleep(15)
            try:
                factory = get_session_factory()
                async with factory() as session:
                    async with session.begin():
                        await consume_readonly_reviews(session)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("readonly review consume failed")

    readonly_task = asyncio.create_task(_readonly_review_loop())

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

    telemetry_task = (
        asyncio.create_task(_telemetry_board_loop())
        if settings.telemetry_inline_maintenance_enabled
        else None
    )

    if settings.opensearch_enabled:
        try:
            from app.api.v1.deps import _get_opensearch_client

            opensearch = _get_opensearch_client()
            await opensearch.initialize_indices()
        except Exception:
            logger.warning("OpenSearch index initialization failed", exc_info=True)

    try:
        from app.rag.resources import warmup_retrieval_resources

        warmup_retrieval_resources()
    except Exception:
        logger.warning("Retrieval resource warmup failed", exc_info=True)

    from app.services.correlation_worker import CorrelationWorker

    correlation = CorrelationWorker(settings.database_url)
    correlation.start()
    try:
        yield
    finally:
        await correlation.stop()
        if probe_server is not None:
            await probe_server.stop()
        scan_task.cancel()
        readonly_task.cancel()
        if telemetry_task is not None:
            telemetry_task.cancel()
        with suppress(asyncio.CancelledError):
            await scan_task
        with suppress(asyncio.CancelledError):
            await readonly_task
        if telemetry_task is not None:
            with suppress(asyncio.CancelledError):
                await telemetry_task
        await _socketio_manager.stop()
        await shutdown_health_clients()
        await dispose_session_provider()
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


app = FastAPI(title="ShadowTrace", version="0.1.0", lifespan=_lifespan,
              **({"docs_url": None, "redoc_url": None, "openapi_url": None}
                 if get_settings().is_production() else {}))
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
