"""Explicit runtime dependency container replacing module-level globals.

Separates dependencies into two clear lifecycles:

1. **Process-scoped resources** (``ProcessScope``): stateless or connection-pool-safe
   services that survive across event loops (e.g. SessionProvider-backed read services,
   OpenSearch/Neo4j clients, adapter registries).
2. **Event-loop-scoped resources** (``LoopScope``): ``redis.asyncio`` clients and every
   service/agent/checkpointer/lease holding a loop-bound async client. Stored per
   ``asyncio.AbstractEventLoop`` via ``WeakKeyDictionary`` so consecutive
   ``asyncio.run(...)`` calls in Celery workers automatically receive fresh loop-bound
   resources and never hit ``Event loop is closed``.

Exiting ``async with container.loop_scope():`` deterministically closes all tracked
closeables (such as ``RedisClient``) and drops the entire loop scope without manually
enumerating individual service names.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any, TypeVar
from weakref import WeakKeyDictionary

from app.core.config import get_settings
from app.core.redis_client import RedisClient

logger = logging.getLogger(__name__)

T = TypeVar("T")


async def _close_resource(resource: Any) -> None:
    aclose = getattr(resource, "aclose", None)
    if callable(aclose):
        try:
            await aclose()
        except Exception:
            logger.debug(
                "RuntimeContainer failed closing %s",
                type(resource).__name__,
                exc_info=True,
            )


class ProcessScope:
    """Process-wide container for stateless or pool-safe services."""

    def __init__(self) -> None:
        self._services: dict[str, Any] = {}
        self._closeables: list[Any] = []

    def get_or_create(
        self,
        key: str,
        factory: Callable[[], T],
        *,
        track_closeable: bool = False,
    ) -> T:
        if key not in self._services:
            instance = factory()
            self._services[key] = instance
            if track_closeable and instance is not None:
                self._closeables.append(instance)
        return self._services[key]  # type: ignore[no-any-return]

    async def aget_or_create(
        self,
        key: str,
        factory: Callable[[], Awaitable[T]],
        *,
        track_closeable: bool = False,
    ) -> T:
        if key not in self._services:
            instance = await factory()
            self._services[key] = instance
            if track_closeable and instance is not None:
                self._closeables.append(instance)
        return self._services[key]  # type: ignore[no-any-return]

    def invalidate(self, *keys: str) -> None:
        for key in keys:
            self._services.pop(key, None)

    def clear_sync(self) -> list[Any]:
        closeables = list(self._closeables)
        self._closeables.clear()
        self._services.clear()
        return closeables

    async def aclose(self) -> None:
        closeables = self.clear_sync()
        for resource in reversed(closeables):
            await _close_resource(resource)

    @property
    def keys(self) -> frozenset[str]:
        return frozenset(self._services.keys())


class LoopScope:
    """Resources bound to a single ``asyncio.AbstractEventLoop``."""

    def __init__(self, loop: asyncio.AbstractEventLoop | None = None) -> None:
        self.loop = loop
        self._services: dict[str, Any] = {}
        self._closeables: list[Any] = []
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def get_or_create(
        self,
        key: str,
        factory: Callable[[], T],
        *,
        track_closeable: bool = False,
    ) -> T:
        if key not in self._services:
            instance = factory()
            self._services[key] = instance
            if track_closeable and instance is not None:
                self._closeables.append(instance)
        return self._services[key]  # type: ignore[no-any-return]

    async def aget_or_create(
        self,
        key: str,
        factory: Callable[[], Awaitable[T]],
        *,
        track_closeable: bool = False,
    ) -> T:
        if key not in self._services:
            instance = await factory()
            self._services[key] = instance
            if track_closeable and instance is not None:
                self._closeables.append(instance)
        return self._services[key]  # type: ignore[no-any-return]

    def invalidate(self, *keys: str) -> None:
        for key in keys:
            self._services.pop(key, None)

    def clear_sync(self) -> list[Any]:
        closeables = list(self._closeables)
        self._closeables.clear()
        self._services.clear()
        self._closed = True
        return closeables

    async def aclose(self) -> None:
        closeables = self.clear_sync()
        for resource in reversed(closeables):
            await _close_resource(resource)

    @property
    def keys(self) -> frozenset[str]:
        return frozenset(self._services.keys())


class RuntimeContainer:
    """Explicit lifecycle container for process-level and loop-bound dependencies."""

    def __init__(self) -> None:
        self._process = ProcessScope()
        self._loops: WeakKeyDictionary[asyncio.AbstractEventLoop, LoopScope] = (
            WeakKeyDictionary()
        )
        # Fallback scope for synchronous callers outside a running event loop.
        self._sync_scope: LoopScope | None = None

    @staticmethod
    def _running_loop() -> asyncio.AbstractEventLoop | None:
        try:
            return asyncio.get_running_loop()
        except RuntimeError:
            return None

    def current_loop_scope(self) -> LoopScope:
        """Return the ``LoopScope`` bound to the current running loop (or sync fallback)."""
        loop = self._running_loop()
        if loop is None:
            if self._sync_scope is None or self._sync_scope.closed:
                self._sync_scope = LoopScope(loop=None)
            return self._sync_scope
        scope = self._loops.get(loop)
        if scope is None or scope.closed:
            scope = LoopScope(loop=loop)
            self._loops[loop] = scope
        return scope

    @property
    def process_scope(self) -> ProcessScope:
        return self._process

    def get_process_service(
        self,
        key: str,
        factory: Callable[[], T],
        *,
        track_closeable: bool = False,
    ) -> T:
        return self._process.get_or_create(key, factory, track_closeable=track_closeable)

    async def aget_process_service(
        self,
        key: str,
        factory: Callable[[], Awaitable[T]],
        *,
        track_closeable: bool = False,
    ) -> T:
        return await self._process.aget_or_create(key, factory, track_closeable=track_closeable)

    def get_loop_service(
        self,
        key: str,
        factory: Callable[[], T],
        *,
        track_closeable: bool = False,
    ) -> T:
        return self.current_loop_scope().get_or_create(
            key, factory, track_closeable=track_closeable
        )

    async def aget_loop_service(
        self,
        key: str,
        factory: Callable[[], Awaitable[T]],
        *,
        track_closeable: bool = False,
    ) -> T:
        return await self.current_loop_scope().aget_or_create(
            key, factory, track_closeable=track_closeable
        )

    def invalidate_loop_services(self, *keys: str) -> None:
        loop = self._running_loop()
        if loop is not None:
            scope = self._loops.get(loop)
            if scope is not None:
                scope.invalidate(*keys)
        if self._sync_scope is not None:
            self._sync_scope.invalidate(*keys)

    def invalidate_process_services(self, *keys: str) -> None:
        self._process.invalidate(*keys)

    # ------------------------------------------------------------------ #
    # High-level convenience accessors (used directly or via deps proxy)
    # ------------------------------------------------------------------ #

    def get_context_compressor(self) -> Any:
        from app.core.context_compressor import ContextCompressor

        return self.get_process_service("context_compressor", ContextCompressor)

    def get_redis(self) -> RedisClient:
        return self.get_loop_service(
            "redis_client",
            lambda: RedisClient(url=get_settings().redis_url),
            track_closeable=True,
        )

    def get_event_lease(self) -> Any:
        def _build() -> Any:
            from app.orchestration.lease import EventLease

            return EventLease(self.get_redis())

        return self.get_loop_service("event_lease", _build)

    async def get_checkpointer(self) -> Any:
        async def _build() -> Any:
            from app.orchestration.checkpointer import build_checkpointer

            return await build_checkpointer(self.get_redis())

        return await self.aget_loop_service("checkpointer", _build)

    async def get_approval_engine(self) -> Any:
        from app.api.v1 import deps

        return await deps.get_approval_engine()

    # ------------------------------------------------------------------ #
    # Explicit lifecycle / cleanup
    # ------------------------------------------------------------------ #

    async def aclose_current_loop(self) -> None:
        """Close and evict the active event loop's entire ``LoopScope``."""
        loop = self._running_loop()
        if loop is not None:
            scope = self._loops.pop(loop, None)
            if scope is not None:
                await scope.aclose()
        if self._sync_scope is not None:
            sync_scope = self._sync_scope
            self._sync_scope = None
            await sync_scope.aclose()

    @asynccontextmanager
    async def loop_scope(self) -> AsyncIterator[LoopScope]:
        """Context manager binding loop resources and disposing them on exit."""
        scope = self.current_loop_scope()
        try:
            yield scope
        finally:
            await self.aclose_current_loop()

    def reset_loop_resources(self) -> None:
        """Drop all loop-bound scopes and close closeables safely.

        Replaces manual enumeration of 30+ ``global _xxx`` variables: every
        loop-bound service lives inside a ``LoopScope`` and is evicted together.
        """
        closeables: list[Any] = []
        for loop in list(self._loops.keys()):
            scope = self._loops.pop(loop, None)
            if scope is not None:
                closeables.extend(scope.clear_sync())
        if self._sync_scope is not None:
            closeables.extend(self._sync_scope.clear_sync())
            self._sync_scope = None

        if not closeables:
            return
        if self._running_loop() is not None:
            # Inside a running event loop (e.g. synchronous reset_deps() from async test):
            # cannot nest asyncio.run(); references are already dropped cleanly.
            return

        async def _close_all() -> None:
            for resource in reversed(closeables):
                await _close_resource(resource)

        try:
            asyncio.run(_close_all())
        except Exception:
            logger.debug("RuntimeContainer sync loop resource close failed", exc_info=True)

    async def aclose_all(self) -> None:
        """Async full shutdown of both loop-bound and process-level resources."""
        scopes: list[LoopScope] = []
        for loop in list(self._loops.keys()):
            scope = self._loops.pop(loop, None)
            if scope is not None:
                scopes.append(scope)
        if self._sync_scope is not None:
            scopes.append(self._sync_scope)
            self._sync_scope = None
        for scope in scopes:
            await scope.aclose()
        await self._process.aclose()

    def reset_all(self) -> None:
        """Synchronous full reset for tests (clears both loop and process scopes)."""
        self.reset_loop_resources()
        self._process.clear_sync()


_DEFAULT_CONTAINER = RuntimeContainer()


def get_runtime_container() -> RuntimeContainer:
    """Return the process's ``RuntimeContainer`` instance."""
    return _DEFAULT_CONTAINER


@asynccontextmanager
async def runtime_loop_scope() -> AsyncIterator[LoopScope]:
    """Convenience async context manager for Celery tasks and isolated runs."""
    async with _DEFAULT_CONTAINER.loop_scope() as scope:
        yield scope


__all__ = [
    "LoopScope",
    "ProcessScope",
    "RuntimeContainer",
    "get_runtime_container",
    "runtime_loop_scope",
]
