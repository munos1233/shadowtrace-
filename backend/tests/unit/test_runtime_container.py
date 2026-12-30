"""Unit & real-Redis tests for RuntimeContainer loop isolation and automatic cleanup."""

from __future__ import annotations

import ast
import asyncio
import os
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest

from app.api.v1 import deps
from app.core.config import get_settings
from app.core.container import RuntimeContainer, get_runtime_container, runtime_loop_scope
from app.orchestration.checkpointer import RedisCheckpointer, build_checkpointer

BACKEND_ROOT = Path(__file__).resolve().parents[2]


def test_deps_module_has_no_module_level_global_singletons() -> None:
    """Guard against re-introducing manual `global _xxx` singletons in deps.py."""
    source = (BACKEND_ROOT / "app" / "api" / "v1" / "deps.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    globals_found = [
        node.names for node in ast.walk(tree) if isinstance(node, ast.Global)
    ]
    assert globals_found == [], f"deps.py must not use module globals: {globals_found}"


def test_runtime_container_isolates_loops_and_cleans_arbitrary_services() -> None:
    """Consecutive asyncio.run() calls get fresh loop scopes and auto-close without enumeration."""
    container = RuntimeContainer()
    closed_events: list[str] = []
    seen_redis_ids: list[int] = []
    seen_widget_ids: list[int] = []
    seen_process_ids: list[int] = []

    class _TrackedLoopWidget:
        def __init__(self, tag: str) -> None:
            self.tag = tag

        async def aclose(self) -> None:
            closed_events.append(self.tag)

    async def _run_once(run_idx: int) -> None:
        async with container.loop_scope() as scope:
            redis_a = container.get_redis()
            redis_b = container.get_redis()
            assert redis_a is redis_b
            seen_redis_ids.append(id(redis_a))

            # Dynamically register a brand-new loop-scoped service without touching any reset list.
            widget = container.get_loop_service(
                "brand_new_unlisted_service",
                lambda: _TrackedLoopWidget(f"run-{run_idx}"),
                track_closeable=True,
            )
            assert "brand_new_unlisted_service" in scope.keys
            seen_widget_ids.append(id(widget))

            # Process-scoped stateless service persists across event loops.
            proc_obj = container.get_process_service("stateless_helper", object)
            seen_process_ids.append(id(proc_obj))

    for i in range(3):
        asyncio.run(_run_once(i))

    # Every loop got a fresh RedisClient and unlisted loop service, closed deterministically.
    assert len(set(seen_redis_ids)) == 3
    assert len(set(seen_widget_ids)) == 3
    assert closed_events == ["run-0", "run-1", "run-2"]
    # Process-scoped object remained shared across all 3 event loops.
    assert len(set(seen_process_ids)) == 1


def test_consecutive_asyncio_run_via_deps_without_manual_reset() -> None:
    """Even without calling reset_loop_bound_redis_resources, new loops never reuse closed ones."""
    deps.reset_deps()
    redis_ids: list[int] = []
    lease_ids: list[int] = []
    approval_ids: list[int] = []
    checkpointer_ids: list[int] = []

    async def _exercise() -> None:
        async with runtime_loop_scope():
            redis = deps._get_redis()
            lease = deps.get_event_lease()
            approval = await deps.get_approval_engine()
            checkpointer = await build_checkpointer(redis)
            assert lease._redis_client is redis
            assert deps._get_context_store()._redis is redis
            redis_ids.append(id(redis))
            lease_ids.append(id(lease))
            approval_ids.append(id(approval))
            checkpointer_ids.append(id(checkpointer))

    try:
        for _ in range(3):
            asyncio.run(_exercise())
    finally:
        deps.reset_deps()

    assert len(set(redis_ids)) == 3
    assert len(set(lease_ids)) == 3
    assert len(set(approval_ids)) == 3
    assert len(set(checkpointer_ids)) == 3


def test_consecutive_asyncio_run_without_explicit_context_manager_auto_rebinds() -> None:
    """Even if a caller forgets loop_scope(), WeakKeyDictionary binds a fresh scope per loop."""
    container = RuntimeContainer()
    captured: list[tuple[int, int]] = []

    async def _exercise() -> None:
        loop = asyncio.get_running_loop()
        redis = container.get_redis()
        lease = container.get_event_lease()
        assert lease._redis_client is redis
        captured.append((id(loop), id(redis)))

    try:
        for _ in range(3):
            asyncio.run(_exercise())
    finally:
        container.reset_all()

    assert len({redis_id for _, redis_id in captured}) == 3


def test_reset_loop_bound_redis_resources_clears_all_dynamic_services() -> None:
    """Legacy reset_loop_bound_redis_resources() evicts any dynamically registered loop service."""
    deps.reset_deps()
    container = get_runtime_container()
    sentinel = object()
    assert container.get_loop_service("unregistered_dynamic_dep", lambda: sentinel) is sentinel
    deps.reset_loop_bound_redis_resources()
    replacement = object()
    assert (
        container.get_loop_service("unregistered_dynamic_dep", lambda: replacement)
        is replacement
    )
    deps.reset_deps()


def test_consecutive_asyncio_run_real_redis_checkpointer_and_lease(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Real Redis regression: 3 consecutive asyncio.run() tasks use RedisCheckpointer & EventLease
    with zero 'Event loop is closed' and zero memory_fallback degradation."""
    redis_url = (os.environ.get("BATCH2_REDIS_URL") or "").strip()
    if not redis_url:
        pytest.skip("set BATCH2_REDIS_URL to run real Redis loop-isolation regression")

    monkeypatch.setenv("REDIS_URL", redis_url)
    get_settings.cache_clear()
    deps.reset_deps()

    # 同一 Redis 可反复跑本测试，不复用上次运行已经推进过代次的线程。
    run_id = uuid4().hex

    async def _run_task(iteration: int) -> dict[str, Any]:
        async with runtime_loop_scope():
            redis = deps._get_redis()
            assert await redis.ping() is True

            # 1. Real Redis Lua EventLease acquire + release
            lease = deps.get_event_lease()
            event_id = f"evt-container-loop-{run_id}-{iteration}"
            owner = f"worker-loop-{iteration}"
            assert await lease.acquire(event_id, owner) is True
            assert await lease.release(event_id, owner) is True

            # 2. Real RedisCheckpointer with generation fence (must stay on Redis, never fallback)
            saver = await build_checkpointer(redis)
            assert isinstance(saver, RedisCheckpointer)
            assert saver.memory_fallback is False
            cfg = {
                "configurable": {
                    "thread_id": f"thread-container-{run_id}-{iteration}",
                    "checkpoint_ns": "",
                }
            }
            checkpoint = {
                "v": 1,
                "id": f"ckpt-{iteration}",
                "ts": "2026-12-30T12:00:00+00:00",
                "channel_values": {"iteration": iteration},
                "channel_versions": {"iteration": 1},
                "versions_seen": {},
            }
            await saver.aput(cfg, checkpoint, {"step": iteration}, {})
            loaded = await saver.aget_tuple(cfg)
            assert loaded is not None
            assert loaded.checkpoint["id"] == f"ckpt-{iteration}"
            await saver.adelete_thread(cfg["configurable"]["thread_id"])
            assert saver.memory_fallback is False

            # 3. ApprovalEngine wired through the same loop-scoped Redis/EventBus
            approval = await deps.get_approval_engine()
            assert approval is not None

            return {"iteration": iteration, "redis_id": id(redis)}

    results: list[dict[str, Any]] = []
    try:
        for i in range(3):
            results.append(asyncio.run(_run_task(i)))
    finally:
        deps.reset_deps()
        get_settings.cache_clear()

    assert [r["iteration"] for r in results] == [0, 1, 2]
    assert len({r["redis_id"] for r in results}) == 3
