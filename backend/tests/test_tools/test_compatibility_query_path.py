"""Compatibility query path tests (ISSUE-134)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from unittest.mock import Mock

import pytest

from app.core.config import Settings
from app.core.errors import ToolCallGrantUnavailableError
from app.models.enums import ToolCategory
from app.models.tool_meta import RoutingKind, ToolMeta
from app.providers.tools.mock_provider import MockToolProvider, bind_mock_tool_provider
from app.tools import compatibility_query_path
from app.tools.circuit_breaker import CircuitBreakerRegistry
from app.tools.compatibility_query_path import COMPATIBILITY_PATH_NAME, CompatibilityQueryToolPath
from app.tools.executor import ToolExecutor
from app.tools.mock_state import MockEnvironmentState
from app.tools.registry import ToolRegistry
from tests.test_tools.tool_system_fixtures import isolated_registry

WINDOW = {
    "start": "2024-06-15T08:00:00Z",
    "end": "2024-06-15T10:00:00Z",
}


def _query_meta(name: str) -> ToolMeta:
    return ToolMeta(
        tool_name=name,
        tool_category=ToolCategory.QUERY,
        routing_kind=RoutingKind.TOOL_PROVIDER_ONLY,
        input_schema={"type": "object", "properties": {}, "additionalProperties": True},
        output_schema={"type": "object", "additionalProperties": True},
    )


def _response_meta(name: str) -> ToolMeta:
    return ToolMeta(
        tool_name=name,
        tool_category=ToolCategory.RESPONSE,
        routing_kind=RoutingKind.OWNER_ROUTED,
        input_schema={"type": "object", "properties": {}, "additionalProperties": True},
        output_schema={"type": "object", "additionalProperties": True},
    )


@pytest.fixture
def cutoff_clock(monkeypatch: pytest.MonkeyPatch) -> Mock:
    # 只固定兼容通道读取的时钟。截止日当天仍须校验工具白名单，线上配置不变。
    clock = Mock(wraps=datetime)
    clock.now.return_value = datetime(2026, 12, 31, 23, 59, 59, tzinfo=UTC)
    monkeypatch.setattr(compatibility_query_path, "datetime", clock)
    return clock


@pytest.fixture
def registry() -> ToolRegistry:
    return isolated_registry()


@pytest.fixture
def mock_provider() -> MockToolProvider:
    return MockToolProvider(MockEnvironmentState())


@pytest.fixture
def compat_path(
    registry: ToolRegistry, mock_provider: MockToolProvider
) -> CompatibilityQueryToolPath:
    settings = Settings(
        TOOL_CALL_COMPATIBILITY_PATH_ENABLED=True,
        TOOL_CALL_GRANT_REQUIRED=True,
    )
    inner = ToolExecutor(
        registry=registry,
        breaker_registry=CircuitBreakerRegistry(),
        provider_context=lambda: bind_mock_tool_provider(mock_provider),
    )
    return CompatibilityQueryToolPath(inner=inner, registry=registry, settings=settings)


@pytest.mark.asyncio
async def test_compatibility_path_allows_evidence_query(
    cutoff_clock: Mock,
    compat_path: CompatibilityQueryToolPath,
) -> None:
    result = await compat_path.call(
        "query_dns",
        {"domain": "example.com", "time_range": WINDOW},
        f"evt-compat-{uuid.uuid4().hex[:8]}",
    )
    assert result.tool_name == "query_dns"
    cutoff_clock.now.assert_called_once_with(tz=UTC)


@pytest.mark.asyncio
async def test_default_sunset_rejects_even_an_allowlisted_query(
    compat_path: CompatibilityQueryToolPath, cutoff_clock: Mock
) -> None:
    # 截止日结束后的第一秒，白名单上的只读工具也不得通过，不能靠延长配置过关。
    assert compat_path.settings is not None
    assert compat_path.settings.tool_call_compatibility_sunset == "2026-12-31"
    cutoff_clock.now.return_value = datetime(2027, 1, 1, tzinfo=UTC)
    with pytest.raises(ToolCallGrantUnavailableError, match="sunset elapsed"):
        await compat_path.call(
            "query_dns", {"domain": "example.com", "time_range": WINDOW}, "expired"
        )
    cutoff_clock.now.assert_called_once_with(tz=UTC)


@pytest.mark.asyncio
async def test_compatibility_path_rejects_non_allowlisted_tool(
    cutoff_clock: Mock,
    registry: ToolRegistry,
    mock_provider: MockToolProvider,
) -> None:
    settings = Settings(TOOL_CALL_COMPATIBILITY_PATH_ENABLED=True)
    inner = ToolExecutor(
        registry=registry,
        breaker_registry=CircuitBreakerRegistry(),
        provider_context=lambda: bind_mock_tool_provider(mock_provider),
    )
    path = CompatibilityQueryToolPath(inner=inner, registry=registry, settings=settings)
    with pytest.raises(ToolCallGrantUnavailableError, match="not allowed"):
        await path.call("isolate_host", {}, "evt-compat-x")


@pytest.mark.asyncio
async def test_compatibility_path_disabled_fail_closed(
    registry: ToolRegistry,
    mock_provider: MockToolProvider,
) -> None:
    settings = Settings(TOOL_CALL_COMPATIBILITY_PATH_ENABLED=False)
    inner = ToolExecutor(
        registry=registry,
        breaker_registry=CircuitBreakerRegistry(),
        provider_context=lambda: bind_mock_tool_provider(mock_provider),
    )
    path = CompatibilityQueryToolPath(inner=inner, registry=registry, settings=settings)
    with pytest.raises(ToolCallGrantUnavailableError, match="disabled"):
        await path.call("query_dns", {}, "evt-compat-x")


def test_compatibility_path_is_named_and_observable(
    compat_path: CompatibilityQueryToolPath,
) -> None:
    assert compat_path.path_name == COMPATIBILITY_PATH_NAME
    assert compat_path.policy_version


@pytest.mark.asyncio
async def test_compatibility_path_sunset_blocks_calls(
    registry: ToolRegistry,
    mock_provider: MockToolProvider,
) -> None:
    settings = Settings(
        TOOL_CALL_COMPATIBILITY_PATH_ENABLED=True,
        TOOL_CALL_COMPATIBILITY_SUNSET="2000-01-01",
    )
    inner = ToolExecutor(
        registry=registry,
        breaker_registry=CircuitBreakerRegistry(),
        provider_context=lambda: bind_mock_tool_provider(mock_provider),
    )
    path = CompatibilityQueryToolPath(inner=inner, registry=registry, settings=settings)
    with pytest.raises(ToolCallGrantUnavailableError, match="sunset"):
        await path.call("query_dns", {}, "evt-compat-sunset")
