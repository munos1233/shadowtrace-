"""Shared thin-wrapper helpers for response tools.

A1 fix: live side-effects must flow through the single approved path
(Action approval -> disposition outbox -> ohos_probe adapter -> COMMAND_RECEIPT).
Direct agent tool calls in a live disposition mode therefore fail closed instead
of silently returning a simulated success. Mock mode keeps the mock provider.
"""

from __future__ import annotations

from typing import Any

from app.core.config import get_settings
from app.models.tool_meta import ToolMeta
from app.providers.tools.mock_provider import execute_mock_response_tool
from app.tools.specs import baseline_tool_index


def response_tool_meta(tool_name: str) -> ToolMeta:
    return baseline_tool_index()[tool_name].model_copy(deep=True)


async def execute_response_tool(tool_name: str, params: dict[str, Any]) -> dict[str, Any]:
    mode = str(get_settings().disposition_mode or "mock").strip().lower()
    if mode not in {"", "mock"}:
        # Live mode: never fabricate a simulated success for a real side-effect.
        return {
            "status": "unsupported",
            "provider_name": mode,
            "provider_code": "live_requires_approved_outbox",
            "provider_message": (
                "live side-effects require an approved Action and the disposition "
                "outbox; direct tool mock is disabled in live mode"
            ),
            "simulated": False,
            "params": params,
        }
    return await execute_mock_response_tool(tool_name, params)
