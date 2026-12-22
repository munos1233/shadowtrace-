"""Deterministic verification mapping for OpenHarmony EDR Probe actions.

OpenHarmony probe operations are verified via inbound ``COMMAND_RECEIPT`` with
``readbackVerified == true`` rather than polling external ``check_*`` tools.
"""

from __future__ import annotations

import logging
from typing import Any, cast

logger = logging.getLogger(__name__)

VERIFICATION_MAPPING: dict[str, dict[str, str | None]] = {
    "ADD_APP_RUNNING_CONTROL_RULE": {"process": None, "host": None},
    "DELETE_APP_RUNNING_CONTROL_RULE": {"process": None, "host": None},
    "ADD_APP_INSTALL_CONTROL_RULE": {"process": None, "host": None},
    "DELETE_APP_INSTALL_CONTROL_RULE": {"process": None, "host": None},
    "REVOKE_PERMISSION": {"process": None, "host": None},
    "SET_MUTE_POLICY": {"host": None, "process": None},
    "SET_DISABLE_POLICY": {"host": None, "process": None},
    "UPDATE_WATCH_DIRS": {"file": None, "host": None, "process": None},
    "UPDATE_IOC_RULES": {"ip": None, "domain": None, "file": None, "host": None, "process": None},
}

VERIFICATION_TOOL_EXPECTED_PARAMS: dict[str, list[str]] = {}


def validate_verification_tool_params(
    verify_tool: str,
    params: dict[str, Any],
) -> list[str]:
    expected = VERIFICATION_TOOL_EXPECTED_PARAMS.get(verify_tool)
    if expected is None:
        return []
    return [key for key in expected if key not in params]


def resolve_verification_tool(
    tool_name: str,
    target_type: str | None,
    *,
    provider_manifest_overrides: dict[str, Any] | None = None,
) -> str | None:
    if provider_manifest_overrides:
        tool_overrides = provider_manifest_overrides.get(tool_name, {})
        lookup_key = target_type or ""
        if lookup_key in tool_overrides:
            return cast(str | None, tool_overrides[lookup_key])
    inner = VERIFICATION_MAPPING.get(tool_name)
    if inner is None:
        return None
    if target_type and target_type in inner:
        return inner[target_type]
    return None


__all__ = [
    "VERIFICATION_MAPPING",
    "VERIFICATION_TOOL_EXPECTED_PARAMS",
    "resolve_verification_tool",
    "validate_verification_tool_params",
]
