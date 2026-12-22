"""Canonical response→rollback tool mapping for OpenHarmony EDR Probe (Section 6.6).

Re-exports ``RESPONSE_ROLLBACK_MAP`` from the tool spec layer so that
the RollbackService has a single, stable import point.

Irreversible / non-auto-rollbackable probe actions:
    REVOKE_PERMISSION, DELETE_APP_RUNNING_CONTROL_RULE, DELETE_APP_INSTALL_CONTROL_RULE

UPDATE_IOC_RULES is invertible only with a stored pre-image of every affected category.
"""

from __future__ import annotations

from app.tools.specs.response import RESPONSE_ROLLBACK_MAP

ROLLBACK_MAPPING: dict[str, str] = dict(RESPONSE_ROLLBACK_MAP)

_NON_ROLLBACKABLE: frozenset[str] = frozenset(
    {
        "REVOKE_PERMISSION",
        "DELETE_APP_RUNNING_CONTROL_RULE",
        "DELETE_APP_INSTALL_CONTROL_RULE",
    }
)


def is_rollbackable(tool_name: str) -> bool:
    """Return True if *tool_name* has a defined automatic rollback counterpart."""
    if tool_name in _NON_ROLLBACKABLE:
        return False
    return tool_name in ROLLBACK_MAPPING


def get_rollback_tool(tool_name: str) -> str | None:
    """Return the rollback tool name for *tool_name*, or None."""
    if tool_name in _NON_ROLLBACKABLE:
        return None
    return ROLLBACK_MAPPING.get(tool_name)


def get_source_tool(rollback_tool_name: str) -> str | None:
    """Inverse lookup: return the response tool for a given rollback tool name."""
    for response_tool, rb_tool in ROLLBACK_MAPPING.items():
        if rb_tool == rollback_tool_name:
            return response_tool
    return None


# OpenHarmony probe verifies rollback via COMMAND_RECEIPT readbackVerified == true.
ROLLBACK_VERIFY_MAP: dict[str, str | None] = {
    "DELETE_APP_RUNNING_CONTROL_RULE": None,
    "DELETE_APP_INSTALL_CONTROL_RULE": None,
    "SET_MUTE_POLICY": None,
    "SET_DISABLE_POLICY": None,
    "UPDATE_WATCH_DIRS": None,
}


def get_rollback_verify_tool(rollback_tool_name: str) -> str | None:
    """Return the readback verification tool for *rollback_tool_name*, or None."""
    return ROLLBACK_VERIFY_MAP.get(rollback_tool_name)


__all__ = [
    "ROLLBACK_MAPPING",
    "ROLLBACK_VERIFY_MAP",
    "get_rollback_tool",
    "get_rollback_verify_tool",
    "get_source_tool",
    "is_rollbackable",
]
