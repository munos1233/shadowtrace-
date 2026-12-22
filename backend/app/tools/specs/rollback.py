"""OpenHarmony EDR Probe rollback mappings (Section 6.6).

In OpenHarmony probe protocol, recovery commands use real probe opcodes in
``RESPONSE_TOOL_METAS`` (such as ``DELETE_APP_RUNNING_CONTROL_RULE``,
``UPDATE_WATCH_DIRS(mode=REMOVE)``).
"""

from __future__ import annotations

from app.models.tool_meta import ToolMeta
from app.tools.specs.response import RESPONSE_ROLLBACK_MAP

ROLLBACK_SOURCE_MAP: dict[str, str] = {
    "DELETE_APP_RUNNING_CONTROL_RULE": "ADD_APP_RUNNING_CONTROL_RULE",
    "DELETE_APP_INSTALL_CONTROL_RULE": "ADD_APP_INSTALL_CONTROL_RULE",
    "SET_MUTE_POLICY": "SET_MUTE_POLICY",
    "SET_DISABLE_POLICY": "SET_DISABLE_POLICY",
    "UPDATE_WATCH_DIRS": "UPDATE_WATCH_DIRS",
    "UPDATE_IOC_RULES": "UPDATE_IOC_RULES",
}

ROLLBACK_TOOL_METAS: list[ToolMeta] = []
