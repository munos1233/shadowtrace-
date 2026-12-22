"""OpenHarmony probe verifies actions via COMMAND_RECEIPT readbackVerified, not polling check_* tools."""

from __future__ import annotations

from app.models.tool_meta import ToolMeta

VERIFICATION_TOOL_METAS: list[ToolMeta] = []
