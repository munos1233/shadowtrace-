"""OpenHarmony probe has no external query_* tools (evidence comes from same-device 10m window)."""

from __future__ import annotations

from app.models.tool_meta import ToolMeta

QUERY_TOOL_METAS: list[ToolMeta] = []
