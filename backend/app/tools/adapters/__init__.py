"""Vendor-neutral ToolProvider adapter contracts."""

from app.tools.adapters.base import (
    AdapterConfig,
    BaseToolAdapter,
    ToolMode,
    configure_tool_registry,
    discover_tool_adapter_classes,
)


def __getattr__(name: str) -> type[BaseToolAdapter]:
    # 保留显式导入兼容性，常规 worker 不预加载本地模拟适配器。
    if name == "FileStateFirewallAdapter":
        from app.tools.adapters.file_state_firewall import FileStateFirewallAdapter

        return FileStateFirewallAdapter
    raise AttributeError(name)


__all__ = [
    "AdapterConfig",
    "BaseToolAdapter",
    "FileStateFirewallAdapter",
    "ToolMode",
    "configure_tool_registry",
    "discover_tool_adapter_classes",
]
