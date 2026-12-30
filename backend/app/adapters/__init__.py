"""External system adapters for OpenHarmony EDR Probe SOC.

Imports are resolved lazily via ``__getattr__`` so importing neutral contract
modules such as ``app.adapters.contracts`` never eagerly loads vendor packages.
"""

from __future__ import annotations

from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "AdapterNotFoundError": ("app.core.errors", "AdapterNotFoundError"),
    "BaseDispositionAdapter": ("app.adapters.disposition.base", "BaseDispositionAdapter"),
    "BaseSourceAdapter": ("app.adapters.source.base", "BaseSourceAdapter"),
    "DataQualityRecorder": ("app.adapters.source.base", "DataQualityRecorder"),
    "DispositionAdapterCapabilities": (
        "app.adapters.disposition.base",
        "DispositionAdapterCapabilities",
    ),
    "DispositionAdapterRegistry": ("app.adapters.registry", "DispositionAdapterRegistry"),
    "FileSourceAdapter": ("app.adapters.file_source", "FileSourceAdapter"),
    "InMemoryDataQualityRecorder": ("app.adapters.source.base", "InMemoryDataQualityRecorder"),
    "OhosProbeDispositionAdapter": ("app.adapters.ohos_probe", "OhosProbeDispositionAdapter"),
    "OhosProbeServer": ("app.adapters.ohos_probe", "OhosProbeServer"),
    "OhosProbeSourceAdapter": ("app.adapters.ohos_probe", "OhosProbeSourceAdapter"),
    "SourceAdapterRegistry": ("app.adapters.registry", "SourceAdapterRegistry"),
    "SourcePage": ("app.adapters.source.base", "SourcePage"),
    "get_probe_server": ("app.adapters.ohos_probe", "get_probe_server"),
}


def __getattr__(name: str) -> Any:
    target = _EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    from importlib import import_module

    value = getattr(import_module(module_name), attr_name)
    globals()[name] = value
    return value


__all__ = sorted(_EXPORTS)
