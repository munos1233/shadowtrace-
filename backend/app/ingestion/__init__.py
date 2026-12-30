"""Source ingestion pipeline (ISSUE-016).

Imports are resolved lazily via ``__getattr__`` to prevent import cycles
between ``app.ingestion`` and ``app.services.behavior_observation_*``.
"""

from __future__ import annotations

from typing import Any

_EXPORTS: dict[str, tuple[str, str]] = {
    "AlertBuilder": ("app.ingestion.alert_builder", "AlertBuilder"),
    "FileIngester": ("app.ingestion.file_ingester", "FileIngester"),
    "IngestionSummary": ("app.ingestion.source_ingester", "IngestionSummary"),
    "PushBatchEnvelope": ("app.ingestion.push_receiver", "PushBatchEnvelope"),
    "PushReceiver": ("app.ingestion.push_receiver", "PushReceiver"),
    "SourceIngester": ("app.ingestion.source_ingester", "SourceIngester"),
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
