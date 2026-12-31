"""External system adapters (ISSUE-012).

Agents must not import this package. Event/ingestion services depend on
``BaseSourceAdapter`` / source models; disposition sync depends only on
``BaseDispositionAdapter``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from app.adapters.disposition.base import (
    BaseDispositionAdapter,
    DispositionAdapterCapabilities,
)
from app.adapters.registry import DispositionAdapterRegistry, SourceAdapterRegistry
from app.adapters.source.base import (
    BaseSourceAdapter,
    DataQualityRecorder,
    InMemoryDataQualityRecorder,
    SourcePage,
)
from app.core.errors import AdapterNotFoundError

if TYPE_CHECKING:
    from app.adapters.file_source import FileSourceAdapter
    from app.adapters.mock_xdr import (
        LiveDispositionAdapterStub,
        MockXDRDispositionAdapter,
        MockXDRSourceAdapter,
    )


def __getattr__(name: str) -> Any:
    # 兼容旧的公开导入，不把演示服务和文件解析器变成 SDK 的直接依赖。
    if name == "FileSourceAdapter":
        from app.adapters.file_source import FileSourceAdapter

        return FileSourceAdapter
    if name in {"LiveDispositionAdapterStub", "MockXDRDispositionAdapter", "MockXDRSourceAdapter"}:
        from app.adapters import mock_xdr

        return getattr(mock_xdr, name)
    raise AttributeError(name)


__all__ = [
    "AdapterNotFoundError",
    "BaseDispositionAdapter",
    "BaseSourceAdapter",
    "DataQualityRecorder",
    "DispositionAdapterCapabilities",
    "DispositionAdapterRegistry",
    "FileSourceAdapter",
    "InMemoryDataQualityRecorder",
    "LiveDispositionAdapterStub",
    "MockXDRDispositionAdapter",
    "MockXDRSourceAdapter",
    "SourceAdapterRegistry",
    "SourcePage",
]
