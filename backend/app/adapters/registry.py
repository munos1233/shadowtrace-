"""Adapter registries (ISSUE-012)."""

from __future__ import annotations

from app.adapters.contracts import (
    DEFAULT_CLOSE_STRATEGY,
    AdapterPortRegistry,
    CloseStrategy,
    get_adapter_port_registry,
)
from app.adapters.disposition.base import BaseDispositionAdapter
from app.adapters.source.base import BaseSourceAdapter
from app.core.errors import AdapterNotFoundError


class SourceAdapterRegistry:
    """Named SourceAdapter lookup. Agents must not call this."""

    def __init__(self) -> None:
        self._adapters: dict[str, BaseSourceAdapter] = {}

    def register(self, name: str, adapter: BaseSourceAdapter) -> None:
        self._adapters[name] = adapter

    def get(self, name: str) -> BaseSourceAdapter:
        try:
            return self._adapters[name]
        except KeyError as exc:
            raise AdapterNotFoundError(
                f"source adapter {name!r} not registered",
                details={"adapter_name": name, "kind": "source"},
            ) from exc

    def list_names(self) -> list[str]:
        return sorted(self._adapters)


class DispositionAdapterRegistry:
    """Named DispositionAdapter lookup."""

    def __init__(self) -> None:
        self._adapters: dict[str, BaseDispositionAdapter] = {}

    def register(self, name: str, adapter: BaseDispositionAdapter) -> None:
        self._adapters[name] = adapter

    def get(self, name: str) -> BaseDispositionAdapter:
        try:
            return self._adapters[name]
        except KeyError as exc:
            raise AdapterNotFoundError(
                f"disposition adapter {name!r} not registered",
                details={"adapter_name": name, "kind": "disposition"},
            ) from exc

    def list_names(self) -> list[str]:
        return sorted(self._adapters)

    def resolve_for_source_product(
        self,
        source_product: str | None,
    ) -> BaseDispositionAdapter | None:
        """Return the adapter handling *source_product*, if registered."""
        if not source_product or not isinstance(source_product, str):
            return None
        key = source_product.strip().lower()
        if not key:
            return None
        for registered_name, adapter in self._adapters.items():
            if registered_name.strip().lower() == key:
                return adapter
            adapter_products = tuple(
                p.strip().lower() for p in getattr(adapter, "supported_source_products", ())
            )
            if key in adapter_products or adapter.name.strip().lower() == key:
                return adapter
        return None

    def resolve_close_strategy(self, source_product: str | None) -> CloseStrategy:
        """Resolve the close strategy declared for *source_product*."""
        adapter = self.resolve_for_source_product(source_product)
        if adapter is None:
            return DEFAULT_CLOSE_STRATEGY
        return adapter.close_strategy()


__all__ = [
    "AdapterPortRegistry",
    "DispositionAdapterRegistry",
    "SourceAdapterRegistry",
    "get_adapter_port_registry",
]
