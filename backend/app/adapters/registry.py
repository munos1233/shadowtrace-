"""Adapter registries (ISSUE-012)."""

from __future__ import annotations

from app.adapters.disposition.base import BaseDispositionAdapter
from app.adapters.source.base import BaseSourceAdapter
from app.core.errors import AdapterNotFoundError
from app.models.disposition import SourceObjectLocator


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
        self._scopes: dict[str, tuple[str, str]] = {}

    def register(
        self,
        name: str,
        adapter: BaseDispositionAdapter,
        *,
        scope: tuple[str, str] | None = None,
    ) -> None:
        if not name or name.strip() != name or name in self._adapters:
            raise ValueError("适配器必须使用唯一且非空的产品名")
        if scope is not None:
            if len(scope) != 2 or any(not part or part.strip() != part for part in scope):
                raise ValueError("缺少组织或连接器范围")
            self._scopes[name] = scope
        self._adapters[name] = adapter

    def resolve(self, locator: SourceObjectLocator) -> BaseDispositionAdapter:
        # 即便仅注册了一个执行方也不能猜测路由，否则积压的旧命令可能被投到新平台。
        name = locator.source_product
        scope = (locator.source_tenant_id, locator.connector_id)
        if not all(scope) or (name in self._scopes and self._scopes[name] != scope):
            raise AdapterNotFoundError("处置来源与适配器授权范围不一致")
        return self.get(name)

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
