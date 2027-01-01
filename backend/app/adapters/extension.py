"""显式装配已安装的扩展。API、worker 与定时任务使用同一版本约定。"""

from __future__ import annotations

import asyncio
import os
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from functools import lru_cache
from importlib import metadata
from typing import Any

from app.adapters.sdk import (
    ENTRY_POINT,
    AdapterHealth,
    AdapterScope,
    AdapterV1,
    BaseSourceAdapter,
    CapabilityState,
    ConnectorCapability,
    ConnectorStatus,
    DispositionPolicy,
    SourceAlert,
    SourceAsset,
    SourceConnector,
    SourceEvidencePage,
    SourceIncident,
    SourceLog,
    SourceObjectKind,
    SourcePage,
    SourceReference,
)
from app.adapters.source.base import TELEMETRY_TYPE, EvidenceMode
from app.core.config import Settings
from app.core.errors import ConfigurationError

_RESERVED = {
    "mock",
    "mock_xdr",
    "trusted_audit",
    "generic_http_disposition",
    "file",
    "disabled",
    "manual",
    "account_audit",
    "business_audit",
    "upload_audit",
}
_KINDS = {
    SourceObjectKind.INCIDENT: SourceIncident,
    SourceObjectKind.ALERT: SourceAlert,
    SourceObjectKind.ASSET: SourceAsset,
    SourceObjectKind.LOG: SourceLog,
}


def _bad() -> ConfigurationError:
    return ConfigurationError(
        "Adapter SDK 注册、来源或安装版本不匹配", error_code="configuration_error"
    )


@lru_cache(maxsize=16)
def _load(pid: int, name: str, version: str, tenant: str, connector: str) -> AdapterV1:
    # 只发现本机受控安装的指定发行包，不解析请求指定的模块或路径。
    if (
        not re.fullmatch(r"[a-z][a-z0-9_]{1,62}", name)
        or name in _RESERVED
        or not re.fullmatch(r"[0-9A-Za-z.][0-9A-Za-z.+!-]{0,63}", version)
        or not all(
            re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", x) for x in (tenant, connector)
        )
        or connector.startswith(("ta-", "trusted-audit:"))
    ):
        raise _bad()
    scope = AdapterScope(name, tenant, connector)
    try:
        from app.adapters.evidence import declared_queries

        (entry,) = metadata.entry_points(group=ENTRY_POINT, name=name)
        if (
            entry.dist is None
            or entry.dist.version != version
            or re.sub(r"[-_.]+", "_", entry.dist.name).lower() != "shadowtrace_adapter_" + name
        ):
            raise _bad()
        plugin = entry.load()(scope)
        if (
            not isinstance(plugin, AdapterV1)
            or type(plugin.api_version) is not int
            or plugin.api_version != 1
            or plugin.scope != scope
            or not isinstance(plugin.policy, DispositionPolicy)
            or not isinstance(plugin.source, BaseSourceAdapter)
            or not isinstance(plugin.source.checkpoint_scope, str)
            or len(plugin.source.checkpoint_scope) > 128
            or plugin.source.name != name
            or not callable(plugin.health)
            or not isinstance(plugin.display_name, str)
            or not 1 <= len(plugin.display_name.strip()) <= 100
            or not isinstance(plugin.object_kinds, tuple)
            or not plugin.object_kinds
            or len(set(plugin.object_kinds)) != len(plugin.object_kinds)
            or not all(isinstance(k, SourceObjectKind) and k in _KINDS for k in plugin.object_kinds)
        ):
            raise _bad()
        # 启动即拒绝未支持的调查域、重复绑定或非异步实现，旧包默认不开放补证。
        declared_queries(plugin)
        return plugin
    except Exception:
        raise _bad() from None


def installed(settings: Settings) -> AdapterV1:
    return _load(
        os.getpid(),
        settings.adapter_name,
        settings.adapter_version,
        settings.adapter_tenant,
        settings.adapter_connector,
    )


def health(plugin: AdapterV1) -> AdapterHealth:
    return read_health(plugin.health)


def read_health(callback: Callable[[], AdapterHealth]) -> AdapterHealth:
    try:
        result = callback()
        now = datetime.now(UTC)
        if (
            isinstance(result, AdapterHealth)
            and isinstance(result.source, ConnectorStatus)
            and isinstance(result.disposition, ConnectorStatus)
            and 0 <= (now - result.observed_at).total_seconds() <= 60
        ):
            return result
    except Exception:
        pass
    return AdapterHealth(datetime.now(UTC), ConnectorStatus.UNKNOWN)


def matches(scope: AdapterScope, ref: Any) -> bool:
    def field(name: str) -> Any:
        return ref.get(name) if isinstance(ref, dict) else getattr(ref, name, None)

    return (field("source_product"), field("source_tenant_id"), field("connector_id")) == (
        scope.source_product,
        scope.source_tenant_id,
        scope.connector_id,
    )


class ScopedSource(BaseSourceAdapter):
    """先校验完整一页及其关系引用，再交给既有入库、去重和游标事务。"""

    def __init__(self, plugin: AdapterV1) -> None:
        self.plugin = plugin
        self.scope = plugin.scope
        self.name = self.scope.source_product
        self.checkpoint_scope = plugin.source.checkpoint_scope
        self.object_kinds = plugin.object_kinds
        self.connector_scope = self.scope.connector_id

    def capabilities(self) -> dict[ConnectorCapability, CapabilityState]:
        declared = self.plugin.source.capabilities()
        return {
            k: cap
            for k, cap in declared.items()
            if isinstance(k, ConnectorCapability)
            and isinstance(cap, CapabilityState)
            and k in (ConnectorCapability.LOG_INGESTION, ConnectorCapability.QUERY)
        }

    async def health_check(self) -> ConnectorStatus:
        async with asyncio.timeout(5):
            status = await self.plugin.source.health_check()
        return status if isinstance(status, ConnectorStatus) else ConnectorStatus.UNKNOWN

    async def list_connectors(self) -> list[SourceConnector]:
        return [
            SourceConnector(
                connector_id=self.scope.connector_id,
                source_product=self.name,
                display_name=self.plugin.display_name,
                status=health(self.plugin).source,
                disposition_policy_default=self.plugin.policy,
                capabilities=self.capabilities(),
                metadata={"source_tenant_id": self.scope.source_tenant_id},
            )
        ]

    def _validate(self, item: Any, kind: SourceObjectKind) -> None:
        if not isinstance(item, _KINDS[kind]) or item.reference.source_kind is not kind:
            raise ValueError("adapter_object_kind")
        from app.audit_export.identity import ADAPTER_OBSERVATION, PlatformIdentity

        if item.reference.source_object_type == ADAPTER_OBSERVATION:
            if (
                not isinstance(item, SourceLog)
                or item.logged_at is None
                or item.logged_at.utcoffset() is None
            ):
                raise ValueError("adapter_observation_time")
            if item.reference.schema_version != "2":
                raise ValueError("adapter_observation_version")
            for key in ("logged_at", "occurred_at"):
                value_at = item.normalized.get(key)
                if key in item.normalized and (
                    value_at is None or datetime.fromisoformat(str(value_at)) != item.logged_at
                ):
                    raise ValueError("adapter_observation_time")
            if "platform_identity" in item.normalized:
                PlatformIdentity.model_validate(item.normalized["platform_identity"])
        for value in vars(item).values():
            for ref in value if isinstance(value, list) else [value]:
                if isinstance(ref, SourceReference) and (
                    not matches(self.scope, ref)
                    or not ref.source_object_id.strip()
                    or ref.source_object_type in {"trusted-audit-v1", TELEMETRY_TYPE}
                    or (
                        ref.source_updated_at is not None
                        and ref.source_updated_at.utcoffset() is None
                    )
                    or ref.schema_version not in {"1", "2"}
                ):
                    raise ValueError("adapter_object_scope")

    async def list_objects(
        self,
        object_types: Sequence[SourceObjectKind | str],
        *,
        connector_id: str | None = None,
        cursor: str | None = None,
        updated_after: datetime | None = None,
        limit: int = 100,
    ) -> SourcePage:
        if (
            len(object_types) != 1
            or connector_id not in (None, self.scope.connector_id)
            or not 1 <= limit <= 1000
            or object_types[0] not in self.object_kinds
        ):
            raise ValueError("adapter_stream_scope")
        kind = SourceObjectKind(object_types[0])
        page = await self.plugin.source.list_objects(
            [kind],
            connector_id=self.scope.connector_id,
            cursor=cursor,
            updated_after=updated_after,
            limit=limit,
        )
        if (
            not isinstance(page, SourcePage)
            or page.object_kind is not kind
            or page.connector_id not in (None, self.scope.connector_id)
            or len(page.items) > limit
            or page.schema_version not in {"1", "2"}
            or page.malformed_items
            or (page.has_more and (not page.next_cursor or page.next_cursor == cursor))
        ):
            raise ValueError("adapter_page_invalid")
        for item in page.items:
            self._validate(item, kind)
        return page.model_copy(update={"connector_id": self.scope.connector_id}, deep=True)

    async def get_object(
        self, source_kind: SourceObjectKind | str, source_object_id: str
    ) -> SourceIncident | SourceAlert | SourceAsset | SourceLog | None:
        kind = SourceObjectKind(source_kind)
        if kind not in self.object_kinds:
            raise ValueError("adapter_object_kind")
        item = await self.plugin.source.get_object(kind, source_object_id)
        if item is not None:
            self._validate(item, kind)
            if item.reference.source_object_id != source_object_id:
                raise ValueError("adapter_object_id")
        return item

    @property
    def evidence_mode(self) -> EvidenceMode:
        # 包装器具备两个转发方法，但实际支持范围仅由加载的来源决定。
        return self.plugin.source.evidence_mode

    async def list_evidence_records(
        self, *, updated_after: datetime | None = None
    ) -> SourceEvidencePage | None:
        page = await self.plugin.source.list_evidence_records(updated_after=updated_after)
        if page is not None and (
            not isinstance(page, SourceEvidencePage)
            or not matches(self.scope, page)
            or page.schema_version not in {"1", "2"}
            or page.has_more
            or page.next_cursor is not None
        ):
            raise ValueError("adapter_evidence_scope")
        return page

    async def list_evidence_page(
        self,
        *,
        connector_id: str,
        cursor: str | None,
        updated_after: datetime | None,
        limit: int,
    ) -> SourceEvidencePage:
        from app.ingestion.telemetry_page import validate_cursor, validate_telemetry

        if (
            self.evidence_mode != "paged"
            or connector_id != self.scope.connector_id
            or type(limit) is not int
            or not 1 <= limit <= 1000
            or (updated_after is not None and updated_after.utcoffset() is None)
        ):
            raise ValueError("adapter_evidence_scope")
        validate_cursor(cursor)
        page = await self.plugin.source.list_evidence_page(
            connector_id=connector_id, cursor=cursor, updated_after=updated_after, limit=limit
        )
        if (
            not isinstance(page, SourceEvidencePage)
            or not matches(self.scope, page)
            or (page.has_more and page.next_cursor == cursor)
        ):
            raise ValueError("adapter_evidence_scope")
        validate_telemetry(page, connector_id=connector_id, limit=limit)
        return page.model_copy(deep=True)
