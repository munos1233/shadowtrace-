"""Adapter SDK v1 的公共入口。扩展包只需依赖这个模块中的契约。"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from app.adapters.disposition.base import BaseDispositionAdapter, DispositionAdapterCapabilities
from app.adapters.source.base import BaseSourceAdapter, SourceEvidencePage, SourcePage
from app.audit_export.identity import (
    ADAPTER_OBSERVATION,
    PlatformIdentity,
    ProcessGeneration,
    SessionBindingV2,
)
from app.audit_export.producer import AuditExporter, ExportConfig, ExportFailure, parse_event
from app.models.disposition import (
    DispositionCommand,
    DispositionReceipt,
    EntityEffectCompletion,
    SetEventDispositionParams,
    SourceObjectLocator,
    SubmitEntityActionParams,
    TargetWritebackResult,
    parse_entity_effect_target,
)
from app.models.enums import (
    CapabilityState,
    ConfirmationEvidence,
    ConnectorCapability,
    ConnectorStatus,
    DispositionIntentKind,
    DispositionPolicy,
    SourceDisposition,
    SourceObjectKind,
    WritebackStatus,
)
from app.models.source import (
    SourceAlert,
    SourceAsset,
    SourceConnector,
    SourceIncident,
    SourceLog,
    SourceReference,
)

ENTRY_POINT = "shadowtrace.adapters.v1"
SDK_VERSION = 1


@dataclass(frozen=True, slots=True)
class AdapterScope:
    """产品、组织与连接器由运维配置固定，不能用事件载荷改变路由。"""

    source_product: str
    source_tenant_id: str
    connector_id: str


@dataclass(frozen=True, slots=True)
class AdapterHealth:
    """读取本地缓存的独立观测。声明过期后，写入暂停，仍能查询历史。"""

    observed_at: datetime
    source: ConnectorStatus
    disposition: ConnectorStatus = ConnectorStatus.UNKNOWN


@dataclass(frozen=True, slots=True)
class AdapterV1:
    """入口点是接收 AdapterScope 的构造函数。工厂不得在创建对象时访问网络。"""

    api_version: Literal[1]
    scope: AdapterScope
    display_name: str
    policy: DispositionPolicy
    source: BaseSourceAdapter
    health: Callable[[], AdapterHealth]
    disposition: BaseDispositionAdapter | None = None
    object_kinds: tuple[SourceObjectKind, ...] = (
        SourceObjectKind.INCIDENT,
        SourceObjectKind.ALERT,
        SourceObjectKind.ASSET,
        SourceObjectKind.LOG,
    )


__all__ = [
    "ADAPTER_OBSERVATION",
    "AuditExporter",
    "ExportConfig",
    "ExportFailure",
    "SetEventDispositionParams",
    "TargetWritebackResult",
    "parse_event",
    "PlatformIdentity",
    "ProcessGeneration",
    "SessionBindingV2",
    "ENTRY_POINT",
    "SDK_VERSION",
    "AdapterScope",
    "AdapterHealth",
    "AdapterV1",
    "BaseSourceAdapter",
    "SourcePage",
    "SourceEvidencePage",
    "BaseDispositionAdapter",
    "DispositionAdapterCapabilities",
    "DispositionCommand",
    "DispositionReceipt",
    "EntityEffectCompletion",
    "SubmitEntityActionParams",
    "SourceObjectLocator",
    "parse_entity_effect_target",
    "CapabilityState",
    "ConfirmationEvidence",
    "ConnectorCapability",
    "ConnectorStatus",
    "DispositionIntentKind",
    "DispositionPolicy",
    "SourceDisposition",
    "SourceObjectKind",
    "WritebackStatus",
    "SourceAlert",
    "SourceAsset",
    "SourceConnector",
    "SourceIncident",
    "SourceLog",
    "SourceReference",
]
