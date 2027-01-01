"""Read-only SourceAdapter contract (ISSUE-012).

Source adapters never expose write methods. SourceIngester / EventService depend
only on this surface — never on vendor HTTP clients.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Sequence
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import CapabilityState, ConnectorCapability, ConnectorStatus, SourceObjectKind
from app.models.source import (
    SourceAlert,
    SourceAsset,
    SourceConnector,
    SourceIncident,
    SourceLog,
)

TELEMETRY_TYPE = "supplemental-telemetry-v1"
EvidenceMode = Literal["paged", "snapshot", "none"]


class CursorExpiredError(RuntimeError):
    """上游快照已过期。调用方须保留已提交位点，丢弃尚未完成的扫描进度。"""


class SourcePage(BaseModel):
    """One object-kind page from a SourceAdapter.

    list_objects always returns one kind. The internal telemetry page uses
    LOG as a transport envelope for its independent, mixed log/asset stream.
    """

    model_config = ConfigDict(extra="forbid")

    items: list[SourceIncident | SourceAlert | SourceAsset | SourceLog | SourceConnector] = Field(
        default_factory=list
    )
    object_kind: SourceObjectKind
    connector_id: str | None = None
    next_cursor: str | None = None
    has_more: bool = False
    server_time: datetime | None = None
    schema_version: str = "1"
    malformed_items: int = 0


class SourceEvidencePage(BaseModel):
    """Adapter-normalized deep telemetry ready for EvidenceProjection."""

    model_config = ConfigDict(extra="forbid")

    records_by_source: dict[str, list[dict[str, Any]]] = Field(default_factory=dict)
    source_product: str
    source_tenant_id: str
    connector_id: str
    schema_version: str = "1"
    next_cursor: str | None = None
    has_more: bool = Field(default=False, strict=True)


class BaseSourceAdapter(ABC):
    """Pure-read adapter. Implementations must not mutate external systems."""

    name: str = "base"
    checkpoint_scope: str = ""

    @property
    def evidence_mode(self) -> EvidenceMode:
        """优先使用实际实现的分页接口，不能将原有整份快照当作可恢复分页。"""
        paged = self.list_evidence_page
        if (
            callable(paged)
            and getattr(paged, "__func__", paged) is not BaseSourceAdapter.list_evidence_page
        ):
            return "paged"
        snapshot = self.list_evidence_records
        if (
            callable(snapshot)
            and getattr(snapshot, "__func__", snapshot)
            is not BaseSourceAdapter.list_evidence_records
        ):
            return "snapshot"
        return "none"

    @abstractmethod
    def capabilities(self) -> dict[ConnectorCapability, CapabilityState]:
        """Declare read-side connector capabilities."""

    @abstractmethod
    async def list_objects(
        self,
        object_types: Sequence[SourceObjectKind | str],
        *,
        connector_id: str | None = None,
        cursor: str | None = None,
        updated_after: datetime | None = None,
        limit: int = 100,
    ) -> SourcePage:
        """List exactly one Source* object kind.

        Implementations must reject multi-kind requests. Watermark commit is
        caller-owned after persistence.
        """

    async def list_connectors(self) -> list[SourceConnector]:
        """List connector scopes when the adapter can enumerate them."""
        return []

    async def get_object(
        self,
        source_kind: SourceObjectKind | str,
        source_object_id: str,
    ) -> SourceIncident | SourceAlert | SourceAsset | SourceLog | None:
        """Optional single-object fetch. Default: not implemented."""
        return None

    async def list_evidence_records(
        self,
        *,
        updated_after: datetime | None = None,
    ) -> SourceEvidencePage | None:
        """Optional complete legacy snapshot, without cursor support."""
        return None

    async def list_evidence_page(
        self,
        *,
        connector_id: str,
        cursor: str | None,
        updated_after: datetime | None,
        limit: int,
    ) -> SourceEvidencePage:
        """按变更时间扫描。游标须绑定同一快照和下界，跨分组总数不得超过 limit。

        同时间的不同 ID 必须全部可达。重放同一记录必须保持相同的 ID、类型、
        变更时间和内容。更正和撤回应递增 source_updated_at，logged_at 表示实际
        发生时间。快照失效抛 CursorExpiredError，禁止把过期伪装成空尾页。
        """
        raise NotImplementedError("adapter_evidence_paging_unavailable")

    @abstractmethod
    async def health_check(self) -> ConnectorStatus:
        """Return connector health without side effects."""


class DataQualityRecorder:
    """Collects validation/normalization failures destined for ``data_quality_error``."""

    def record(
        self,
        *,
        stage: str,
        error_category: str,
        field_name: str | None = None,
        detail: dict[str, Any] | None = None,
        event_id: str | None = None,
    ) -> None:
        raise NotImplementedError


class InMemoryDataQualityRecorder(DataQualityRecorder):
    """Test / offline sink; later issues flush rows into ``data_quality_error``."""

    def __init__(self) -> None:
        self.rows: list[dict[str, Any]] = []

    def record(
        self,
        *,
        stage: str,
        error_category: str,
        field_name: str | None = None,
        detail: dict[str, Any] | None = None,
        event_id: str | None = None,
    ) -> None:
        self.rows.append(
            {
                "event_id": event_id,
                "stage": stage,
                "error_category": error_category,
                "field_name": field_name,
                "detail": detail or {},
            }
        )
