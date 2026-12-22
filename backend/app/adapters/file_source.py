"""Offline file SourceAdapter — no writeback capability."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.adapters.source.base import (
    BaseSourceAdapter,
    DataQualityRecorder,
    InMemoryDataQualityRecorder,
    SourceEvidencePage,
    SourcePage,
)
from app.models.enums import (
    CapabilityState,
    ConnectorCapability,
    ConnectorStatus,
    SourceObjectKind,
)
from app.models.source import SourceAlert, SourceAsset, SourceConnector, SourceIncident, SourceLog


class FileSourceAdapter(BaseSourceAdapter):
    """Read-only offline fallback. Disposition writeback is intentionally absent."""

    name = "file"
    writeback_required: bool = False

    def __init__(
        self,
        *,
        mock_dir: Path | None = None,
        quality: DataQualityRecorder | None = None,
        **_: Any,
    ) -> None:
        self._quality = quality or InMemoryDataQualityRecorder()
        self._mock_dir = mock_dir

    def capabilities(self) -> dict[ConnectorCapability, CapabilityState]:
        return {
            ConnectorCapability.LOG_INGESTION: CapabilityState.SUPPORTED,
            ConnectorCapability.QUERY: CapabilityState.SUPPORTED,
            ConnectorCapability.EVENT_DISPOSITION: CapabilityState.UNSUPPORTED,
            ConnectorCapability.ENTITY_RESPONSE: CapabilityState.UNSUPPORTED,
        }

    async def list_objects(
        self,
        object_types: Sequence[SourceObjectKind | str],
        *,
        connector_id: str | None = None,
        cursor: str | None = None,
        updated_after: datetime | None = None,
        limit: int = 100,
    ) -> SourcePage:
        if len(object_types) != 1:
            raise ValueError("SourceAdapter.list_objects requires exactly one object kind")
        raw_kind = object_types[0]
        kind = (
            raw_kind if isinstance(raw_kind, SourceObjectKind) else SourceObjectKind(str(raw_kind))
        )
        return SourcePage(
            items=[],
            object_kind=kind,
            connector_id=connector_id,
            next_cursor=None,
            has_more=False,
            server_time=datetime.now(UTC),
            schema_version="1",
        )

    async def list_connectors(self) -> list[SourceConnector]:
        return []

    async def get_object(
        self,
        source_kind: SourceObjectKind | str,
        source_object_id: str,
    ) -> SourceIncident | SourceAlert | SourceAsset | SourceLog | None:
        return None

    async def list_evidence_records(
        self,
        *,
        updated_after: datetime | None = None,
    ) -> SourceEvidencePage | None:
        return None

    async def health_check(self) -> ConnectorStatus:
        return ConnectorStatus.ONLINE
