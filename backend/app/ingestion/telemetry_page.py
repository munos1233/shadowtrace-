"""补充遥测只写独立证据。主来源、父子关系和进程身份必须通过专用对象流提交。"""

from __future__ import annotations

import hashlib
from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

import orjson

from app.adapters.source.base import TELEMETRY_TYPE as TELEMETRY_TYPE
from app.adapters.source.base import SourceEvidencePage, SourcePage
from app.models.enums import SourceObjectKind
from app.models.source import SourceAsset, SourceLog, SourceReference
from app.services.evidence_projection import _SOURCE_CHANNELS

# 历史案件由案件库投影，不允许外部遥测自报。保留既有证据查询的通道名。
_CHANNELS = frozenset().union(*_SOURCE_CHANNELS.values()) - {"history_cases"}
_SCOPE = {"source_product", "source_tenant_id", "connector_id", "schema_version"}
_RESERVED = (set(SourceReference.model_fields) - _SCOPE - {"source_updated_at"}) | {
    "reference",
    "source_ref",
    "source_reference",
    "source_references",
    "source_record_id",
    "platform_identity",
    "event_id",
}


def _text(value: Any, size: int = 256) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= size
        and value.isprintable()
        and value == value.strip()
    )


def _stamp(value: Any) -> datetime:
    if isinstance(value, str):
        value = datetime.fromisoformat(value)
    if not isinstance(value, datetime) or value.utcoffset() is None:
        raise ValueError("adapter_evidence_time")
    return value.astimezone(UTC)


def validate_cursor(cursor: str | None) -> None:
    if cursor is not None and (
        not isinstance(cursor, str)
        or not cursor.strip()
        or "\x00" in cursor
        or len(cursor.encode()) > 4096
    ):
        raise ValueError("adapter_evidence_cursor")


def _records(
    page: SourceEvidencePage, connector_id: str, limit: int
) -> Iterator[tuple[dict[str, Any], str, datetime, datetime]]:
    if (
        not isinstance(page, SourceEvidencePage)
        or page.connector_id != connector_id
        or not all(_text(getattr(page, field), 128) for field in _SCOPE)
        or page.connector_id.startswith(("ta-", "trusted-audit:"))
        or page.source_product
        in {"trusted_audit", "account_audit", "business_audit", "upload_audit"}
        or page.schema_version not in {"1", "2"}
        or type(page.has_more) is not bool
        or page.has_more != (page.next_cursor is not None)
        or type(limit) is not int
        or not 1 <= limit <= 1000
        or not isinstance(page.records_by_source, dict)
        or len(page.records_by_source) > 1000
    ):
        raise ValueError("adapter_evidence_page")
    validate_cursor(page.next_cursor)
    remaining = limit
    for source, rows in page.records_by_source.items():
        if not _text(source, 64) or not isinstance(rows, list) or len(rows) > remaining:
            raise ValueError("adapter_evidence_size")
        remaining -= len(rows)
        for record in rows:
            if not isinstance(record, dict) or not _text(record.get("record_id")):
                raise ValueError("adapter_evidence_record")
            for key in record:
                if (
                    not isinstance(key, str)
                    or key.lower() in _RESERVED
                    or (key.lower() in _SCOPE and record[key] != getattr(page, key.lower()))
                ):
                    raise ValueError("adapter_evidence_identity")
            channel = record.get("channel", source)
            if not isinstance(channel, str) or channel.lower() not in _CHANNELS:
                raise ValueError("adapter_evidence_channel")
            if "withdrawn" in record and type(record["withdrawn"]) is not bool:
                raise ValueError("adapter_evidence_withdrawal")
            stamp = _stamp(record.get("source_updated_at"))
            logged = _stamp(record.get("logged_at"))
            if "occurred_at" in record and _stamp(record["occurred_at"]) != logged:
                raise ValueError("adapter_evidence_time")
            yield record, channel.lower(), stamp, logged


def validate_telemetry(page: SourceEvidencePage, *, connector_id: str, limit: int) -> None:
    """SDK 边界检查整页，不在此处构建第二份待持久化模型。"""
    for _ in _records(page, connector_id, limit):
        pass


def normalize_telemetry(page: SourceEvidencePage, *, connector_id: str, limit: int) -> SourcePage:
    """只用变更戳推进断点。发生时间用于调查窗口，允许更正早期历史记录。"""
    result = SourcePage(
        object_kind=SourceObjectKind.LOG,
        connector_id=connector_id,
        schema_version=page.schema_version,
        next_cursor=page.next_cursor,
        has_more=page.has_more,
    )
    for record, channel, stamp, logged in _records(page, connector_id, limit):
        kind = SourceObjectKind.ASSET if channel == "asset" else SourceObjectKind.LOG
        encoded = orjson.dumps(
            dict(record, channel=channel, source_updated_at=stamp, logged_at=logged),
            option=orjson.OPT_SORT_KEYS,
        )
        payload = orjson.loads(encoded)
        ref = SourceReference(
            source_kind=kind,
            source_product=page.source_product,
            source_tenant_id=page.source_tenant_id,
            connector_id=connector_id,
            source_object_id=record["record_id"],
            source_object_type=TELEMETRY_TYPE,
            source_status_raw="indexed",
            source_updated_at=stamp,
            schema_version=page.schema_version,
            raw_payload_hash=hashlib.sha256(encoded).hexdigest(),
        )
        result.items.append(
            SourceAsset(reference=ref, raw_payload=payload, normalized=payload)
            if kind is SourceObjectKind.ASSET
            else SourceLog(reference=ref, raw_payload=payload, normalized=payload, logged_at=logged)
        )
    return result
