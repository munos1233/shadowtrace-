"""外部适配包的主动补证边界。来源对象查询及处置授权均不隐含调查工具。"""

from __future__ import annotations

import asyncio
import inspect
import math
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from types import MappingProxyType
from typing import Any, cast

import orjson
from celery.exceptions import SoftTimeLimitExceeded

from app.adapters import extension
from app.adapters.sdk import (
    ADAPTER_OBSERVATION,
    AdapterV1,
    ConnectorStatus,
    EvidencePage,
    EvidenceQuery,
    EvidenceQueryRequest,
    EvidenceRecord,
    SourceObjectKind,
    SourceReference,
)
from app.agents.evidence_tools import EVIDENCE_QUERY_ORDER
from app.core.errors import GuardrailViolationError
from app.core.sanitization import redact_sensitive_text
from app.models.ids import new_call_id

_STALE_AFTER = timedelta(hours=1)
_QUERY_TIMEOUT = 5.0
_SERVER_FIELDS = frozenset(
    {
        "channel",
        "logged_at",
        "timestamp",
        "record_id",
        "confidence",
        "is_conflict_seed",
        "source_ref",
        "source_references",
        *SourceReference.model_fields,
    }
)


def declared_queries(plugin: AdapterV1) -> tuple[str, ...]:
    """注册表只接收 EvidenceAgent 可解析的异步只读工具，不能覆盖处置操作。"""
    queries = plugin.evidence_queries
    if not isinstance(queries, tuple) or len(queries) > len(EVIDENCE_QUERY_ORDER):
        raise ValueError("adapter_query_declarations")
    names: set[str] = set()
    for item in queries:
        if (
            not isinstance(item, EvidenceQuery)
            or item.tool_name not in EVIDENCE_QUERY_ORDER
            or item.tool_name in names
            or not inspect.iscoroutinefunction(item.query)
            or (
                item.health is not None
                and (not callable(item.health) or inspect.iscoroutinefunction(item.health))
            )
        ):
            raise ValueError("adapter_query_declaration")
        inspect.signature(item.query).bind(None)
        if item.health is not None:
            inspect.signature(item.health).bind()
        names.add(item.tool_name)
    return tuple(name for name in EVIDENCE_QUERY_ORDER if name in names)


def _valid_text(value: Any, limit: int = 256) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and value.isprintable()
        and value == value.strip()
        and value == redact_sensitive_text(value)
    )


def available_queries(plugin: AdapterV1, ref: Any | None = None) -> tuple[str, ...]:
    """全站和逐事件共用健康判定。即使主机在线，过期的单项声明也不可派发。"""
    if ref is not None:
        kind = (
            ref.get("source_kind") if isinstance(ref, dict) else getattr(ref, "source_kind", None)
        )
        object_id = (
            ref.get("source_object_id")
            if isinstance(ref, dict)
            else getattr(ref, "source_object_id", None)
        )
        if (
            not extension.matches(plugin.scope, ref)
            or kind not in plugin.object_kinds
            or kind not in (SourceObjectKind.INCIDENT, SourceObjectKind.ALERT)
            or not _valid_text(object_id)
        ):
            return ()
    if not plugin.evidence_queries or extension.health(plugin).source is not ConnectorStatus.ONLINE:
        return ()
    enabled = {
        item.tool_name
        for item in plugin.evidence_queries
        if item.health is None
        or extension.read_health(item.health).source is ConnectorStatus.ONLINE
    }
    return tuple(name for name in EVIDENCE_QUERY_ORDER if name in enabled)


def _request(plugin: AdapterV1, tool_name: str, params: dict[str, Any]) -> EvidenceQueryRequest:
    from app.services.evidence_projection import get_evidence_query_scope
    from app.services.safe_tool_projection import DEFAULT_MAX_RECORDS
    from app.tools.inputs import TOOL_INPUT_MODELS

    trusted = get_evidence_query_scope()
    scope = plugin.scope
    connector = trusted.source_connector_id
    source_id = trusted.source_object_id
    if (
        not _valid_text(trusted.event_id)
        or not _valid_text(trusted.publication, 512)
        or trusted.source_kind not in (SourceObjectKind.INCIDENT, SourceObjectKind.ALERT)
        or trusted.source_kind not in plugin.object_kinds
        or trusted.source_tenant_id != scope.source_tenant_id
        or trusted.source_product != scope.source_product
        or connector != scope.connector_id
        or connector not in trusted.connector_ids
        or source_id is None
        or not _valid_text(source_id)
    ):
        raise GuardrailViolationError("adapter_query_scope", error_code="guardrail_violation")

    try:
        parsed = TOOL_INPUT_MODELS[tool_name].model_validate(params)
    except (ValueError, TypeError):
        raise ValueError("adapter_query_input") from None
    fields = parsed.model_dump(exclude_none=True)
    window = fields.pop("time_range", {})
    start, end = window.get("start"), window.get("end")
    cursor = fields.pop("cursor", None)
    limit = fields.pop("limit")
    if (
        not fields
        or not all(_valid_text(value) for value in fields.values())
        or (cursor is not None and not _valid_text(cursor, 512))
        or (start is not None and (start.utcoffset() is None or end.utcoffset() is None))
    ):
        raise ValueError("adapter_query_input")
    return EvidenceQueryRequest(
        scope,
        SourceObjectKind(trusted.source_kind),
        source_id,
        tool_name,
        MappingProxyType(fields),
        start,
        end,
        min(limit, DEFAULT_MAX_RECORDS),
        cursor,
    )


def _record(
    request: EvidenceQueryRequest, record: EvidenceRecord, synced_at: datetime
) -> tuple[dict[str, Any], SourceReference]:
    from app.services.evidence_projection import ProjectionSource, _eligible_for_source
    from app.services.evidence_safe_projection import sanitize_evidence_raw_data

    if not isinstance(record, EvidenceRecord) or not isinstance(record.reference, SourceReference):
        raise ValueError("adapter_query_record")
    ref, at, fields = record.reference, record.logged_at, record.fields
    kind = (
        SourceObjectKind.ASSET if request.tool_name == "query_asset_info" else SourceObjectKind.LOG
    )
    if (
        not extension.matches(request.scope, ref)
        or ref.source_kind is not kind
        or ref.parent_source_object_id != request.source_object_id
        or not _valid_text(ref.source_object_id)
        or ref.source_object_type in {"trusted-audit-v1", ADAPTER_OBSERVATION}
        or (ref.source_object_type is not None and not _valid_text(ref.source_object_type))
        or ref.schema_version not in ("1", "2")
        or at.utcoffset() is None
        or at > synced_at
        or (request.start_at is not None and at < request.start_at)
        or (request.end_at is not None and at > request.end_at)
        or (ref.source_updated_at is not None and not at <= ref.source_updated_at <= synced_at)
    ):
        raise ValueError("adapter_query_record_scope")

    if not isinstance(fields, Mapping) or len(fields) > 48:
        raise ValueError("adapter_query_fields")
    for key, value in fields.items():
        if (
            not _valid_text(key, 64)
            or key.lower() in _SERVER_FIELDS
            or (value is not None and not isinstance(value, str | bool | int | float))
            or (isinstance(value, str) and len(value) > 4096)
            or (isinstance(value, float) and not math.isfinite(value))
        ):
            raise ValueError("adapter_query_fields")

    # 只复制受控引用字段。外部游标、并发令牌、厂商原始响应均不进入证据描述。
    domain = cast(ProjectionSource, request.tool_name.removeprefix("query_"))
    if not _eligible_for_source(domain, fields):
        raise ValueError("adapter_query_domain")
    public_ref = SourceReference(
        source_product=request.scope.source_product,
        source_tenant_id=request.scope.source_tenant_id,
        connector_id=request.scope.connector_id,
        source_kind=kind,
        source_object_id=ref.source_object_id,
        parent_source_object_id=request.source_object_id,
        source_object_type=ref.source_object_type,
        source_updated_at=ref.source_updated_at,
        schema_version=ref.schema_version,
    )
    raw = dict(fields, channel=domain, record_id=ref.source_object_id, logged_at=at.isoformat())
    if domain == "file_access" and "file" in raw:
        raw.setdefault("file_name", raw["file"])
    if domain == "dns" and "domain" in raw:
        raw.setdefault("query", raw["domain"])
    # 每一个请求条件都必须匹配，不能只匹配一端 IP 或从别的账号回填。
    for key, value in request.entity.items():
        actual = raw.get(key)
        if key == "host_id":
            if actual is None:
                actual = raw.get("hostname", raw.get("host"))
            raw.setdefault("hostname", actual)
        elif key == "domain" and actual is None:
            actual = raw.get("query")
        if actual != value:
            raise ValueError("adapter_query_entity")
    safe = sanitize_evidence_raw_data(request.tool_name, raw)
    if safe.get("record_id") != ref.source_object_id:
        raise ValueError("adapter_query_reference")
    return safe, public_ref


def _result(request: EvidenceQueryRequest, page: EvidencePage) -> dict[str, Any]:
    from app.services.evidence_projection import (
        DataFreshness,
        EvidenceCoverage,
        EvidenceQueryData,
        build_query_tool_result,
        confidence_for_query_data,
    )
    from app.services.safe_tool_projection import DEFAULT_MAX_TOTAL_BYTES

    now = datetime.now(UTC)
    if (
        not isinstance(page, EvidencePage)
        or not isinstance(page.records, tuple)
        or len(page.records) > request.limit
        or page.synced_at.utcoffset() is None
        or page.synced_at > now
        or not isinstance(page.complete, bool)
        or (
            page.next_cursor is not None
            and (not _valid_text(page.next_cursor, 512) or page.next_cursor == request.cursor)
        )
    ):
        raise ValueError("adapter_query_page")
    rows, refs = [], []
    seen: set[str] = set()
    remaining = DEFAULT_MAX_TOTAL_BYTES
    for record in page.records:
        row, ref = _record(request, record, page.synced_at)
        remaining -= len(orjson.dumps(row)) + len(ref.model_dump_json().encode())
        if remaining < 0 or ref.source_object_id in seen:
            raise ValueError("adapter_query_page")
        seen.add(ref.source_object_id)
        rows.append(row)
        refs.append(ref)

    reasons = []
    if not rows:
        reasons.append("adapter_query_empty")
    if not page.complete or page.next_cursor is not None:
        reasons.append("adapter_query_partial")
    stale = now - page.synced_at > _STALE_AFTER
    if stale:
        reasons.append("adapter_query_stale")
    domain = request.tool_name.removeprefix("query_")
    data = EvidenceQueryData(
        records=rows,
        source_references=refs,
        data_freshness=DataFreshness(
            state="missing" if not rows else "stale" if stale else "fresh",
            latest_record_at=max((row.logged_at for row in page.records), default=None),
            last_sync_at=page.synced_at,
            stale_after_seconds=int(_STALE_AFTER.total_seconds()),
        ),
        coverage=EvidenceCoverage(
            state="missing" if not rows else "partial" if reasons else "complete",
            requested_sources=[domain],
            available_sources=[domain] if rows else [],
            reasons=reasons,
        ),
        degraded=bool(reasons),
        watermark=None,
        next_cursor=page.next_cursor,
    )
    result = build_query_tool_result(
        call_id=new_call_id(),
        tool_name=request.tool_name,
        data=data,
        confidence=confidence_for_query_data(data),
    )
    if len(orjson.dumps(result["data"])) > DEFAULT_MAX_TOTAL_BYTES:
        raise ValueError("adapter_query_page")
    result["provider_name"] = request.scope.source_product
    return result


async def execute_query(
    plugin: AdapterV1, tool_name: str, params: dict[str, Any]
) -> dict[str, Any]:
    """每次调用均复核健康和实际授权范围。拒绝不合规的整页，外部异常不透传。"""
    if tool_name not in available_queries(plugin):
        raise ValueError("adapter_query_unavailable")
    request = _request(plugin, tool_name, params)
    item = next(q for q in plugin.evidence_queries if q.tool_name == tool_name)
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _QUERY_TIMEOUT
    try:
        async with asyncio.timeout_at(deadline):
            page = await item.query(request)
        # 扩展可能在关闭外部连接时消化取消信号，迟到的结果仍不能算成功。
        if loop.time() >= deadline:
            raise TimeoutError
    except SoftTimeLimitExceeded:
        raise
    except TimeoutError:
        raise TimeoutError("adapter_query_timeout") from None
    except Exception:
        raise ValueError("adapter_query_failed") from None
    if tool_name not in available_queries(plugin):
        raise ValueError("adapter_query_unavailable")
    try:
        return _result(request, page)
    except SoftTimeLimitExceeded:
        raise
    except Exception:
        raise ValueError("adapter_query_invalid_result") from None
