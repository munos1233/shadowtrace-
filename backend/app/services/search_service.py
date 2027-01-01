"""Full-text search service with OpenSearch / ILIKE dual-path (ISSUE-084).

When ``OPENSEARCH_ENABLED=true`` and the OpenSearch cluster is reachable,
queries are routed to OpenSearch with highlighting.  Otherwise the service
falls back to PostgreSQL ``ILIKE`` across the three searchable tables and
sets ``degraded=True`` in the response.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from sqlalchemy import Text, cast, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.core.opensearch_client import (
    AUDIT_LOGS_SUFFIX,
    EVIDENCE_SUFFIX,
    TOOL_CALLS_SUFFIX,
    OpenSearchClient,
)
from app.db import models as orm
from app.models.search import (
    INDEX_AUDIT_LOGS,
    INDEX_EVIDENCE,
    INDEX_TOOL_CALLS,
    VALID_SEARCH_SCOPES,
    SearchResponse,
    SearchResultItem,
)
from app.services.business_scope import Scope, action_filter, event_filter

logger = logging.getLogger(__name__)

# Evidence is searchable via ILIKE but not dual-written to OpenSearch yet.
# Dual-write for shadowtrace-evidence is deferred to a follow-up Issue.
_OS_INDEXED_SCOPES = frozenset({"tool-calls", "audit-logs"})

# Cap for merging OpenSearch + ILIKE evidence hits in scope=all hybrid mode (P2).
_HYBRID_FETCH_CAP = 10_000

# Map scope → OpenSearch index suffix and ORM table info for the fallback.
_SCOPE_CONFIG: dict[str, dict[str, Any]] = {
    "tool-calls": {
        "os_suffix": TOOL_CALLS_SUFFIX,
        "os_index": INDEX_TOOL_CALLS,
        "fallback_table_name": "tool_call_log",
        "orm_model": orm.ToolCallLog,
        "text_cols": ["tool_name", "tool_category", "error_detail"],
        "jsonb_cols": ["parameters", "result"],
        "doc_id_col": "call_id",
        "event_id_col": "event_id",
        "timestamp_col": "completed_at",
        "summary_fields": ["tool_name", "status"],
    },
    "audit-logs": {
        "os_suffix": AUDIT_LOGS_SUFFIX,
        "os_index": INDEX_AUDIT_LOGS,
        "fallback_table_name": "event_audit_log",
        "orm_model": orm.EventAuditLog,
        "text_cols": ["from_status", "to_status", "operator", "reason"],
        "jsonb_cols": [],
        "doc_id_col": "id",
        "event_id_col": "event_id",
        "timestamp_col": "created_at",
        "summary_fields": ["to_status", "reason"],
    },
    "evidence": {
        "os_suffix": EVIDENCE_SUFFIX,
        "os_index": INDEX_EVIDENCE,
        "fallback_table_name": "evidence",
        "orm_model": orm.Evidence,
        "text_cols": ["source", "evidence_type", "description", "mitre_technique"],
        # ISSUE-269: never ILIKE against raw_data (secret side-channel / legacy blobs).
        "jsonb_cols": ["related_entities"],
        "doc_id_col": "evidence_id",
        "event_id_col": "event_id",
        "timestamp_col": "created_at",
        "summary_fields": ["description", "evidence_type"],
    },
}


class SearchService:
    """Dual-path search: OpenSearch when enabled, PostgreSQL ILIKE otherwise."""

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        opensearch: OpenSearchClient | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._os = opensearch

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    async def search(
        self,
        q: str,
        scope: str = "all",
        page: int = 1,
        page_size: int = 20,
        *,
        source_scope: Scope = None,
    ) -> SearchResponse:
        """Full-text search across audit logs, tool calls, and/or evidence.

        Args:
            q: The search query string (1-500 chars).
            scope: ``tool-calls`` | ``audit-logs`` | ``evidence`` | ``all``.
            page: 1-indexed page number.
            page_size: Results per page (1-100).

        Returns:
            ``SearchResponse`` with results and pagination metadata.
        """
        if scope not in VALID_SEARCH_SCOPES:
            raise ValueError(
                f"Invalid search scope {scope!r}. Must be one of: "
                + ", ".join(sorted(VALID_SEARCH_SCOPES))
            )
        if not q or not q.strip():
            return SearchResponse(degraded=not self._os_enabled)

        query = q.strip()
        # 索引文档不携带最新合并证据的完整授权范围。受限身份在关系库内完成过滤、计数和分页。
        if source_scope is not None:
            return await self._search_ilike(
                query, scope, page, page_size, source_scope=source_scope
            )

        # Evidence has no OpenSearch dual-write yet — always use ILIKE.
        if scope == "evidence":
            return await self._search_ilike(query, scope, page, page_size)

        # Try OpenSearch path first.
        if self._os_enabled and self._os is not None:
            try:
                if scope == "all":
                    return await self._search_all_hybrid(query, page, page_size)
                return await self._search_opensearch(query, scope, page, page_size)
            except Exception:
                logger.warning("OpenSearch search failed; falling back to ILIKE", exc_info=True)

        return await self._search_ilike(query, scope, page, page_size)

    # ------------------------------------------------------------------ #
    # OpenSearch path
    # ------------------------------------------------------------------ #

    @property
    def _os_enabled(self) -> bool:
        settings = get_settings()
        return settings.opensearch_enabled

    async def _search_opensearch(
        self, query: str, scope: str, page: int, page_size: int
    ) -> SearchResponse:
        assert self._os is not None
        suffixes = self._resolve_os_suffixes(scope)
        raw = await self._os.search(query, suffixes, page=page, page_size=page_size)
        hits = raw.get("hits", {})
        total: int = (
            hits.get("total", {}).get("value", 0)
            if isinstance(hits.get("total"), dict)
            else int(hits.get("total", 0))
        )

        items: list[SearchResultItem] = []
        for hit in hits.get("hits", []):
            source = hit.get("_source", {})
            highlight_dict: dict[str, list[str]] = hit.get("highlight", {})
            # Pick the first highlight fragment across all fields.
            highlight_str = ""
            for frags in highlight_dict.values():
                if frags:
                    highlight_str = frags[0]
                    break

            os_index: str = hit.get("_index", "")
            doc_id: str = str(hit.get("_id", ""))
            event_id = source.get("event_id")
            summary = self._build_source_summary(os_index, source)

            items.append(
                SearchResultItem(
                    index=os_index,
                    doc_id=doc_id,
                    highlight=highlight_str,
                    source_summary=summary,
                    event_id=event_id,
                    occurred_at=self._coerce_datetime(
                        source.get("completed_at")
                        or source.get("created_at")
                        or source.get("started_at")
                    ),
                    extra=source,
                )
            )

        return SearchResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            degraded=False,
        )

    async def _search_all_hybrid(self, query: str, page: int, page_size: int) -> SearchResponse:
        """OpenSearch for tool/audit indices; ILIKE for evidence (no dual-write yet)."""
        os_part = await self._search_opensearch(
            query,
            "all",
            page=1,
            page_size=_HYBRID_FETCH_CAP,
        )
        evidence_part = await self._search_ilike(
            query,
            "evidence",
            page=1,
            page_size=_HYBRID_FETCH_CAP,
        )
        merged = list(os_part.items) + list(evidence_part.items)
        merged.sort(
            key=lambda item: (
                item.occurred_at is not None,
                item.occurred_at or datetime.min.replace(tzinfo=None),
            ),
            reverse=True,
        )
        total = len(merged)
        offset = (page - 1) * page_size
        page_items = merged[offset : offset + page_size]
        # Evidence hits always come from ILIKE until dual-write lands (ISSUE-084).
        degraded = len(evidence_part.items) > 0
        return SearchResponse(
            items=page_items,
            total=total,
            page=page,
            page_size=page_size,
            degraded=degraded,
        )

    # ------------------------------------------------------------------ #
    # ILIKE fallback path
    # ------------------------------------------------------------------ #

    async def _search_ilike(
        self, query: str, scope: str, page: int, page_size: int, *, source_scope: Scope = None
    ) -> SearchResponse:
        """PostgreSQL ILIKE search across relevant tables.

        Each table is queried independently with ``ILIKE`` on text columns
        and ``::text`` casts for JSONB columns.  Results are combined, sorted
        by timestamp descending, and paginated in memory (P2 degraded-path limit).
        """
        pattern = f"%{query}%"
        scopes = self._resolve_fallback_scopes(scope)
        scoped_total = 0
        all_rows: list[tuple[str, str, str | None, datetime | None, dict[str, Any], str]] = []

        async with self._session_factory() as session:
            for scope_key in scopes:
                cfg = _SCOPE_CONFIG[scope_key]
                model = cfg["orm_model"]
                doc_id_col = cfg["doc_id_col"]
                event_id_col = cfg["event_id_col"]
                ts_col = cfg["timestamp_col"]
                table_name = cfg["fallback_table_name"]

                # Build ILIKE conditions.
                conditions: list[Any] = []
                for col_name in cfg["text_cols"]:
                    col = getattr(model, col_name, None)
                    if col is not None:
                        conditions.append(col.ilike(pattern))
                for col_name in cfg["jsonb_cols"]:
                    col = getattr(model, col_name, None)
                    if col is not None:
                        conditions.append(cast(col, Text).ilike(pattern))

                if not conditions:
                    continue

                # Derive doc_id expression (int ids need casting).
                doc_id_attr = getattr(model, doc_id_col)
                doc_id_expr = cast(doc_id_attr, Text) if doc_id_col == "id" else doc_id_attr
                event_id_col_attr = getattr(model, event_id_col) if event_id_col else None
                ts_col_attr = getattr(model, ts_col) if ts_col else None
                summary_fields: list[str] = cfg.get("summary_fields", [])

                # Build columns tuple dynamically to satisfy mypy.
                select_cols: list[Any] = [doc_id_expr]
                if event_id_col_attr is not None:
                    select_cols.append(event_id_col_attr)
                if ts_col_attr is not None:
                    select_cols.append(ts_col_attr)
                for col_name in summary_fields:
                    col = getattr(model, col_name, None)
                    if col is not None:
                        select_cols.append(col)
                select_cols.append(func.count().over().label("_total"))

                stmt = (
                    select(*select_cols)
                    .where(or_(*conditions))
                    .order_by(
                        ts_col_attr.desc().nullslast()
                        if ts_col_attr is not None
                        else doc_id_expr.asc()
                    )
                )

                if source_scope is not None:
                    if event_id_col_attr is None:
                        continue
                    stmt = stmt.where(
                        event_id_col_attr.in_(
                            select(orm.SecurityEvent.event_id).where(event_filter(source_scope))
                        )
                    )
                    if model is orm.ToolCallLog:
                        stmt = stmt.where(
                            model.action_id.is_(None)
                            | select(1)
                            .where(
                                orm.Action.event_id == model.event_id,
                                orm.Action.action_id == model.action_id,
                                action_filter(source_scope),
                            )
                            .correlate(model)
                            .exists()
                        )
                    # 每类候选最多取到目标页尾，窗口计数仍覆盖全部可见行。
                    stmt = stmt.order_by(doc_id_expr).limit(page * page_size)
                result = await session.execute(stmt)
                rows = result.all()
                if source_scope is not None and rows:
                    scoped_total += int(rows[0][-1])
                for row in rows:
                    idx = 0
                    doc_id = str(row[idx])
                    idx += 1
                    event_id_val = (
                        str(row[idx]) if len(row) > idx and row[idx] is not None else None
                    )
                    idx += 1
                    ts_val = row[idx] if len(row) > idx and row[idx] is not None else None
                    idx += 1
                    field_values: dict[str, Any] = {}
                    for col_name in summary_fields:
                        if len(row) > idx:
                            field_values[col_name] = row[idx]
                            idx += 1
                    summary = self._build_fallback_summary(table_name, doc_id, field_values)
                    all_rows.append(
                        (
                            table_name,
                            doc_id,
                            event_id_val,
                            ts_val,
                            field_values,
                            summary,
                        )
                    )

        # Sort combined results by timestamp descending, then paginate.
        all_rows.sort(
            key=lambda r: (
                r[3] is not None,
                r[3] or datetime.min.replace(tzinfo=None),
            ),
            reverse=True,
        )
        total = len(all_rows) if source_scope is None else scoped_total
        offset = (page - 1) * page_size
        page_rows = all_rows[offset : offset + page_size]

        items: list[SearchResultItem] = []
        for table_name, doc_id, event_id, ts, extra, summary in page_rows:
            items.append(
                SearchResultItem(
                    index=table_name,
                    doc_id=doc_id,
                    highlight="",  # No highlighting in ILIKE fallback.
                    source_summary=summary,
                    event_id=event_id,
                    occurred_at=ts,
                    extra=extra,
                )
            )

        return SearchResponse(
            items=items,
            total=total,
            page=page,
            page_size=page_size,
            degraded=True,
        )

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #

    def _resolve_os_suffixes(self, scope: str) -> list[str]:
        if scope == "all":
            return [TOOL_CALLS_SUFFIX, AUDIT_LOGS_SUFFIX]
        if scope not in _OS_INDEXED_SCOPES:
            return []
        cfg = _SCOPE_CONFIG.get(scope)
        return [cfg["os_suffix"]] if cfg else []

    def _resolve_fallback_scopes(self, scope: str) -> list[str]:
        if scope == "all":
            return ["tool-calls", "audit-logs", "evidence"]
        return [scope] if scope in _SCOPE_CONFIG else []

    def _build_source_summary(self, index: str, source: dict[str, Any]) -> str:
        """Build a one-line summary from an OpenSearch hit source."""
        if TOOL_CALLS_SUFFIX in index:
            tool = source.get("tool_name", "?")
            status = source.get("status", "?")
            return f"[工具调用] {tool} ({status})"
        if AUDIT_LOGS_SUFFIX in index:
            to_status = source.get("to_status") or "?"
            reason = source.get("reason") or ""
            snippet = reason[:80] + "…" if len(reason) > 80 else reason
            return f"[审计] →{to_status} {snippet}".strip()
        if EVIDENCE_SUFFIX in index:
            desc = source.get("description") or source.get("evidence_type", "?")
            snippet = desc[:80] + "…" if len(desc) > 80 else desc
            return f"[证据] {snippet}"
        return ""

    def _build_fallback_summary(
        self,
        table_name: str,
        doc_id: str,
        fields: dict[str, Any] | None = None,
    ) -> str:
        """One-line summary for ILIKE fallback results."""
        if fields:
            if table_name == "tool_call_log":
                tool = fields.get("tool_name") or "?"
                status = fields.get("status") or "?"
                return f"[工具调用] {tool} ({status})"
            if table_name == "event_audit_log":
                to_status = fields.get("to_status") or "?"
                reason = str(fields.get("reason") or "")
                snippet = reason[:80] + "…" if len(reason) > 80 else reason
                return f"[审计] →{to_status} {snippet}".strip()
            if table_name == "evidence":
                desc = fields.get("description") or fields.get("evidence_type") or "?"
                snippet = str(desc)
                snippet = snippet[:80] + "…" if len(snippet) > 80 else snippet
                return f"[证据] {snippet}"
        labels = {
            "tool_call_log": "工具调用",
            "event_audit_log": "审计日志",
            "evidence": "证据",
        }
        label = labels.get(table_name, table_name)
        return f"[{label}] {doc_id}"

    @staticmethod
    def _coerce_datetime(value: Any) -> datetime | None:
        if value is None:
            return None
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            try:
                return datetime.fromisoformat(value.replace("Z", "+00:00"))
            except (ValueError, TypeError):
                return None
        return None
