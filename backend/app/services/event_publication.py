"""事件发布使用当前有效事实。原始引用与投递水位独立保存。"""

from __future__ import annotations

import hashlib
from typing import Any

import orjson
from sqlalchemy import select, text, tuple_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.adapters.contracts import get_parameter_view_port
from app.db import models as orm
from app.models.entities import EntitySet
from app.models.enums import SourceObjectKind
from app.models.source import SourceReference
from app.services.analysis_admission import signal_issue
from app.services.entity_validator import validate_entity_set
from app.services.source_entity_enricher import enrich_entities_from_source


async def lock_source_families(session: AsyncSession, ref: SourceReference, *ids: str) -> None:
    """父对象和支持日志可能在不同连接器首次到达，此时还没有事件行可以加锁。"""
    if session.get_bind().dialect.name != "postgresql":
        return
    keys = {
        int.from_bytes(
            hashlib.sha256(
                orjson.dumps(["source-publication", ref.source_product, ref.source_tenant_id, key])
            ).digest()[:8],
            "big",
            signed=True,
        )
        for key in ids
        if key
    }
    if keys:
        # 所有写入先按同样次序锁定对象组，再锁事件，最后锁来源。
        await session.execute(
            text(
                "SELECT pg_advisory_xact_lock(k) "
                "FROM unnest(CAST(:ids AS bigint[])) x(k) ORDER BY k"
            ),
            {"ids": sorted(keys)},
        )


def _ref(obj: orm.SourceObject) -> SourceReference:
    return SourceReference(
        source_kind=SourceObjectKind(obj.source_kind),
        source_product=obj.source_product,
        source_tenant_id=obj.source_tenant_id,
        connector_id=obj.connector_id,
        source_object_id=obj.source_object_id,
        source_object_type=obj.source_object_type,
        parent_source_object_id=obj.parent_source_object_id,
    )


async def parent_candidates(
    session: AsyncSession,
    scope: tuple[str, str],
    parent_ids: set[str],
) -> dict[str, dict[str, str]]:
    """同名父对象按完整连接器归属列举，不使用任意第一条结果。"""
    source = orm.SourceObject
    candidates: dict[str, dict[str, str]] = {}
    if parent_ids:
        for name, record_id, connector in await session.execute(
            select(source.source_object_id, source.source_record_id, source.connector_id).where(
                source.source_product == scope[0],
                source.source_tenant_id == scope[1],
                source.source_object_id.in_(parent_ids),
                source.source_kind.in_(
                    [SourceObjectKind.INCIDENT.value, SourceObjectKind.ALERT.value]
                ),
            )
        ):
            candidates.setdefault(name, {})[record_id] = connector
    return candidates


def owner(candidates: dict[str, str], connector: str) -> str | None:
    """优先同连接器，跨连接器只接受同租户同产品内唯一的父对象。"""
    local = [key for key, value in candidates.items() if value == connector]
    if local:
        return local[0] if len(local) == 1 else None
    return next(iter(candidates)) if len(candidates) == 1 else None


async def project_facts(
    session: AsyncSession,
    event: orm.SecurityEvent,
    primary: orm.SourceObject,
    snapshot: dict[str, Any],
) -> None:
    """按受信的引用及直接父子关系全量替换来源实体，撤回最后一条也可清空。"""
    refs = [SourceReference.model_validate(item) for item in event.source_reference_snapshots]
    scope = (primary.source_product, primary.source_tenant_id)
    primary_identity = _ref(primary).identity
    wanted = {
        ref.identity
        for ref in refs
        if ref.identity[:2] == scope
        and (ref.source_kind is not SourceObjectKind.INCIDENT or ref.identity == primary_identity)
    }
    parents = {
        identity[4]
        for identity in wanted
        if identity[3] in (SourceObjectKind.ALERT.value, SourceObjectKind.INCIDENT.value)
    }
    obj = orm.SourceObject
    # 不把外部原始载荷带进富化。只读取本事件的显式引用和单跳支持来源。
    direct_keys = tuple_(obj.connector_id, obj.source_kind, obj.source_object_id)
    direct = list(
        await session.scalars(
            select(obj)
            .options(defer(obj.raw_payload))
            .where(
                obj.source_product == scope[0],
                obj.source_tenant_id == scope[1],
                direct_keys.in_([identity[2:] for identity in wanted]),
            )
        )
    )
    by_id = {row.source_record_id: row for row in direct}
    if parents:
        connector = orm.SourceConnector
        children = list(
            await session.scalars(
                select(obj)
                .options(defer(obj.raw_payload))
                .join(connector, connector.connector_id == obj.connector_id)
                .where(
                    obj.source_product == scope[0],
                    obj.source_tenant_id == scope[1],
                    obj.parent_source_object_id.in_(parents),
                    obj.source_kind.in_([SourceObjectKind.LOG.value, SourceObjectKind.ASSET.value]),
                    connector.source_product == scope[0],
                    connector.connector_metadata["source_tenant_id"].astext == scope[1],
                    connector.connector_metadata["ingestion_adapter"].astext == event.source_type,
                )
            )
        )
        if children:
            candidates = await parent_candidates(session, scope, parents)
            for child in children:
                selected = owner(
                    candidates.get(child.parent_source_object_id or "", {}), child.connector_id
                )
                if selected and selected in by_id:
                    by_id[child.source_record_id] = child
    sources: list[tuple[SourceReference, dict[str, Any]]] = []
    digest = hashlib.sha256()
    pv = get_parameter_view_port()
    for record in sorted(by_id):
        source = by_id[record]
        ref = _ref(source)
        is_primary = source.source_record_id == primary.source_record_id
        fields = source.normalized or {}
        issue = signal_issue(fields)
        if issue == "source_closed" and not is_primary:
            continue
        if issue == "source_closed":
            snapshot["withdrawn"] = True
        elif issue == "weak_attribution":
            snapshot["evidence_complete"] = False
        if fields and issue != "source_closed":
            sources.append((ref, pv.safe_fields(fields)))
        # 水位、轮询时间、并发令牌仅用于乱序保护，不把纯传输变动算作新证据。
        digest.update(
            orjson.dumps(
                [
                    source.source_record_id,
                    is_primary,
                    source.current_source_disposition,
                    source.current_source_status_raw,
                    fields,
                ],
                option=orjson.OPT_SORT_KEYS,
            )
        )
    if event.title or event.description:
        digest.update(orjson.dumps([event.title, event.description]))
    event.evidence_digest = digest.hexdigest()
    event.published_source_version = primary.current_state_version
    event.raw_alert_snapshot = snapshot
    projected = enrich_entities_from_source(sources)
    validated = validate_entity_set(projected.entity_set, provenance="source").entity_set
    event.entities = validated.model_dump(mode="json") if validated != EntitySet() else {}
