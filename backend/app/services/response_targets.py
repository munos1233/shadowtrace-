"""把调查中的上下文与有来源依据的处置目标分开。"""

from __future__ import annotations

from app.models.disposition import SourceObjectLocator
from app.models.entities import EntitySet
from app.models.enums import SourceObjectKind
from app.models.source import SourceReference


def response_entities(
    entities: EntitySet,
    *,
    locator: SourceObjectLocator | None = None,
    snapshots: list[SourceReference] | None = None,
) -> EntitySet:
    """只接受本案的当前主记录和同一连接器明确关联的告警。

    日志、资产与文本提取仍参与调查。仅凭在场、同名或同一网络连接不能取得
    处置资格。旧的独立规则样本无任何来源信息，真实事件始终传入快照列表。
    """
    groups = EntitySet.model_fields
    if snapshots is not None:
        if locator is None:
            return EntitySet()
        scope = (locator.source_product, locator.source_tenant_id, locator.connector_id)
        allowed = {
            (ref.identity, ref.source_object_type)
            for ref in snapshots
            if ref.identity[:3] == scope
            and (
                ref.source_kind == SourceObjectKind.ALERT
                or (
                    ref.source_kind == SourceObjectKind.INCIDENT
                    and ref.source_object_id == locator.source_object_id
                    and locator.source_kind == SourceObjectKind.INCIDENT
                )
            )
        }
        primary = (*scope, locator.source_kind.value, locator.source_object_id)
        if (primary, locator.source_object_type) not in allowed:
            return EntitySet()
    else:
        allowed = None
        if not any(
            item.source_refs
            or item.attributes.get("source_kind")
            or item.attributes.get("provenance")
            for name in groups
            for item in getattr(entities, name)
        ):
            return entities

    result = EntitySet()
    for name in groups:
        for item in getattr(entities, name):
            attrs = item.attributes
            if attrs.get("provenance") != "source":
                continue
            if name == "ips" and str(attrs.get("normalized_field") or "").strip().lower() in {
                "src_ip",
                "source_ip",
            }:
                continue
            if any(
                ref.source_kind in (SourceObjectKind.INCIDENT, SourceObjectKind.ALERT)
                and attrs.get("source_kind") == ref.source_kind.value
                and (allowed is None or (ref.identity, ref.source_object_type) in allowed)
                for ref in item.source_refs
            ):
                getattr(result, name).append(item)
    return result
