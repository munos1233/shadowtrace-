"""按事件的授权来源精确筛选。案件接管后仍沿主观察匹配，不从弱上下文推断归属。"""

from sqlalchemy import String, and_, any_, case, func, literal, or_, select, true
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import aliased

from app.adapters.contracts import get_parameter_view_port, get_telemetry_evidence_port
from app.core.probe_access import PROBE_PRODUCTS
from app.db.models import SecurityEvent as Event
from app.db.models import SourceEventLink as Link
from app.db.models import SourceObject as Source


def _anchors(tenant, devices, device):
    ref = Event.creation_source_ref
    current = Source.normalized[("attributes", "raw_alert_snapshot")]
    # 首版保留老产品缺字段的兼容性。后续版本必须有可追溯到该来源的新帧。
    revision = and_(
        Source.current_state_version > 1,
        current["deviceId"].astext == Source.connector_id,
        func.coalesce(current[("execRevision", "rootId")].astext, current["eventId"].astext)
        == Source.source_object_id,
        current["timestampMs"].astext
        == func.round(func.extract("epoch", Source.current_source_updated_at) * 1000).cast(String),
        Source.normalized["source_event_name"].astext.is_distinct_from("RANSOMWARE_ACTIVITY"),
    )
    query = (
        select(Event.event_id)
        .select_from(Event)
        .join(Link, Link.event_id == Event.event_id)
        .join(Source, Source.source_record_id == Link.source_record_id)
        .where(
            Source.source_product.in_(PROBE_PRODUCTS),
            Source.source_tenant_id == tenant,
            Source.source_kind == "alert",
            *(
                ref[key].astext == getattr(Source, key)
                for key in (
                    "source_tenant_id",
                    "source_product",
                    "connector_id",
                    "source_kind",
                    "source_object_id",
                )
            ),
            Source.normalized["withdrawn"].astext.is_distinct_from("true"),
            or_(
                and_(
                    Source.current_state_version == 1,
                    or_(
                        Source.raw_payload["deviceId"].astext.is_(None),
                        Source.raw_payload["deviceId"].astext == Source.connector_id,
                    ),
                ),
                revision,
            ),
        )
    )
    if devices is not None:
        query = query.where(Source.connector_id.in_(devices))
    if device:
        query = query.where(Source.connector_id == device)
    return query


async def _representatives(db, anchors, asset):
    # 每个窗口只展开明示的至多十二个引用，按来源唯一键点查。命中后仍复用时间线的完整校验。
    other = aliased(Source)
    ids = Source.raw_payload[("payload", "representativeIds")]
    empty = literal([], type_=JSONB)
    values = case((func.jsonb_typeof(ids) == "array", ids), else_=empty)
    bounded = case((func.jsonb_array_length(values) <= 12, values), else_=empty)
    refs = func.jsonb_array_elements_text(bounded).table_valued("value").lateral()
    query = (
        anchors.add_columns(Source, other)
        .join_from(Source, refs, true())
        .join_from(
            refs,
            other,
            and_(
                other.source_tenant_id == Source.source_tenant_id,
                other.source_product == Source.source_product,
                other.connector_id == Source.connector_id,
                other.source_kind == Source.source_kind,
                other.source_object_id == refs.c.value,
            ),
        )
        .where(
            Source.normalized["source_event_name"].astext == "RANSOMWARE_ACTIVITY",
            Source.current_state_version == 1,
            other.current_state_version == 1,
            other.normalized["withdrawn"].astext.is_distinct_from("true"),
            or_(
                other.raw_payload[("payload", "filePath")].astext == asset,
                other.raw_payload[("payload", "fromPath")].astext == asset,
            ),
        )
        .execution_options(yield_per=64)
    )
    matches = set()
    async for eid, anchor, row in await db.stream(query):
        if eid not in matches and get_telemetry_evidence_port().ransomware_referenced_path(
            anchor, row, asset
        ):
            matches.add(eid)
    return matches


async def facets(db, tenant, devices, device, rule, asset):
    if not rule and not (asset and asset.startswith("/")):
        return None
    anchors = _anchors(tenant, devices, device)
    fields = Source.normalized
    conditions = []
    columns = []
    if rule:
        match = or_(
            *(fields[k].astext == rule for k in ("rule_id", "ioc_rule_id", "chain_rule_id"))
        )
        if rule == "ransomware_activity":
            match |= and_(
                fields["source_event_name"].astext == "RANSOMWARE_ACTIVITY",
                fields["ransomware_batch"].astext.op("~")("^[0-9]{13}:[0-9a-f]{64}$"),
            )
        conditions.append(match)
        columns.append(match.label("rule_match"))
    if asset and asset.startswith("/"):
        match = and_(
            fields["source_event_name"].astext.is_distinct_from(
                get_parameter_view_port().parameter_event_name
            ),
            fields["action"].astext.is_distinct_from("parameter_change"),
            Source.raw_payload[("source", "eventName")].astext.is_distinct_from(
                get_parameter_view_port().parameter_event_name
            ),
            *(
                ~func.coalesce(fields[k].astext, "").like("A5:PARAM:%")
                for k in ("agg_key", "aggKey")
            ),
            or_(fields["file_path"].astext == asset, fields["path"].astext == asset),
        )
        ids = await _representatives(db, anchors, asset)
        if ids:
            match |= Event.event_id == any_(literal(sorted(ids), type_=ARRAY(String)))
        conditions.append(match)
        columns.append(match.label("asset_match"))
    return anchors.add_columns(*columns).where(or_(*conditions)).cte("searchable_events")
