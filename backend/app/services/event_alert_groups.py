"""Read-only, scoped event board. Group IDs locate a bucket; they never grant access."""

from __future__ import annotations

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, Field, model_validator
from sqlalchemy import (
    BigInteger,
    ColumnElement,
    String,
    Text,
    and_,
    case,
    cast,
    column,
    extract,
    false,
    func,
    literal,
    literal_column,
    null,
    or_,
    select,
    true,
    tuple_,
    union_all,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.contracts import get_operation_catalog_port, get_parameter_view_port
from app.core.probe_access import PROBE_PRODUCTS, event_scope_filter, probe_access_policy
from app.db.models import (
    ProbeTelemetryBucket,
    ProbeTelemetryBucketStat,
    ProbeTelemetryDirty,
    SourceEventLink,
    SourceObject,
)
from app.db.models import SecurityEvent as Event
from app.models.enums import EventStatus, EventType, FinalVerdict, Severity
from app.services import business_scope
from app.services.telemetry_board import telemetry_digest_expr, telemetry_key_columns

BUCKET_SECONDS = 600
Scope = business_scope.Scope
Category = Literal["alerts", "telemetry"]


def _is_empty_scope(scope: Scope) -> bool:
    return scope is not None and scope[1] is not None and not scope[1]


def _visible_event_filter(scope: Scope) -> Any:
    if scope is None:
        return true()
    if probe_access_policy() is not None and scope[1] is not None:
        return event_scope_filter(scope[0], scope[1])
    return business_scope.event_filter(scope)


def _visible_links(scope: Scope, status: EventStatus | None = None) -> Any:
    """来源与事件分别授权。只允许可见关联影响 ID、状态命中和是否属于遥测。"""
    links = (
        select(SourceEventLink.event_id)
        .join(Event, Event.event_id == SourceEventLink.event_id)
        .where(
            SourceEventLink.source_record_id == SourceObject.source_record_id,
            _visible_event_filter(scope),
        )
        .correlate(SourceObject)
    )
    return links.where(Event.status == status.value) if status is not None else links
_PER_DEVICE_LATERAL_LIMIT = 64
_SEVERITY_LEVELS = list(Severity)
_SEVERITY_RANK = {s.value: i for i, s in enumerate(_SEVERITY_LEVELS)}


def _encode_cursor(payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(token: str) -> dict[str, Any]:
    if not token or len(token) > 1024:
        raise ValueError("游标格式无效")
    padded = token + "=" * (-len(token) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception as exc:
        raise ValueError("游标格式无效") from exc
    if not isinstance(data, dict):
        raise ValueError("游标格式无效")
    return data


def _parse_iso(value: Any) -> datetime:
    if not isinstance(value, str) or not value or len(value) > 64:
        raise ValueError("游标时间无效")
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        raise ValueError("游标时间缺少时区")
    return parsed.astimezone(UTC)


def encode_raw_cursor(
    seen_at: datetime,
    source_object_id: str,
    source_record_id: str,
    snapshot_at: datetime | None,
) -> str:
    body: dict[str, Any] = {
        "t": seen_at.astimezone(UTC).isoformat(),
        "o": source_object_id,
        "r": source_record_id,
    }
    if snapshot_at is not None:
        body["s"] = snapshot_at.astimezone(UTC).isoformat()
    return _encode_cursor(body)


def decode_raw_cursor(token: str) -> tuple[datetime, str, str, datetime | None]:
    data = _decode_cursor(token)
    if not set(data).issubset({"t", "o", "r", "s"}) or not {"t", "o", "r"}.issubset(data):
        raise ValueError("原始来源游标字段无效")
    seen_at = _parse_iso(data["t"])
    oid = data["o"]
    rid = data["r"]
    if not isinstance(oid, str) or not oid or len(oid) > 512:
        raise ValueError("原始来源游标对象编号无效")
    if not isinstance(rid, str) or not rid or len(rid) > 512:
        raise ValueError("原始来源游标记录编号无效")
    snap = _parse_iso(data["s"]) if data.get("s") is not None else None
    return seen_at, oid, rid, snap


def encode_group_cursor(last_seen: datetime, group_digest: str) -> str:
    return _encode_cursor({"t": last_seen.astimezone(UTC).isoformat(), "d": group_digest})


def decode_group_cursor(token: str) -> tuple[datetime, str]:
    data = _decode_cursor(token)
    if set(data) != {"t", "d"}:
        raise ValueError("分组游标字段无效")
    last_seen = _parse_iso(data["t"])
    digest = data["d"]
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError("分组游标摘要无效")
    return last_seen, digest


class BoardFilters(BaseModel):
    page: int = Field(1, ge=1, le=10_000_000)
    page_size: int = Field(20, ge=1, le=100)
    status: EventStatus | None = None
    severity: Severity | None = None
    event_type: EventType | None = None
    start_time: AwareDatetime | None = None
    end_time: AwareDatetime | None = None

    @model_validator(mode="after")
    def check_range(self) -> BoardFilters:
        if self.start_time and self.end_time and self.start_time > self.end_time:
            raise ValueError("开始时间不能晚于结束时间")
        return self


class RawSourceFilters(BoardFilters):
    cursor: str | None = Field(None, max_length=1024)
    snapshot_at: AwareDatetime | None = None
    include_total: bool = False

    @model_validator(mode="after")
    def check_cursor(self) -> RawSourceFilters:
        if self.cursor is not None:
            decode_raw_cursor(self.cursor)
        return self


class GroupFilters(BoardFilters):
    category: Category = "alerts"
    cursor: str | None = Field(None, max_length=1024)
    include_total: bool = True

    @model_validator(mode="after")
    def check_group_cursor(self) -> GroupFilters:
        if self.cursor is not None:
            decode_group_cursor(self.cursor)
        return self


class AlertGroup(BaseModel):
    group_id: str
    tenant_id: str
    device_id: str
    source_product: str
    event_type: EventType
    event_name: str
    rule_id: str | None
    subject: str | None
    severity: Severity
    event_count: int
    boot_count: int = 0
    process_instance_count: int = 0
    open_count: int = 0
    representative_event_id: str | None = None
    occurrence_count: int
    first_seen: datetime
    last_seen: datetime
    clock_segment: str | None = None
    rule_revision: str | None = None
    gap_reason: str | None = None


class AlertGroupPage(BaseModel):
    category: Category
    bucket_seconds: int = BUCKET_SECONDS
    page: int
    page_size: int
    total: int | None = None
    has_more: bool = False
    next_cursor: str | None = None
    items: list[AlertGroup]


class BoardTotalResponse(BaseModel):
    total: int
    snapshot_at: datetime | None = None


class GroupMember(BaseModel):
    event_id: str
    title: str
    parameter_key: str | None = None
    parameter_batch: int | None = None
    parameter_sequence: int | None = None
    parameter_transition: str | None = None
    parameter_risk: str | None = None
    command_role: Literal["parent", "child", "single"] | None = None
    command_generation: str | None = None
    explicit_option: bool | None = None
    # 遥测没有案件状态。告警成员仍返回状态机状态。
    status: EventStatus | None = None
    severity: Severity
    seen_at: datetime
    occurrence_count: int


class RawSourceRecord(BaseModel):
    source_record_id: str
    source_object_id: str
    device_id: str
    source_product: str
    event_name: str
    event_type: str
    severity: str
    seen_at: datetime
    occurrence_count: int
    security_event_id: str | None = None


class RawSourcePage(BaseModel):
    page: int
    page_size: int
    total: int | None = None
    has_more: bool = False
    next_cursor: str | None = None
    snapshot_at: datetime | None = None
    items: list[RawSourceRecord]


class GroupMemberPage(BaseModel):
    page: int
    page_size: int
    total: int
    items: list[GroupMember]


def _project_field(column, key, value):
    if key not in {"agg_key", "title", "process_name", "pid", "uid", "bundle_name"}:
        return value
    parameter = or_(
        column["source_event_name"].astext == get_parameter_view_port().parameter_event_name,
        column["agg_key"].astext.like("A5:PARAM:%"),
        column["action"].astext == "parameter_change",
    )
    if key == "agg_key":
        # 仅保留新批次摘要，旧值也不能成为分组哈希输入。
        return case((and_(parameter, ~value.op("~")("^A5:PARAM:[a-f0-9]{64}$")), None), else_=value)
    return case(
        (parameter, get_parameter_view_port().redacted_title if key == "title" else None),
        else_=value,
    )


def _field(key: str) -> Any:
    # Frozen, allowlisted baseline from EventService, not the mutable source object.
    value = func.nullif(Event.raw_alert_snapshot[("normalized", key)].astext, "")
    return _project_field(Event.raw_alert_snapshot["normalized"], key, value)


def _is_alert() -> Any:
    # Audit/command receipts remain telemetry even if the underlying command was risky.
    return and_(
        _field("audit_only").is_distinct_from("true"),
        _field("source_event_name").is_distinct_from("COMMAND_EXECUTED"),
        or_(
            Event.severity.in_(("high", "critical")),
            Event.final_verdict == FinalVerdict.CONFIRMED_THREAT.value,
            _field("probe_severity").in_(("high", "critical")),
            _field("ioc_matched") == "true",
            _field("auto_investigate") == "true",
            _field("explicit_alert") == "true",
            _field("chain_rule_id").is_not(None),
            _field("ioc_rule_id").is_not(None),
        ),
    ).is_(True)  # Missing JSON keys must not drop rows from BOTH views.


def _occurrences() -> Any:
    # A probe window may already represent multiple observations. Keep the row
    # count separate so the member pager always counts stored events.
    n = _field("window_agg_count")
    return case((n.op("~")("^[1-9][0-9]{0,9}$"), cast(n, BigInteger)), else_=1)


def _parameter_columns(field):
    # 列表也执行白名单校验。历史记录里未脱敏的值、带值键和旧标题都不能展示。
    clean = field("source_event_name") == get_parameter_view_port().parameter_event_name
    key = field("parameter_key")
    batch = field("parameter_batch")
    seq = field("parameter_sequence")
    risk = field("parameter_risk")
    transition = field("parameter_transition")
    return (
        case((and_(clean, key.op("~")(r"^persist\.[a-zA-Z0-9_.:-]{1,240}$")), key)).label(
            "parameter_key"
        ),
        case((and_(clean, batch.op("~")("^[1-9][0-9]{0,17}$")), cast(batch, BigInteger))).label(
            "parameter_batch"
        ),
        case((and_(clean, seq.op("~")("^[1-9][0-9]{0,17}$")), cast(seq, BigInteger))).label(
            "parameter_sequence"
        ),
        case(
            (
                and_(
                    clean,
                    transition.in_(
                        ("first_seen", "changed", "risk_enabled", "risk_disabled", "unknown")
                    ),
                ),
                transition,
            )
        ).label("parameter_transition"),
        case((and_(clean, risk.in_(("on", "off", "unknown"))), risk)).label("parameter_risk"),
    )


def _parameter_bucket(field, seen):
    at = field("parameter_batch_start_ms")
    # 允许一秒回调批次跨越看板桶边界。超时和异常时钟回退到事件时间。
    ms = case((at.op("~")("^[1-9][0-9]{12}$"), cast(at, BigInteger)))
    event_ms = extract("epoch", seen) * 1000
    valid = and_(
        field("source_event_name") == get_parameter_view_port().parameter_event_name,
        (event_ms - ms).between(0, 2000),
    )
    return cast(func.floor(case((valid, ms), else_=event_ms) / (1000 * BUCKET_SECONDS)), BigInteger)


def _parameter_key(field, event_id):
    # 归并同批同类通知，开启、关闭、首次未知和独立规则分别展示。
    digest = field("agg_key")
    return case(
        (
            field("source_event_name") == get_parameter_view_port().parameter_event_name,
            func.concat(
                func.coalesce(digest, event_id),
                "/",
                field("parameter_transition"),
                "/",
                field("parameter_risk"),
                "/",
                field("ioc_matched"),
                "/",
                field("explicit_alert"),
            ),
        ),
        else_=digest,
    )


def _command_pairs(conditions, seen):
    # 只访问有候选的部分索引。缺父、分叉、代次冲突、逆序和超时均保留独立事件。
    raw = literal_column(
        "security_event.raw_alert_snapshot#>>'{normalized,command_candidate}'", Text
    )
    key = func.right(raw, 64)
    ref = Event.creation_source_ref
    dimensions = [ref[k].astext for k in ("source_tenant_id", "connector_id", "source_product")]
    role = func.split_part(raw, ":", 1)
    window = dict(partition_by=[*dimensions, key], order_by=[seen, role.desc(), Event.event_id])
    # 限定候选后才排序。要求五秒内唯一的一父一子，远处的同代事件不能改变本页分组。
    ranked = (
        select(
            key.label("anchor"),
            seen.label("at"),
            role.label("role"),
            Event.event_id.label("first_id"),
            func.lead(Event.event_id).over(**window).label("last_id"),
            func.lead(role).over(**window).label("second_role"),
            func.lag(seen).over(**window).label("before"),
            func.lead(seen).over(**window).label("second"),
            func.lead(seen, 2).over(**window).label("after"),
        )
        .select_from(Event)
        .join(SourceObject, SourceObject.source_record_id == Event.current_primary_source_record_id)
        .where(
            *conditions,
            raw.is_not(None),
            raw.op("~")("^(parent|child):[0-9a-f]{64}$"),
            # 冻结快照只提供候选。迟到的 Audit 撤销或修订后按主键复核当前来源。
            SourceObject.normalized["command_candidate"].astext == raw,
            SourceObject.source_tenant_id == dimensions[0],
            SourceObject.connector_id == dimensions[1],
            SourceObject.source_product == dimensions[2],
            SourceObject.source_object_id == ref["source_object_id"].astext,
            _field("ioc_rule_id") == get_operation_catalog_port().encoded_command_rule(),
            _field("source_event_name") == "PROC_EXEC",
        )
        .subquery()
    )
    c = ranked.c
    span = timedelta(seconds=5)
    return select(c.anchor, c.at, c.first_id, c.last_id).where(
        c.role == "parent", c.second_role == "child", c.second <= c.at + span,
        or_(c.before.is_(None), c.before < c.at - span),
        or_(c.after.is_(None), c.after > c.second + span),
    ).subquery()


def _filtered(
    scope: Scope, filters: BoardFilters, category: Category, bucket_start: datetime | None = None
) -> Any:
    seen = func.coalesce(Event.occurred_at, Event.created_at)
    conditions = []
    if scope is not None:
        conditions.append(_visible_event_filter(scope))
    for name in ("status", "severity", "event_type"):
        value = getattr(filters, name)
        if value is not None:
            conditions.append(getattr(Event, name) == value.value)
    if filters.start_time is not None:
        conditions.append(seen >= filters.start_time)
    if filters.end_time is not None:
        conditions.append(seen <= filters.end_time)
    ref = Event.creation_source_ref
    encoded = and_(
        _field("source_event_name") == "PROC_EXEC",
        _field("ioc_rule_id") == get_operation_catalog_port().encoded_command_rule(),
    )
    candidate = _field("command_candidate")
    pair_scope = list(conditions)
    if bucket_start is not None:
        pair_scope.extend((seen >= bucket_start - timedelta(seconds=10),
                           seen < bucket_start + timedelta(seconds=BUCKET_SECONDS + 10)))
    pairs = _command_pairs(pair_scope, seen)
    join = and_(
        encoded, func.right(candidate, 64) == pairs.c.anchor,
        or_(Event.event_id == pairs.c.first_id, Event.event_id == pairs.c.last_id),
    )
    paired = pairs.c.anchor.is_not(None)
    ransomware = _field("source_event_name") == "RANSOMWARE_ACTIVITY"
    batch = _field("ransomware_batch")
    valid = and_(ransomware, batch.op("~")("^[0-9]{13}:[0-9a-f]{64}$"))
    # 有效窗口共同点距告警至多 20 秒。查询原有时间索引，再按批次精确核对。
    bucket = case(
        (valid, cast(
            func.floor(cast(func.left(batch, 13), BigInteger) / (1000 * BUCKET_SECONDS)), BigInteger
        )),
        (paired, cast(func.floor(extract("epoch", pairs.c.at) / BUCKET_SECONDS), BigInteger)),
        else_=_parameter_bucket(_field, seen),
    )
    if bucket_start is not None:
        # Keep the time range sargable, never search the full history by digest.
        conditions.extend(
            (seen >= bucket_start, seen < bucket_start + timedelta(seconds=BUCKET_SECONDS + 20))
        )
    conditions.append(_is_alert() if category == "alerts" else ~_is_alert())

    bundle = case((~paired, _field("bundle_name")))
    process = case((paired, "编码命令父子进程"), else_=_field("process_name"))
    # PID is a fallback only: successive launches of the same app can have different PIDs.
    pid = case((and_(bundle.is_(None), process.is_(None)), _field("pid")))
    return (
        select(
            func.coalesce(ref["source_tenant_id"].astext, "").label("tenant_id"),
            func.coalesce(ref["connector_id"].astext, "").label("device_id"),
            func.coalesce(ref["source_product"].astext, "").label("source_product"),
            Event.event_type,
            func.coalesce(
                _field("source_event_name"),
                _project_field(Event.raw_alert_snapshot["normalized"], "title", Event.title),
            ).label("event_name"),
            _field("chain_rule_id").label("chain_rule"),
            case((valid, "ransomware_activity"), else_=_field("ioc_rule_id")).label("ioc_rule"),
            bundle.label("bundle"),
            process.label("process"),
            pid.label("pid"),
            case((~paired, _field("uid"))).label("uid"),
            case(
                (valid, batch),
                (ransomware, Event.event_id),
                (paired, pairs.c.first_id),
                (encoded, Event.event_id),
                else_=_parameter_key(_field, Event.event_id),
            ).label("probe_key"),
            *_parameter_columns(_field),
            case((paired, func.split_part(candidate, ":", 1)), (encoded, "single")).label(
                "command_role"
            ),
            case(
                (
                    and_(
                        paired,
                        _field("command_generation").op("~")(
                            "^[1-9][0-9]{0,9}(/[1-9][0-9]{0,18}){2}$"
                        ),
                    ),
                    _field("command_generation"),
                )
            ).label("command_generation"),
            case(
                (
                    encoded,
                    Event.raw_alert_snapshot[
                        ("normalized", "command_line_signal", "explicit_option")
                    ].astext,
                )
            ).label("explicit_option"),
            bucket.label("bucket"),
            Event.event_id,
            _project_field(Event.raw_alert_snapshot["normalized"], "title", Event.title).label(
                "title"
            ),
            Event.status,
            Event.severity,
            _field("boot_id").label("actor_boot"),
            # concat_ws 会跳过缺失段，故使用严格拼接，不把半截身份算作进程代次。
            (
                _field("boot_id")
                + ":"
                + _field("process_observer_id")
                + ":"
                + _field("pid")
                + ":"
                + _field("process_start_ticks")
                + ":"
                + _field("process_exec_generation")
            ).label("actor_key"),
            seen.label("seen_at"),
            _occurrences().label("occurrence_count"),
        )
        .outerjoin(pairs, join)
        .where(*conditions)
        .subquery()
    )


def _keys(c: Any) -> list[Any]:
    return [
        c.tenant_id,
        c.device_id,
        c.source_product,
        c.event_type,
        c.event_name,
        c.chain_rule,
        c.ioc_rule,
        c.bundle,
        c.process,
        c.pid,
        c.uid,
        c.probe_key,
        c.bucket,
    ]


def _digest(c: Any) -> Any:
    # JSON array preserves nulls and field boundaries. Do not expose agg_key
    # (may contain file paths) or embed a list of member IDs in the URL.
    identity = cast(func.jsonb_build_array(*_keys(c)), Text)
    return func.encode(func.sha256(func.convert_to(identity, "UTF8")), "hex")


async def _page(db: AsyncSession, stmt: Any, filters: BoardFilters) -> tuple[list[Any], int]:
    # One snapshot for page and total. An out-of-range page still needs its real total.
    offset = (filters.page - 1) * filters.page_size
    page = (
        stmt.add_columns(func.count().over().label("total")).offset(offset).limit(filters.page_size)
    )
    rows = list((await db.execute(page)).all())
    if rows:
        return rows, rows[0].total
    if offset:
        return [], int(
            await db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery())) or 0
        )
    return [], 0


def _source_field(key: str) -> Any:
    return _project_field(
        SourceObject.normalized, key, func.nullif(SourceObject.normalized[key].astext, "")
    )


def _source_seen() -> Any:
    return func.coalesce(
        SourceObject.source_updated_at, SourceObject.ingested_at, SourceObject.created_at
    )


def _telemetry_event_name() -> Any:
    return func.coalesce(_source_field("source_event_name"), SourceObject.source_object_id)


def _telemetry_event_type() -> Any:
    raw_type = func.coalesce(_source_field("event_type"), "A9_SYS_LOG")
    return case(
        (raw_type.in_(tuple(item.value for item in EventType)), raw_type), else_="A9_SYS_LOG"
    )


def _telemetry_severity() -> Any:
    raw_severity = func.lower(
        func.coalesce(_source_field("probe_severity"), _source_field("severity"), "low")
    )
    return case(
        (raw_severity.in_(tuple(item.value for item in Severity)), raw_severity), else_="low"
    )


def _telemetry_weight() -> Any:
    n = _source_field("window_agg_count")
    return case((n.op("~")("^[1-9][0-9]{0,9}$"), cast(n, BigInteger)), else_=1)


def _unstamped_bucket(seen: Any) -> Any:
    return cast(func.floor(extract("epoch", seen) / BUCKET_SECONDS), BigInteger)


def _telemetry_is_param() -> Any:
    return or_(
        _source_field("source_event_name") == get_parameter_view_port().parameter_event_name,
        _source_field("agg_key").like("A5:PARAM:%"),
        _source_field("action") == "parameter_change",
    )


def _source_scope(scope: Scope) -> list[Any]:
    if scope is None:
        return []
    clauses: list[Any] = [business_scope.source_filter(scope)]
    if probe_access_policy() is not None:
        clauses.append(SourceObject.source_product.in_(PROBE_PRODUCTS))
    return clauses


def _source_windows(filters, conditions, seen, occurrences):
    """看板只按已验证的原窗计数。默认查询不展开 JSON，时间切片才展开最多十二项。"""
    table = SourceObject.__table__
    # 只消费适配器验证后生成的窗口。通用接入源同名字段不改变原来的时间或权重。
    eligible = and_(
        SourceObject.source_product.in_(PROBE_PRODUCTS),
        _source_field("source_event_name").in_(("HILOG_SELINUX_DENIED", "COLLECTOR_GAP")),
    )
    end_ms = _source_field("telemetry_last_ms")
    end = case(
        (
            and_(eligible, end_ms.op("~")("^[1-9][0-9]{0,12}$")),
            func.to_timestamp(cast(end_ms, BigInteger) / 1000.0),
        ),
        else_=seen,
    )
    if filters.start_time is None and filters.end_time is None:
        return table, seen, end, occurrences

    # 先限制可能相交的来源行，再在小数组内做精确筛选。无命中时不把整个窗口算作命中。
    if filters.start_time is not None:
        start = filters.start_time
        conditions.append(end >= start)
    if filters.end_time is not None:
        conditions.append(seen <= filters.end_time)
    values = SourceObject.normalized["telemetry_windows"]
    valid = case(
        (
            and_(eligible, func.jsonb_typeof(values) == "array"),
            func.jsonb_array_length(values).between(2, 12),
        ),
        else_=false(),
    )
    contained = [valid]
    if filters.start_time is not None:
        contained.append(seen >= filters.start_time)
    if filters.end_time is not None:
        contained.append(end <= filters.end_time)
    inside = and_(*contained)
    expand = and_(valid, ~inside)
    parts = func.jsonb_array_elements(
        case((expand, values), else_=literal_column("'[]'::jsonb"))
    ).table_valued(column("value", JSONB))
    ms, weight = parts.c.value[0].astext, parts.c.value[1].astext
    at = case((ms.op("~")("^[1-9][0-9]{0,12}$"), func.to_timestamp(cast(ms, BigInteger) / 1000.0)))
    count = case((weight.op("~")("^[1-9][0-9]{0,9}$"), cast(weight, BigInteger)))
    detail = select(
        func.min(at).label("first_at"),
        func.max(at).label("last_at"),
        func.sum(count).label("total"),
    ).select_from(parts)
    if filters.start_time is not None:
        detail = detail.where(at >= filters.start_time)
    if filters.end_time is not None:
        detail = detail.where(at <= filters.end_time)
    window = detail.correlate(SourceObject).lateral()
    conditions.append(or_(~expand, window.c.total.is_not(None)))
    return (
        table.outerjoin(window, true()),
        case((expand, func.coalesce(window.c.first_at, seen)), else_=seen),
        case((expand, func.coalesce(window.c.last_at, seen)), (valid, end), else_=seen),
        case((expand, func.coalesce(window.c.total, occurrences)), else_=occurrences),
    )


def _window_lateral(filters: BoardFilters):
    values = SourceObject.normalized["telemetry_windows"]
    parts = func.jsonb_array_elements(values).table_valued(column("value", JSONB))
    ms, weight = parts.c.value[0].astext, parts.c.value[1].astext
    at = case((ms.op("~")("^[1-9][0-9]{0,12}$"), func.to_timestamp(cast(ms, BigInteger) / 1000.0)))
    weight_n = case((weight.op("~")("^[1-9][0-9]{0,9}$"), cast(weight, BigInteger)))
    detail = select(
        func.min(at).label("first_at"),
        func.max(at).label("last_at"),
        func.sum(weight_n).label("total"),
    ).select_from(parts)
    if filters.start_time is not None:
        detail = detail.where(at >= filters.start_time)
    if filters.end_time is not None:
        detail = detail.where(at <= filters.end_time)
    return detail.correlate(SourceObject).lateral()


def _telemetry_select(
    table,
    conditions,
    first,
    last,
    occurrences,
    *,
    include_unstamped: bool = False,
    member_detail: bool = False,
):
    # 只有按桶钻取成员才读取规范化参数。聚合和计数继续走看板列，避免全表解析 JSON。
    parameters = (
        _parameter_columns(_source_field)
        if member_detail
        else (
            SourceObject.board_parameter_key.label("parameter_key"),
            null().label("parameter_batch"),
            null().label("parameter_sequence"),
            null().label("parameter_transition"),
            null().label("parameter_risk"),
        )
    )
    if not include_unstamped:
        return select(
            SourceObject.source_tenant_id.label("tenant_id"),
            SourceObject.connector_id.label("device_id"),
            SourceObject.source_product.label("source_product"),
            SourceObject.board_event_type.label("event_type"),
            SourceObject.board_event_name.label("event_name"),
            SourceObject.board_chain_rule.label("chain_rule"),
            SourceObject.board_ioc_rule.label("ioc_rule"),
            SourceObject.board_bundle.label("bundle"),
            SourceObject.board_process.label("process"),
            SourceObject.board_pid.label("pid"),
            SourceObject.board_uid.label("uid"),
            SourceObject.board_probe_key.label("probe_key"),
            SourceObject.board_bucket.label("bucket"),
            func.coalesce(SourceObject.board_clock_segment, "").label("clock_segment"),
            func.coalesce(SourceObject.board_rule_revision, "").label("rule_revision"),
            func.coalesce(SourceObject.board_gap_reason, "").label("gap_reason"),
            *parameters,
            null().label("command_role"),
            null().label("command_generation"),
            null().label("explicit_option"),
            SourceObject.source_object_id.label("event_id"),
            SourceObject.board_title.label("title"),
            null().label("status"),
            SourceObject.board_severity.label("severity"),
            first.label("seen_at"),
            last.label("last_at"),
            occurrences.label("occurrence_count"),
            SourceObject.board_seen_at.label("source_seen"),
        ).select_from(table).where(*conditions)

    is_param = _telemetry_is_param()
    seen_for_bucket = func.coalesce(SourceObject.board_seen_at, _source_seen())
    raw_bundle = _source_field("bundle_name")
    raw_process = _source_field("process_name")
    return select(
        SourceObject.source_tenant_id.label("tenant_id"),
        SourceObject.connector_id.label("device_id"),
        SourceObject.source_product.label("source_product"),
        func.coalesce(SourceObject.board_event_type, _telemetry_event_type()).label("event_type"),
        func.coalesce(SourceObject.board_event_name, _telemetry_event_name()).label("event_name"),
        func.coalesce(SourceObject.board_chain_rule, _source_field("chain_rule_id")).label(
            "chain_rule"
        ),
        func.coalesce(SourceObject.board_ioc_rule, _source_field("ioc_rule_id")).label("ioc_rule"),
        func.coalesce(SourceObject.board_bundle, case((is_param, None), else_=raw_bundle)).label(
            "bundle"
        ),
        func.coalesce(SourceObject.board_process, case((is_param, None), else_=raw_process)).label(
            "process"
        ),
        func.coalesce(
            SourceObject.board_pid,
            case(
                (or_(is_param, raw_bundle.is_not(None), raw_process.is_not(None)), None),
                else_=_source_field("pid"),
            ),
        ).label("pid"),
        func.coalesce(
            SourceObject.board_uid, case((is_param, None), else_=_source_field("uid"))
        ).label("uid"),
        func.coalesce(SourceObject.board_probe_key, _source_field("agg_key")).label("probe_key"),
        func.coalesce(
            SourceObject.board_bucket,
            _unstamped_bucket(seen_for_bucket),
        ).label("bucket"),
        func.coalesce(SourceObject.board_clock_segment, "").label("clock_segment"),
        func.coalesce(SourceObject.board_rule_revision, "").label("rule_revision"),
        func.coalesce(SourceObject.board_gap_reason, "").label("gap_reason"),
        *parameters,
        null().label("command_role"),
        null().label("command_generation"),
        null().label("explicit_option"),
        SourceObject.source_object_id.label("event_id"),
        func.coalesce(
            SourceObject.board_title,
            case(
                (is_param, get_parameter_view_port().redacted_title),
                else_=func.coalesce(_source_field("title"), _telemetry_event_name()),
            ),
        ).label("title"),
        null().label("status"),
        func.coalesce(SourceObject.board_severity, _telemetry_severity()).label("severity"),
        first.label("seen_at"),
        last.label("last_at"),
        occurrences.label("occurrence_count"),
        SourceObject.board_seen_at.label("source_seen"),
    ).select_from(table).where(*conditions)


def _telemetry_rows(
    scope: Scope,
    filters: BoardFilters,
    *,
    bucket_ordinal: int | None = None,
    bucket_keys: list[tuple[str, str, int]] | None = None,
    include_unstamped: bool = False,
) -> Any:
    """未提升的来源。状态筛选无法匹配遥测，因为它们没有案件状态。"""
    seen = (
        func.coalesce(SourceObject.board_seen_at, _source_seen())
        if include_unstamped
        else SourceObject.board_seen_at
    )
    conditions = [
        *_source_scope(scope),
        ~_visible_links(scope).exists(),
    ]
    if not include_unstamped:
        # 显式限定已落桶行以命中 partial index (ix_source_object_probe_bucket)，避免全表扫描。
        conditions.append(SourceObject.board_seen_at.is_not(None))
    if bucket_ordinal is not None:
        if include_unstamped:
            conditions.append(
                or_(
                    SourceObject.board_bucket == bucket_ordinal,
                    and_(
                        SourceObject.board_bucket.is_(None),
                        _unstamped_bucket(seen) == bucket_ordinal,
                    ),
                )
            )
        else:
            conditions.append(SourceObject.board_bucket == bucket_ordinal)
    base_table: Any = SourceObject.__table__
    if bucket_keys is not None:
        if not bucket_keys:
            conditions.append(false())
        else:
            grouped_bkts: dict[tuple[str, str], list[int]] = {}
            for t_id, d_id, bkt in bucket_keys:
                grouped_bkts.setdefault((t_id, d_id), []).append(bkt)
            conditions.append(
                or_(
                    *[
                        and_(
                            SourceObject.source_tenant_id == t_id,
                            SourceObject.connector_id == d_id,
                            (
                                or_(
                                    SourceObject.board_bucket.in_(sorted(set(bkts))),
                                    and_(
                                        SourceObject.board_bucket.is_(None),
                                        _unstamped_bucket(seen).in_(sorted(set(bkts))),
                                    ),
                                )
                                if include_unstamped
                                else SourceObject.board_bucket.in_(sorted(set(bkts)))
                            ),
                        )
                        for (t_id, d_id), bkts in sorted(grouped_bkts.items())
                    ]
                )
            )
    if filters.status is not None:
        conditions.append(false())
    if filters.severity is not None:
        conditions.append(
            (
                func.coalesce(SourceObject.board_severity, _telemetry_severity())
                if include_unstamped
                else SourceObject.board_severity
            )
            == filters.severity.value
        )
    if filters.event_type is not None:
        conditions.append(
            (
                func.coalesce(SourceObject.board_event_type, _telemetry_event_type())
                if include_unstamped
                else SourceObject.board_event_type
            )
            == filters.event_type.value
        )
    end = func.coalesce(SourceObject.board_last_at, seen)
    occurrences = (
        func.coalesce(SourceObject.board_weight, _telemetry_weight())
        if include_unstamped
        else func.coalesce(SourceObject.board_weight, 1)
    )
    if filters.start_time is None and filters.end_time is None:
        return _telemetry_select(
            base_table, conditions, seen, end, occurrences, include_unstamped=include_unstamped,
            member_detail=bucket_ordinal is not None,
        ).subquery()

    valid = SourceObject.board_window_valid.is_(True)
    contained: list[ColumnElement[bool]] = [valid]
    if filters.start_time is not None:
        contained.append(seen >= filters.start_time)
        conditions.append(end >= filters.start_time)
    if filters.end_time is not None:
        contained.append(end <= filters.end_time)
        conditions.append(seen <= filters.end_time)
    inside = and_(*contained)
    expand = and_(valid, ~inside)
    window = _window_lateral(filters)
    contained_rows = _telemetry_select(
        base_table,
        [*conditions, or_(~valid, inside)],
        seen,
        end,
        occurrences,
        include_unstamped=include_unstamped,
        member_detail=bucket_ordinal is not None,
    )
    expanded_rows = _telemetry_select(
        base_table.join(window, true()),
        [*conditions, expand, window.c.total.is_not(None)],
        func.coalesce(window.c.first_at, seen),
        func.coalesce(window.c.last_at, seen),
        func.coalesce(window.c.total, occurrences),
        include_unstamped=include_unstamped,
        member_detail=bucket_ordinal is not None,
    )
    return union_all(contained_rows, expanded_rows).subquery()


async def _has_rollup_tables(db: AsyncSession) -> bool:
    return bool(
        await db.scalar(
            select(
                and_(
                    func.to_regclass("probe_telemetry_bucket").is_not(None),
                    func.to_regclass("probe_telemetry_bucket_stat").is_not(None),
                )
            )
        )
    )


async def _has_unstamped_sources(db: AsyncSession, scope: Scope) -> bool:
    return bool(
        await db.scalar(
            select(literal(1))
            .select_from(SourceObject)
            .where(
                *_source_scope(scope),
                or_(
                    SourceObject.board_seen_at.is_(None),
                    SourceObject.board_clock_segment.is_(None),
                ),
            )
            .limit(1)
        )
    )


def _row_to_telemetry_group(row: Any, *, digest: str) -> AlertGroup:
    severity_val = row.severity
    if isinstance(severity_val, int):
        sev = _SEVERITY_LEVELS[severity_val]
    else:
        sev = Severity(str(severity_val))
    clock_segment = getattr(row, "clock_segment", None) or None
    rule_revision = getattr(row, "rule_revision", None) or None
    gap_reason = getattr(row, "gap_reason", None) or None
    return AlertGroup(
        group_id=f"t.{row.bucket}.{digest}",
        tenant_id=row.tenant_id,
        device_id=row.device_id,
        source_product=row.source_product,
        event_type=row.event_type,
        event_name=row.event_name,
        rule_id=row.chain_rule or row.ioc_rule,
        subject=row.bundle or row.process or (f"PID {row.pid}" if row.pid else None),
        severity=sev,
        event_count=int(row.event_count),
        boot_count=0,
        process_instance_count=0,
        open_count=0,
        representative_event_id=None,
        occurrence_count=int(row.occurrence_count),
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        clock_segment=clock_segment,
        rule_revision=rule_revision,
        gap_reason=gap_reason,
    )


def _group_sort_key(item: AlertGroup) -> tuple[float, str]:
    digest = item.group_id.rsplit(".", 1)[-1]
    return (-item.last_seen.timestamp(), digest)


def _interior_excluded(
    excluded_buckets: set[tuple[str, str, int]],
    *,
    start_bucket: int | None,
    start_aligned: bool,
    end_bucket: int | None,
) -> list[tuple[str, str, int]]:
    if not excluded_buckets:
        return []
    out: list[tuple[str, str, int]] = []
    for item in sorted(excluded_buckets):
        bkt = item[2]
        if start_bucket is not None:
            if start_aligned and bkt < start_bucket:
                continue
            if not start_aligned and bkt <= start_bucket:
                continue
        if end_bucket is not None and bkt >= end_bucket:
            continue
        out.append(item)
    return out


def _bucket_base_conditions(
    scope: Scope,
    filters: GroupFilters,
    *,
    excluded_buckets: set[tuple[str, str, int]],
    start_bucket: int | None,
    start_aligned: bool,
    end_bucket: int | None,
    table: Any = ProbeTelemetryBucket,
) -> list[Any]:
    b = table
    conditions: list[Any] = []
    if scope is not None:
        tenant, devices = scope
        conditions.append(b.tenant_id == tenant)
        if devices is not None:
            conditions.append(b.device_id.in_(devices))
        if probe_access_policy() is not None:
            conditions.append(b.source_product.in_(PROBE_PRODUCTS))
    if filters.event_type is not None:
        conditions.append(b.event_type == filters.event_type.value)
    if filters.start_time is not None:
        assert start_bucket is not None
        conditions.append(b.bucket >= start_bucket if start_aligned else b.bucket > start_bucket)
        conditions.append(b.min_source_seen >= filters.start_time)
    if filters.end_time is not None:
        assert end_bucket is not None
        conditions.append(b.bucket < end_bucket)
        conditions.append(b.max_source_last <= filters.end_time)
    interior = _interior_excluded(
        excluded_buckets,
        start_bucket=start_bucket,
        start_aligned=start_aligned,
        end_bucket=end_bucket,
    )
    if interior:
        conditions.append(~tuple_(b.tenant_id, b.device_id, b.bucket).in_(interior))
    return conditions


async def _telemetry_live_buckets_chunk(
    db: AsyncSession,
    scope: Scope,
    filters: GroupFilters,
    bucket_keys: list[tuple[str, str, int]],
    *,
    cursor: tuple[datetime, str] | None = None,
    limit: int | None = None,
) -> list[AlertGroup]:
    if not bucket_keys:
        return []
    c = _telemetry_rows(scope, filters, bucket_keys=bucket_keys, include_unstamped=False).c
    rank = case(_SEVERITY_RANK, value=c.severity, else_=0)
    key_cols = telemetry_key_columns(c)
    grouped = (
        select(
            *key_cols,
            func.count().label("event_count"),
            func.sum(cast(c.occurrence_count, BigInteger)).label("occurrence_count"),
            func.min(c.seen_at).label("first_seen"),
            func.max(c.last_at).label("last_seen"),
            func.max(rank).label("severity"),
            telemetry_digest_expr(c).label("group_digest"),
        )
        .group_by(*key_cols)
        .subquery()
    )
    g = grouped.c
    stmt = select(grouped)
    if cursor is not None:
        cur_last, cur_digest = cursor
        stmt = stmt.where(
            and_(
                g.last_seen <= cur_last,
                or_(
                    g.last_seen < cur_last,
                    and_(g.last_seen == cur_last, g.group_digest > cur_digest),
                ),
            )
        )
    stmt = stmt.order_by(g.last_seen.desc(), g.group_digest.asc())
    if limit is not None:
        stmt = stmt.limit(limit)
    rows = (await db.execute(stmt)).all()
    return [_row_to_telemetry_group(r, digest=r.group_digest) for r in rows]


async def _telemetry_live_buckets(
    db: AsyncSession,
    scope: Scope,
    filters: GroupFilters,
    bucket_keys: list[tuple[str, str, int]],
) -> list[AlertGroup]:
    return await _telemetry_live_buckets_chunk(db, scope, filters, bucket_keys)


async def _count_live_telemetry_buckets(
    db: AsyncSession,
    scope: Scope,
    filters: GroupFilters,
    bucket_keys: list[tuple[str, str, int]],
) -> int:
    if not bucket_keys:
        return 0
    src = _telemetry_rows(scope, filters, bucket_keys=bucket_keys, include_unstamped=False)
    c = src.c
    key_cols = telemetry_key_columns(c)
    grouped = select(literal(1)).select_from(src).group_by(*key_cols).subquery()
    return int(await db.scalar(select(func.count()).select_from(grouped)) or 0)


async def _telemetry_live_buckets_paged(
    db: AsyncSession,
    scope: Scope,
    filters: GroupFilters,
    live_buckets: set[tuple[str, str, int]],
    *,
    clean_items: list[AlertGroup],
    fetch_limit: int,
    cursor: tuple[datetime, str] | None,
) -> list[AlertGroup]:
    if not live_buckets:
        return []
    if len(live_buckets) <= 4:
        return await _telemetry_live_buckets_chunk(
            db, scope, filters, sorted(live_buckets), cursor=cursor, limit=fetch_limit
        )
    by_ordinal: dict[int, list[tuple[str, str, int]]] = {}
    cursor_bucket = (
        int(cursor[0].timestamp()) // BUCKET_SECONDS if cursor is not None else None
    )
    for key in sorted(live_buckets):
        # 只取 last_seen <= cur_last 的组。起点在游标之后的桶不可能命中。
        if cursor_bucket is not None and key[2] > cursor_bucket:
            continue
        by_ordinal.setdefault(key[2], []).append(key)
    ordinals = sorted(by_ordinal, reverse=True)
    if not ordinals:
        return []

    collected_live: list[AlertGroup] = []
    idx = 0
    chunk_size = 2
    while idx < len(ordinals):
        chunk_ordinals = ordinals[idx : idx + chunk_size]
        idx += len(chunk_ordinals)
        chunk_keys = [k for bkt in chunk_ordinals for k in by_ordinal[bkt]]
        chunk_items = await _telemetry_live_buckets_chunk(
            db, scope, filters, chunk_keys, cursor=cursor, limit=fetch_limit
        )
        if chunk_items:
            collected_live.extend(chunk_items)
            collected_live.sort(key=_group_sort_key)
            collected_live = collected_live[:fetch_limit]
        merged = sorted([*clean_items, *collected_live], key=_group_sort_key)
        if len(merged) >= fetch_limit and idx < len(ordinals):
            cutoff_last = merged[fetch_limit - 1].last_seen
            cutoff_bucket = int(cutoff_last.timestamp()) // BUCKET_SECONDS
            min_done_bucket = chunk_ordinals[-1]
            # 若仍有剩余桶的序号 >= cutoff_bucket，则仍可能含有更新的组，继续按块读取。
            if ordinals[idx] >= cutoff_bucket:
                chunk_size = min(chunk_size * 2, 16)
                continue
            # 剩余桶均早于 cutoff_bucket，只用索引探查可能跨边界的脏桶。
            remaining_map = {
                k: k
                for bkt in ordinals[idx:]
                for k in by_ordinal[bkt]
            }
            straddle_stmt = (
                select(
                    SourceObject.source_tenant_id,
                    SourceObject.connector_id,
                    SourceObject.board_bucket,
                )
                .where(
                    *_source_scope(scope),
                    SourceObject.board_seen_at.is_not(None),
                    SourceObject.board_bucket < min_done_bucket,
                    SourceObject.board_last_at >= cutoff_last,
                )
                .distinct()
            )
            straddlers = [
                (str(r[0]), str(r[1]), int(r[2]))
                for r in (await db.execute(straddle_stmt)).all()
                if (str(r[0]), str(r[1]), int(r[2])) in remaining_map
            ]
            if straddlers:
                extra_items = await _telemetry_live_buckets_chunk(
                    db, scope, filters, sorted(straddlers), cursor=cursor, limit=fetch_limit
                )
                if extra_items:
                    collected_live.extend(extra_items)
                    collected_live.sort(key=_group_sort_key)
                    collected_live = collected_live[:fetch_limit]
            break
        chunk_size = min(chunk_size * 2, 16)
    return collected_live


async def _find_live_telemetry_buckets(
    db: AsyncSession,
    scope: Scope,
    filters: GroupFilters,
) -> tuple[set[tuple[str, str, int]], int | None, bool, int | None]:
    live: set[tuple[str, str, int]] = set()
    dirty_stmt = select(
        ProbeTelemetryDirty.tenant_id,
        ProbeTelemetryDirty.device_id,
        ProbeTelemetryDirty.bucket,
    )
    if scope is not None:
        tenant, devices = scope
        dirty_stmt = dirty_stmt.where(ProbeTelemetryDirty.tenant_id == tenant)
        if devices is not None:
            dirty_stmt = dirty_stmt.where(ProbeTelemetryDirty.device_id.in_(devices))
    for row in (await db.execute(dirty_stmt)).all():
        live.add((str(row[0]), str(row[1]), int(row[2])))

    start_bucket = (
        int(filters.start_time.timestamp()) // BUCKET_SECONDS
        if filters.start_time is not None
        else None
    )
    start_aligned = bool(
        filters.start_time is not None
        and filters.start_time.microsecond == 0
        and int(filters.start_time.timestamp()) % BUCKET_SECONDS == 0
    )
    end_bucket = (
        int(filters.end_time.timestamp()) // BUCKET_SECONDS
        if filters.end_time is not None
        else None
    )
    if start_bucket is not None or end_bucket is not None:
        boundary_buckets: set[int] = set()
        if start_bucket is not None and not start_aligned:
            boundary_buckets.add(start_bucket)
        if end_bucket is not None:
            boundary_buckets.add(end_bucket)
        s = ProbeTelemetryBucketStat
        s_scope: list[Any] = [s.severity_slice == "*"]
        if scope is not None:
            tenant, devices = scope
            s_scope.append(s.tenant_id == tenant)
            if devices is not None:
                s_scope.append(s.device_id.in_(devices))
        # 非对齐边界 10 分钟桶本身做精确重算（精确截断桶内成员）。
        if boundary_buckets:
            if scope is not None and scope[1] is not None:
                tenant, devices = scope
                for dev in devices:
                    for bkt in boundary_buckets:
                        live.add((tenant, dev, bkt))
            else:
                b_query = select(s.tenant_id, s.device_id, s.bucket).where(
                    s.severity_slice == "*", s.bucket.in_(sorted(boundary_buckets))
                )
                s_query = select(
                    SourceObject.source_tenant_id,
                    SourceObject.connector_id,
                    SourceObject.board_bucket,
                ).where(SourceObject.board_bucket.in_(sorted(boundary_buckets)))
                if scope is not None:
                    b_query = b_query.where(s.tenant_id == scope[0])
                    s_query = s_query.where(SourceObject.source_tenant_id == scope[0])
                b_rows = (await db.execute(b_query.distinct())).all()
                for row in b_rows:
                    live.add((str(row[0]), str(row[1]), int(row[2])))
                s_rows = (await db.execute(s_query.distinct())).all()
                for tenant_id, connector_id, board_bucket in s_rows:
                    if board_bucket is not None:
                        live.add((tenant_id, connector_id, board_bucket))
        # 跨边界的滚动聚合窗与参数 2 秒批次偏移通过轻量桶摘要表精确检出，全部走精确重算。
        straddle_clauses: list[Any] = []
        if filters.start_time is not None:
            assert start_bucket is not None
            straddle_clauses.append(
                and_(s.bucket < start_bucket, s.max_source_last >= filters.start_time)
            )
        if filters.end_time is not None:
            assert end_bucket is not None
            straddle_clauses.append(
                and_(s.bucket < end_bucket, s.max_source_last > filters.end_time)
            )
        if straddle_clauses:
            w_rows = (
                await db.execute(
                    select(s.tenant_id, s.device_id, s.bucket)
                    .where(*s_scope, or_(*straddle_clauses))
                    .distinct()
                )
            ).all()
            for row in w_rows:
                live.add((str(row[0]), str(row[1]), int(row[2])))
    return live, start_bucket, start_aligned, end_bucket


def _severity_slice_branches(
    filters: GroupFilters, table: Any = ProbeTelemetryBucket
) -> list[tuple[str, list[Any]]]:
    b = table
    if filters.severity is None:
        return [("*", [])]
    sev = filters.severity.value
    return [
        ("*", [b.single_severity.is_(True), b.severity == sev]),
        (sev, []),
    ]


async def _query_clean_telemetry_buckets(
    db: AsyncSession,
    scope: Scope,
    filters: GroupFilters,
    *,
    excluded_buckets: set[tuple[str, str, int]],
    start_bucket: int | None,
    start_aligned: bool,
    end_bucket: int | None,
    fetch_limit: int,
    cursor: tuple[datetime, str] | None,
) -> list[AlertGroup]:
    b = ProbeTelemetryBucket
    base = _bucket_base_conditions(
        scope,
        filters,
        excluded_buckets=excluded_buckets,
        start_bucket=start_bucket,
        start_aligned=start_aligned,
        end_bucket=end_bucket,
    )
    if cursor is not None:
        cur_last, cur_digest = cursor
        base.append(
            and_(
                b.last_seen <= cur_last,
                or_(
                    b.last_seen < cur_last,
                    and_(b.last_seen == cur_last, b.group_digest > cur_digest),
                ),
            )
        )
    cols = [
        b.tenant_id,
        b.device_id,
        b.source_product,
        b.event_type,
        b.event_name,
        b.chain_rule,
        b.ioc_rule,
        b.bundle,
        b.process,
        b.pid,
        b.uid,
        b.probe_key,
        b.bucket,
        b.clock_segment,
        b.rule_revision,
        b.gap_reason,
        b.group_digest,
        b.severity,
        b.event_count,
        b.occurrence_count,
        b.first_seen,
        b.last_seen,
    ]
    interior = _interior_excluded(
        excluded_buckets,
        start_bucket=start_bucket,
        start_aligned=start_aligned,
        end_bucket=end_bucket,
    )
    collected: list[AlertGroup] = []
    use_lateral = (
        scope is not None and scope[1] is not None and 1 <= len(scope[1]) <= _PER_DEVICE_LATERAL_LIMIT
    )
    for slice_key, extra in _severity_slice_branches(filters):
        if use_lateral:
            assert scope is not None and scope[1] is not None
            tenant, devices = scope
            dev_from = select(
                func.unnest(cast(literal(sorted(devices)), ARRAY(String))).label("device_id")
            ).subquery("dev_scope")
            inner_conds = [
                b.tenant_id == tenant,
                b.device_id == dev_from.c.device_id,
                b.severity_slice == slice_key,
                *extra,
            ]
            if probe_access_policy() is not None:
                inner_conds.append(b.source_product.in_(PROBE_PRODUCTS))
            if filters.event_type is not None:
                inner_conds.append(b.event_type == filters.event_type.value)
            if filters.start_time is not None:
                assert start_bucket is not None
                inner_conds.extend(
                    [
                        b.bucket >= start_bucket if start_aligned else b.bucket > start_bucket,
                        b.min_source_seen >= filters.start_time,
                    ]
                )
            if filters.end_time is not None:
                assert end_bucket is not None
                inner_conds.extend([b.bucket < end_bucket, b.max_source_last <= filters.end_time])
            if interior:
                inner_conds.append(~tuple_(b.tenant_id, b.device_id, b.bucket).in_(interior))
            if cursor is not None:
                cur_last, cur_digest = cursor
                inner_conds.append(
                    and_(
                        b.last_seen <= cur_last,
                        or_(
                            b.last_seen < cur_last,
                            and_(b.last_seen == cur_last, b.group_digest > cur_digest),
                        ),
                    )
                )
            sub = (
                select(*cols)
                .where(*inner_conds)
                .order_by(b.last_seen.desc(), b.group_digest.asc())
                .limit(fetch_limit)
                .correlate(dev_from)
                .lateral("per_dev_bucket")
            )
            stmt = (
                select(sub)
                .select_from(dev_from.join(sub, true()))
                .order_by(sub.c.last_seen.desc(), sub.c.group_digest.asc())
                .limit(fetch_limit)
            )
        else:
            stmt = (
                select(*cols)
                .where(b.severity_slice == slice_key, *base, *extra)
                .order_by(b.last_seen.desc(), b.group_digest.asc())
                .limit(fetch_limit)
            )
        rows = (await db.execute(stmt)).all()
        collected.extend(_row_to_telemetry_group(r, digest=r.group_digest) for r in rows)
    collected.sort(key=_group_sort_key)
    return collected[:fetch_limit]


async def _count_clean_telemetry_buckets(
    db: AsyncSession,
    scope: Scope,
    filters: GroupFilters,
    *,
    excluded_buckets: set[tuple[str, str, int]],
    start_bucket: int | None,
    start_aligned: bool,
    end_bucket: int | None,
) -> int:
    s = ProbeTelemetryBucketStat
    base = _bucket_base_conditions(
        scope,
        filters,
        excluded_buckets=excluded_buckets,
        start_bucket=start_bucket,
        start_aligned=start_aligned,
        end_bucket=end_bucket,
        table=s,
    )
    total = 0
    for slice_key, extra in _severity_slice_branches(filters, table=s):
        part = await db.scalar(
            select(func.coalesce(func.sum(s.group_count), 0))
            .select_from(s)
            .where(s.severity_slice == slice_key, *base, *extra)
        )
        total += int(part or 0)
    return total


async def list_telemetry_groups_live(
    db: AsyncSession, scope: Scope, filters: GroupFilters
) -> AlertGroupPage:
    """全量实时扫描基准（用于局部测试表回退、迁移未补齐回退与慢速基准一致性格核）。"""
    if filters.status is not None or _is_empty_scope(scope):
        return AlertGroupPage(
            category="telemetry",
            page=filters.page,
            page_size=filters.page_size,
            total=0,
            has_more=False,
            items=[],
        )
    c = _telemetry_rows(scope, filters, include_unstamped=True).c
    rank = case(_SEVERITY_RANK, value=c.severity, else_=0)
    key_cols = telemetry_key_columns(c)
    grouped = (
        select(
            *key_cols,
            func.count().label("event_count"),
            func.sum(cast(c.occurrence_count, BigInteger)).label("occurrence_count"),
            func.min(c.seen_at).label("first_seen"),
            func.max(c.last_at).label("last_seen"),
            func.max(rank).label("severity"),
            telemetry_digest_expr(c).label("group_digest"),
        )
        .group_by(*key_cols)
        .subquery()
    )
    g = grouped.c
    stmt = select(grouped).order_by(g.last_seen.desc(), g.group_digest.asc())
    if filters.cursor is not None:
        cur_last, cur_digest = decode_group_cursor(filters.cursor)
        stmt = stmt.where(
            and_(
                g.last_seen <= cur_last,
                or_(
                    g.last_seen < cur_last,
                    and_(g.last_seen == cur_last, g.group_digest > cur_digest),
                ),
            )
        )
        rows = list((await db.execute(stmt.limit(filters.page_size + 1))).all())
        has_more = len(rows) > filters.page_size
        page_rows = rows[: filters.page_size]
        items = [_row_to_telemetry_group(r, digest=r.group_digest) for r in page_rows]
        total = (
            int(await db.scalar(select(func.count()).select_from(grouped)) or 0)
            if filters.include_total
            else None
        )
    else:
        rows, total = await _page(db, stmt, filters)
        items = [_row_to_telemetry_group(r, digest=r.group_digest) for r in rows]
        has_more = (filters.page - 1) * filters.page_size + len(items) < total
    next_cursor = (
        encode_group_cursor(items[-1].last_seen, items[-1].group_id.rsplit(".", 1)[-1])
        if has_more and items
        else None
    )
    return AlertGroupPage(
        category="telemetry",
        page=filters.page,
        page_size=filters.page_size,
        total=total,
        has_more=has_more,
        next_cursor=next_cursor,
        items=items,
    )


async def _list_telemetry_groups_incremental(
    db: AsyncSession, scope: Scope, filters: GroupFilters
) -> AlertGroupPage:
    if filters.status is not None or _is_empty_scope(scope):
        return AlertGroupPage(
            category="telemetry",
            page=filters.page,
            page_size=filters.page_size,
            total=0,
            has_more=False,
            items=[],
        )
    if not await _has_rollup_tables(db) or await _has_unstamped_sources(db, scope):
        return await list_telemetry_groups_live(db, scope, filters)

    cursor = decode_group_cursor(filters.cursor) if filters.cursor is not None else None
    offset = 0 if cursor is not None else (filters.page - 1) * filters.page_size
    fetch_limit = offset + filters.page_size + 1

    live_buckets, start_bucket, start_aligned, end_bucket = await _find_live_telemetry_buckets(
        db, scope, filters
    )
    clean_items = await _query_clean_telemetry_buckets(
        db,
        scope,
        filters,
        excluded_buckets=live_buckets,
        start_bucket=start_bucket,
        start_aligned=start_aligned,
        end_bucket=end_bucket,
        fetch_limit=fetch_limit,
        cursor=cursor,
    )
    live_filtered = await _telemetry_live_buckets_paged(
        db,
        scope,
        filters,
        live_buckets,
        clean_items=clean_items,
        fetch_limit=fetch_limit,
        cursor=cursor,
    )

    merged = sorted([*clean_items, *live_filtered], key=_group_sort_key)
    page_items = merged[offset : offset + filters.page_size]
    has_more = len(merged) > offset + filters.page_size
    next_cursor = (
        encode_group_cursor(
            page_items[-1].last_seen, page_items[-1].group_id.rsplit(".", 1)[-1]
        )
        if has_more and page_items
        else None
    )

    total: int | None = None
    if filters.include_total:
        if cursor is None and offset == 0 and not has_more:
            total = len(page_items)
        else:
            clean_count = await _count_clean_telemetry_buckets(
                db,
                scope,
                filters,
                excluded_buckets=live_buckets,
                start_bucket=start_bucket,
                start_aligned=start_aligned,
                end_bucket=end_bucket,
            )
            live_count = await _count_live_telemetry_buckets(
                db, scope, filters, sorted(live_buckets)
            )
            total = clean_count + live_count
    elif cursor is None and offset == 0 and not has_more:
        total = len(page_items)

    return AlertGroupPage(
        category="telemetry",
        page=filters.page,
        page_size=filters.page_size,
        total=total,
        has_more=has_more,
        next_cursor=next_cursor,
        items=page_items,
    )


async def count_groups(db: AsyncSession, scope: Scope, filters: GroupFilters) -> int:
    if filters.category == "telemetry":
        if filters.status is not None or _is_empty_scope(scope):
            return 0
        if not await _has_rollup_tables(db) or await _has_unstamped_sources(db, scope):
            page = await list_telemetry_groups_live(
                db,
                scope,
                filters.model_copy(
                    update={"page": 1, "page_size": 1, "cursor": None, "include_total": True}
                ),
            )
            return int(page.total or 0)
        live_buckets, start_bucket, start_aligned, end_bucket = await _find_live_telemetry_buckets(
            db, scope, filters
        )
        clean_count = await _count_clean_telemetry_buckets(
            db,
            scope,
            filters,
            excluded_buckets=live_buckets,
            start_bucket=start_bucket,
            start_aligned=start_aligned,
            end_bucket=end_bucket,
        )
        live_count = await _count_live_telemetry_buckets(
            db, scope, filters, sorted(live_buckets)
        )
        return clean_count + live_count
    c = _filtered(scope, filters, "alerts").c
    grouped = select(*_keys(c)).group_by(*_keys(c)).subquery()
    return int(await db.scalar(select(func.count()).select_from(grouped)) or 0)


async def list_groups(db: AsyncSession, scope: Scope, filters: GroupFilters) -> AlertGroupPage:
    if filters.category == "telemetry":
        return await _list_telemetry_groups_incremental(db, scope, filters)
    c = _filtered(scope, filters, "alerts").c
    rank = case(_SEVERITY_RANK, value=c.severity, else_=0)
    grouped = (
        select(
            *_keys(c),
            func.count().label("event_count"),
            func.sum(c.occurrence_count).label("occurrence_count"),
            func.min(c.seen_at).label("first_seen"),
            func.max(c.seen_at).label("last_seen"),
            func.max(rank).label("severity_rank"),
            func.count(func.distinct(c.actor_boot)).label("boots"),
            func.count(func.distinct(c.actor_key)).label("instances"),
            func.count().filter(c.status != "closed").label("pending"),
            # 级别为单个数字。平级取稳定 ID，避免对大分组构造无界数组。
            func.substr(func.max(cast(rank, Text) + c.event_id), 2).label("representative"),
        )
        .group_by(*_keys(c))
        .subquery()
    )
    g = grouped.c
    stmt = select(grouped, _digest(g).label("digest")).order_by(g.last_seen.desc(), "digest")
    rows, total = await _page(db, stmt, filters)
    items = [
        AlertGroup(
            group_id=f"a.{r.bucket}.{r.digest}",
            tenant_id=r.tenant_id,
            device_id=r.device_id,
            source_product=r.source_product,
            event_type=r.event_type,
            event_name=r.event_name,
            rule_id=r.chain_rule or r.ioc_rule,
            subject=r.bundle or r.process or (f"PID {r.pid}" if r.pid else None),
            severity=_SEVERITY_LEVELS[r.severity_rank],
            event_count=r.event_count,
            boot_count=getattr(r, "boots", 0),
            process_instance_count=getattr(r, "instances", 0),
            open_count=getattr(r, "pending", 0),
            representative_event_id=getattr(r, "representative", None),
            occurrence_count=r.occurrence_count,
            first_seen=r.first_seen,
            last_seen=r.last_seen,
        )
        for r in rows
    ]
    has_more = (filters.page - 1) * filters.page_size + len(items) < total
    next_cursor = (
        encode_group_cursor(items[-1].last_seen, items[-1].group_id.rsplit(".", 1)[-1])
        if has_more and items
        else None
    )
    return AlertGroupPage(
        category="alerts",
        page=filters.page,
        page_size=filters.page_size,
        total=total,
        has_more=has_more,
        next_cursor=next_cursor,
        items=items,
    )


async def list_members(
    db: AsyncSession, scope: Scope, filters: BoardFilters, group_id: str
) -> GroupMemberPage:
    prefix, ordinal, digest = group_id.split(".")
    try:
        bucket_int = int(ordinal)
        start = datetime.fromtimestamp(bucket_int * BUCKET_SECONDS, UTC)
        # Reject ordinals whose exclusive upper bound cannot be represented.
        _ = start + timedelta(seconds=BUCKET_SECONDS)
    except (OverflowError, OSError, ValueError):
        return GroupMemberPage(page=filters.page, page_size=filters.page_size, total=0, items=[])
    if prefix == "t":
        if _is_empty_scope(scope):
            return GroupMemberPage(
                page=filters.page, page_size=filters.page_size, total=0, items=[]
            )
        # 成员钻取直接走 (tenant, device, board_bucket) 索引；仅当存在待补列行时回退兼容。
        has_unstamped = await _has_unstamped_sources(db, scope)
        c = _telemetry_rows(
            scope, filters, bucket_ordinal=bucket_int, include_unstamped=has_unstamped
        ).c
        digest_predicate = telemetry_digest_expr(c) == digest
    else:
        c = _filtered(scope, filters, "alerts", start).c
        digest_predicate = _digest(c) == digest
    stmt = (
        select(
            c.event_id,
            c.title,
            c.parameter_key,
            c.parameter_sequence,
            c.parameter_batch,
            c.parameter_transition,
            c.parameter_risk,
            c.command_role,
            c.command_generation,
            c.explicit_option,
            c.status,
            c.severity,
            c.seen_at,
            c.occurrence_count,
        )
        .where(digest_predicate)
        .order_by(
            c.parameter_sequence.asc().nulls_last(),
            (c.command_role == "parent").desc(),
            c.seen_at.desc(),
            c.event_id,
        )
    )
    rows, total = await _page(db, stmt, filters)
    return GroupMemberPage(
        page=filters.page,
        page_size=filters.page_size,
        total=total,
        items=[GroupMember.model_validate(row, from_attributes=True) for row in rows],
    )


def _raw_cursor_predicate(cursor: tuple[datetime, str, str, datetime | None] | None) -> Any | None:
    if cursor is None:
        return None
    cur_last, cur_oid, cur_rid, _snap = cursor
    return and_(
        SourceObject.board_last_at <= cur_last,
        or_(
            SourceObject.board_last_at < cur_last,
            and_(
                SourceObject.board_last_at == cur_last,
                SourceObject.source_object_id > cur_oid,
            ),
            and_(
                SourceObject.board_last_at == cur_last,
                SourceObject.source_object_id == cur_oid,
                SourceObject.source_record_id > cur_rid,
            ),
        ),
    )


def _raw_status_predicate(status: EventStatus, scope: Scope) -> Any:
    return _visible_links(scope, status).exists()


def _raw_record_sort_key(item: RawSourceRecord) -> tuple[float, str, str]:
    return (-item.seen_at.timestamp(), item.source_object_id, item.source_record_id)


async def _attach_security_event_ids(
    db: AsyncSession,
    rows: list[RawSourceRecord],
    scope: Scope,
    *,
    status: EventStatus | None = None,
) -> list[RawSourceRecord]:
    if not rows:
        return rows
    record_ids = [item.source_record_id for item in rows]
    stmt = (
        select(SourceEventLink.source_record_id, SourceEventLink.event_id)
        .join(Event, Event.event_id == SourceEventLink.event_id)
        .where(
            SourceEventLink.source_record_id.in_(record_ids),
            _visible_event_filter(scope),
        )
        .order_by(SourceEventLink.source_record_id, SourceEventLink.id)
    )
    if status is not None:
        stmt = stmt.where(Event.status == status.value)
    links = (await db.execute(stmt)).all()
    first_event: dict[str, str] = {}
    for rec_id, eid in links:
        if rec_id not in first_event:
            first_event[rec_id] = eid
    if not first_event:
        return rows
    return [
        item.model_copy(update={"security_event_id": first_event.get(item.source_record_id)})
        for item in rows
    ]


def _raw_contained_condition(filters: BoardFilters) -> Any:
    valid = SourceObject.board_window_valid.is_(True)
    inside_parts: list[ColumnElement[bool]] = [valid]
    if filters.start_time is not None:
        inside_parts.append(SourceObject.board_seen_at >= filters.start_time)
    if filters.end_time is not None:
        inside_parts.append(SourceObject.board_last_at <= filters.end_time)
    return or_(~valid, and_(*inside_parts))


def _raw_straddle_condition(filters: BoardFilters) -> Any:
    valid = SourceObject.board_window_valid.is_(True)
    parts: list[Any] = [valid, ~_raw_contained_condition(filters)]
    if filters.start_time is not None:
        parts.append(SourceObject.board_last_at >= filters.start_time)
    if filters.end_time is not None:
        parts.append(SourceObject.board_seen_at <= filters.end_time)
    return and_(*parts)


async def _fetch_raw_indexed_rows(
    db: AsyncSession,
    scope: Scope,
    filters: BoardFilters,
    *,
    snapshot_at: datetime | None,
    cursor: tuple[datetime, str, str, datetime | None] | None,
    fetch_limit: int,
) -> list[RawSourceRecord]:
    base_conds: list[Any] = [SourceObject.board_seen_at.is_not(None)]
    if snapshot_at is not None:
        base_conds.append(SourceObject.created_at <= snapshot_at)
    if filters.status is not None:
        base_conds.append(_raw_status_predicate(filters.status, scope))
    if filters.severity is not None:
        base_conds.append(SourceObject.board_severity == filters.severity.value)
    if filters.event_type is not None:
        base_conds.append(SourceObject.board_event_type == filters.event_type.value)
    if filters.start_time is not None or filters.end_time is not None:
        base_conds.append(_raw_contained_condition(filters))
        if filters.start_time is not None:
            base_conds.append(SourceObject.board_last_at >= filters.start_time)
        if filters.end_time is not None:
            base_conds.append(SourceObject.board_last_at <= filters.end_time)
    cur_pred = _raw_cursor_predicate(cursor)
    if cur_pred is not None:
        base_conds.append(cur_pred)

    cols = [
        SourceObject.source_record_id,
        SourceObject.source_object_id,
        SourceObject.connector_id.label("device_id"),
        SourceObject.source_product,
        SourceObject.board_event_name.label("event_name"),
        SourceObject.board_event_type.label("event_type"),
        SourceObject.board_severity.label("severity"),
        SourceObject.board_last_at.label("seen_at"),
        func.coalesce(SourceObject.board_weight, 1).label("occurrence_count"),
    ]

    if (
        scope is not None
        and scope[1] is not None
        and 1 <= len(scope[1]) <= _PER_DEVICE_LATERAL_LIMIT
    ):
        tenant, devices = scope
        dev_from = select(
            func.unnest(cast(literal(sorted(devices)), ARRAY(String))).label("device_id")
        ).subquery("dev_scope")
        inner_where = [
            SourceObject.source_tenant_id == tenant,
            SourceObject.connector_id == dev_from.c.device_id,
            *base_conds,
        ]
        if probe_access_policy() is not None:
            inner_where.append(SourceObject.source_product.in_(PROBE_PRODUCTS))
        inner = (
            select(*cols)
            .where(*inner_where)
            .order_by(
                SourceObject.board_last_at.desc(),
                SourceObject.source_object_id.asc(),
                SourceObject.source_record_id.asc(),
            )
            .limit(fetch_limit)
            .correlate(dev_from)
            .lateral("per_dev_raw")
        )
        stmt = (
            select(inner)
            .select_from(dev_from.join(inner, true()))
            .order_by(
                inner.c.seen_at.desc(),
                inner.c.source_object_id.asc(),
                inner.c.source_record_id.asc(),
            )
            .limit(fetch_limit)
        )
    else:
        stmt = (
            select(*cols)
            .where(*_source_scope(scope), *base_conds)
            .order_by(
                SourceObject.board_last_at.desc(),
                SourceObject.source_object_id.asc(),
                SourceObject.source_record_id.asc(),
            )
            .limit(fetch_limit)
        )
    rows = (await db.execute(stmt)).all()
    return [RawSourceRecord.model_validate(row, from_attributes=True) for row in rows]


async def _fetch_raw_straddling_rows(
    db: AsyncSession,
    scope: Scope,
    filters: BoardFilters,
    *,
    snapshot_at: datetime | None,
    cursor: tuple[datetime, str, str, datetime | None] | None,
) -> list[RawSourceRecord]:
    if filters.start_time is None and filters.end_time is None:
        return []
    conds: list[Any] = [
        *_source_scope(scope),
        SourceObject.board_seen_at.is_not(None),
        _raw_straddle_condition(filters),
    ]
    if snapshot_at is not None:
        conds.append(SourceObject.created_at <= snapshot_at)
    if filters.status is not None:
        conds.append(_raw_status_predicate(filters.status, scope))
    if filters.severity is not None:
        conds.append(SourceObject.board_severity == filters.severity.value)
    if filters.event_type is not None:
        conds.append(SourceObject.board_event_type == filters.event_type.value)
    window = _window_lateral(filters)
    last_expr = func.coalesce(window.c.last_at, SourceObject.board_last_at)
    occ_expr = func.coalesce(window.c.total, SourceObject.board_weight, 1)
    conds.append(window.c.total.is_not(None))
    if cursor is not None:
        cur_last, cur_oid, cur_rid, _snap = cursor
        conds.append(
            or_(
                last_expr < cur_last,
                and_(last_expr == cur_last, SourceObject.source_object_id > cur_oid),
                and_(
                    last_expr == cur_last,
                    SourceObject.source_object_id == cur_oid,
                    SourceObject.source_record_id > cur_rid,
                ),
            )
        )
    stmt = (
        select(
            SourceObject.source_record_id,
            SourceObject.source_object_id,
            SourceObject.connector_id.label("device_id"),
            SourceObject.source_product,
            SourceObject.board_event_name.label("event_name"),
            SourceObject.board_event_type.label("event_type"),
            SourceObject.board_severity.label("severity"),
            last_expr.label("seen_at"),
            occ_expr.label("occurrence_count"),
        )
        .select_from(SourceObject.__table__.join(window, true()))
        .where(*conds)
    )
    rows = (await db.execute(stmt)).all()
    return [RawSourceRecord.model_validate(row, from_attributes=True) for row in rows]


async def list_raw_sources_live(
    db: AsyncSession,
    scope: Scope,
    filters: BoardFilters,
    *,
    snapshot_at: datetime | None = None,
    cursor: tuple[datetime, str, str, datetime | None] | None = None,
    include_total: bool = True,
) -> RawSourcePage:
    """全量慢速基准（用于未补齐历史数据回退及一致性回归比对）。"""
    if _is_empty_scope(scope):
        return RawSourcePage(
            page=filters.page,
            page_size=filters.page_size,
            total=0,
            has_more=False,
            snapshot_at=snapshot_at,
            items=[],
        )
    seen = _source_seen()
    name = func.coalesce(_source_field("source_event_name"), SourceObject.source_object_id)
    raw_type = func.coalesce(_source_field("event_type"), "A9_SYS_LOG")
    event_type = case(
        (raw_type.in_(tuple(item.value for item in EventType)), raw_type), else_="A9_SYS_LOG"
    )
    raw_severity = func.lower(
        func.coalesce(_source_field("probe_severity"), _source_field("severity"), "low")
    )
    severity = case(
        (raw_severity.in_(tuple(item.value for item in Severity)), raw_severity), else_="low"
    )
    count = _source_field("window_agg_count")
    occurrences = case((count.op("~")("^[1-9][0-9]{0,9}$"), cast(count, BigInteger)), else_=1)
    links = _visible_links(scope, filters.status)
    linked_event = links.order_by(SourceEventLink.id).limit(1).scalar_subquery()
    conditions = _source_scope(scope)
    if snapshot_at is not None:
        conditions.append(SourceObject.created_at <= snapshot_at)
    if filters.status is not None:
        conditions.append(links.exists())
    if filters.severity is not None:
        conditions.append(severity == filters.severity.value)
    if filters.event_type is not None:
        conditions.append(event_type == filters.event_type.value)
    table, _first, last, occurrences = _source_windows(filters, conditions, seen, occurrences)
    base_stmt = (
        select(
            SourceObject.source_record_id,
            SourceObject.source_object_id,
            SourceObject.connector_id.label("device_id"),
            SourceObject.source_product,
            name.label("event_name"),
            event_type.label("event_type"),
            severity.label("severity"),
            last.label("seen_at"),
            occurrences.label("occurrence_count"),
            linked_event.label("security_event_id"),
        )
        .select_from(table)
        .where(*conditions)
        .order_by(
            last.desc(), SourceObject.source_object_id.asc(), SourceObject.source_record_id.asc()
        )
    )
    if cursor is not None:
        cur_last, cur_oid, cur_rid, _snap = cursor
        page_stmt = base_stmt.where(
            or_(
                last < cur_last,
                and_(last == cur_last, SourceObject.source_object_id > cur_oid),
                and_(
                    last == cur_last,
                    SourceObject.source_object_id == cur_oid,
                    SourceObject.source_record_id > cur_rid,
                ),
            )
        )
        rows = list((await db.execute(page_stmt.limit(filters.page_size + 1))).all())
        has_more = len(rows) > filters.page_size
        items = [
            RawSourceRecord.model_validate(r, from_attributes=True)
            for r in rows[: filters.page_size]
        ]
        total = (
            int(
                await db.scalar(
                    select(func.count()).select_from(base_stmt.order_by(None).subquery())
                )
                or 0
            )
            if include_total
            else None
        )
    else:
        rows, total = await _page(db, base_stmt, filters)
        items = [RawSourceRecord.model_validate(r, from_attributes=True) for r in rows]
        has_more = (filters.page - 1) * filters.page_size + len(items) < total
    next_cursor = (
        encode_raw_cursor(
            items[-1].seen_at,
            items[-1].source_object_id,
            items[-1].source_record_id,
            snapshot_at,
        )
        if has_more and items
        else None
    )
    return RawSourcePage(
        page=filters.page,
        page_size=filters.page_size,
        total=total
        if include_total or (cursor is None and filters.page == 1 and not has_more)
        else None,
        has_more=has_more,
        next_cursor=next_cursor,
        snapshot_at=snapshot_at,
        items=items,
    )


async def count_raw_sources(
    db: AsyncSession,
    scope: Scope,
    filters: BoardFilters,
    *,
    snapshot_at: datetime | None = None,
) -> tuple[int, datetime]:
    """与分页共享同一快照和实时授权的精确总数查询，独立于首页取数路径。"""
    effective_snapshot = snapshot_at
    if effective_snapshot is None and isinstance(filters, RawSourceFilters):
        if filters.snapshot_at is not None:
            effective_snapshot = filters.snapshot_at.astimezone(UTC)
        elif filters.cursor is not None:
            _, _, _, effective_snapshot = decode_raw_cursor(filters.cursor)
    if effective_snapshot is None:
        effective_snapshot = await db.scalar(select(func.clock_timestamp()))
    assert effective_snapshot is not None
    if _is_empty_scope(scope):
        return 0, effective_snapshot
    if await _has_unstamped_sources(db, scope):
        fallback = await list_raw_sources_live(
            db,
            scope,
            filters.model_copy(update={"page": 1, "page_size": 1}),
            snapshot_at=effective_snapshot,
            include_total=True,
        )
        return int(fallback.total or 0), effective_snapshot

    base_conds: list[Any] = [
        *_source_scope(scope),
        SourceObject.board_seen_at.is_not(None),
        SourceObject.created_at <= effective_snapshot,
    ]
    if filters.status is not None:
        base_conds.append(_raw_status_predicate(filters.status, scope))
    if filters.severity is not None:
        base_conds.append(SourceObject.board_severity == filters.severity.value)
    if filters.event_type is not None:
        base_conds.append(SourceObject.board_event_type == filters.event_type.value)

    if filters.start_time is None and filters.end_time is None:
        total = int(
            await db.scalar(select(func.count()).select_from(SourceObject).where(*base_conds)) or 0
        )
        return total, effective_snapshot

    contained_conds = [*base_conds, _raw_contained_condition(filters)]
    if filters.start_time is not None:
        contained_conds.append(SourceObject.board_last_at >= filters.start_time)
    if filters.end_time is not None:
        contained_conds.append(SourceObject.board_last_at <= filters.end_time)
    contained_count = int(
        await db.scalar(select(func.count()).select_from(SourceObject).where(*contained_conds)) or 0
    )

    window = _window_lateral(filters)
    straddle_count = int(
        await db.scalar(
            select(func.count())
            .select_from(SourceObject.__table__.join(window, true()))
            .where(*base_conds, _raw_straddle_condition(filters), window.c.total.is_not(None))
        )
        or 0
    )
    return contained_count + straddle_count, effective_snapshot


async def list_raw_sources(
    db: AsyncSession, scope: Scope, filters: BoardFilters
) -> RawSourcePage:
    """原始来源检索：索引游标直取首页，精确总数与快照独立可查，撤权即时生效。"""
    cursor_str = filters.cursor if isinstance(filters, RawSourceFilters) else None
    cursor = decode_raw_cursor(cursor_str) if cursor_str is not None else None
    include_total = filters.include_total if isinstance(filters, RawSourceFilters) else False
    snapshot_at: datetime | None = None
    if isinstance(filters, RawSourceFilters) and filters.snapshot_at is not None:
        snapshot_at = filters.snapshot_at.astimezone(UTC)
    elif cursor is not None and cursor[3] is not None:
        snapshot_at = cursor[3]
    if snapshot_at is None:
        snapshot_at = await db.scalar(select(func.clock_timestamp()))
    assert snapshot_at is not None

    if _is_empty_scope(scope):
        return RawSourcePage(
            page=filters.page,
            page_size=filters.page_size,
            total=0,
            has_more=False,
            snapshot_at=snapshot_at,
            items=[],
        )

    if await _has_unstamped_sources(db, scope):
        return await list_raw_sources_live(
            db,
            scope,
            filters,
            snapshot_at=snapshot_at,
            cursor=cursor,
            include_total=include_total,
        )

    offset = 0 if cursor is not None else (filters.page - 1) * filters.page_size
    fetch_limit = offset + filters.page_size + 1

    indexed = await _fetch_raw_indexed_rows(
        db,
        scope,
        filters,
        snapshot_at=snapshot_at,
        cursor=cursor,
        fetch_limit=fetch_limit,
    )
    straddling = await _fetch_raw_straddling_rows(
        db,
        scope,
        filters,
        snapshot_at=snapshot_at,
        cursor=cursor,
    )
    if straddling:
        merged = sorted([*indexed, *straddling], key=_raw_record_sort_key)
    else:
        merged = indexed

    has_more = len(merged) > offset + filters.page_size
    page_items = merged[offset : offset + filters.page_size]
    page_items = await _attach_security_event_ids(db, page_items, scope, status=filters.status)
    next_cursor = (
        encode_raw_cursor(
            page_items[-1].seen_at,
            page_items[-1].source_object_id,
            page_items[-1].source_record_id,
            snapshot_at,
        )
        if has_more and page_items
        else None
    )

    total: int | None = None
    if cursor is None and offset == 0 and not has_more:
        total = len(page_items)
    elif include_total:
        total, snapshot_at = await count_raw_sources(
            db, scope, filters, snapshot_at=snapshot_at
        )

    return RawSourcePage(
        page=filters.page,
        page_size=filters.page_size,
        total=total,
        has_more=has_more,
        next_cursor=next_cursor,
        snapshot_at=snapshot_at,
        items=page_items,
    )
