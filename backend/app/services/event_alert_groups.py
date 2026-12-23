"""Read-only, scoped event board. Group IDs locate a bucket; they never grant access."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, Field, model_validator
from sqlalchemy import (
    BigInteger,
    Text,
    and_,
    case,
    cast,
    column,
    exists,
    extract,
    false,
    func,
    literal_column,
    null,
    or_,
    select,
    true,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.ohos_probe.command_display import RULE as ENCODED
from app.core.probe_access import PROBE_PRODUCTS, event_scope_filter
from app.db.models import SecurityEvent as Event
from app.db.models import SourceEventLink, SourceObject
from app.models.enums import EventStatus, EventType, FinalVerdict, Severity
from app.services import parameter_view

BUCKET_SECONDS = 600
Scope = tuple[str, frozenset[str]] | None
Category = Literal["alerts", "telemetry"]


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


class GroupFilters(BoardFilters):
    category: Category = "alerts"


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


class AlertGroupPage(BaseModel):
    category: Category
    bucket_seconds: int = BUCKET_SECONDS
    page: int
    page_size: int
    total: int
    items: list[AlertGroup]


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
    total: int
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
        column["source_event_name"].astext == parameter_view.PARAMETER,
        column["agg_key"].astext.like("A5:PARAM:%"),
        column["action"].astext == "parameter_change",
    )
    if key == "agg_key":
        # 仅保留新批次摘要，旧值也不能成为分组哈希输入。
        return case((and_(parameter, ~value.op("~")("^A5:PARAM:[a-f0-9]{64}$")), None), else_=value)
    return case((parameter, parameter_view.TITLE if key == "title" else None), else_=value)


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
    clean = field("source_event_name") == parameter_view.PARAMETER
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
        field("source_event_name") == parameter_view.PARAMETER, (event_ms - ms).between(0, 2000)
    )
    return cast(func.floor(case((valid, ms), else_=event_ms) / (1000 * BUCKET_SECONDS)), BigInteger)


def _parameter_key(field, event_id):
    # 归并同批同类通知，开启、关闭、首次未知和独立规则分别展示。
    digest = field("agg_key")
    return case(
        (
            field("source_event_name") == parameter_view.PARAMETER,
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
            _field("ioc_rule_id") == ENCODED,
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
        conditions.append(event_scope_filter(*scope))
    for name in ("status", "severity", "event_type"):
        value = getattr(filters, name)
        if value is not None:
            conditions.append(getattr(Event, name) == value.value)
    if filters.start_time is not None:
        conditions.append(seen >= filters.start_time)
    if filters.end_time is not None:
        conditions.append(seen <= filters.end_time)
    ref = Event.creation_source_ref
    encoded = and_(_field("source_event_name") == "PROC_EXEC", _field("ioc_rule_id") == ENCODED)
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
    return _project_field(SourceObject.normalized, key, func.nullif(SourceObject.normalized[key].astext, ""))


def _source_seen() -> Any:
    return func.coalesce(SourceObject.source_updated_at, SourceObject.ingested_at, SourceObject.created_at)


def _source_scope(scope: Scope) -> list[Any]:
    if scope is None:
        return []
    tenant, devices = scope
    return [
        SourceObject.source_product.in_(PROBE_PRODUCTS),
        SourceObject.source_tenant_id == tenant,
        SourceObject.connector_id.in_(devices),
    ]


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
        if start.year > 1:
            conditions.append(seen >= start - timedelta(seconds=120))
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
    parts = func.jsonb_array_elements(
        case((valid, values), else_=literal_column("'[]'::jsonb"))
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
    conditions.append(or_(~valid, window.c.total.is_not(None)))
    return (
        table.outerjoin(window, true()),
        func.coalesce(window.c.first_at, seen),
        func.coalesce(window.c.last_at, seen),
        func.coalesce(window.c.total, occurrences),
    )


def _telemetry_rows(scope: Scope, filters: BoardFilters, bucket_start: datetime | None = None) -> Any:
    """未提升的来源。状态筛选无法匹配遥测，因为它们没有案件状态。"""
    seen = _source_seen()
    name = func.coalesce(_source_field("source_event_name"), SourceObject.source_object_id)
    raw_type = func.coalesce(_source_field("event_type"), "A9_SYS_LOG")
    event_type = case((raw_type.in_(tuple(item.value for item in EventType)), raw_type), else_="A9_SYS_LOG")
    raw_severity = func.lower(func.coalesce(_source_field("probe_severity"), _source_field("severity"), "low"))
    severity = case((raw_severity.in_(tuple(item.value for item in Severity)), raw_severity), else_="low")
    bundle, process = _source_field("bundle_name"), _source_field("process_name")
    pid = case((and_(bundle.is_(None), process.is_(None)), _source_field("pid")))
    count = _source_field("window_agg_count")
    occurrences = case((count.op("~")("^[1-9][0-9]{0,9}$"), cast(count, BigInteger)), else_=1)
    conditions = [
        *_source_scope(scope),
        ~exists(
            select(SourceEventLink.id).where(
                SourceEventLink.source_record_id == SourceObject.source_record_id
            )
        ),
    ]
    if filters.status is not None:
        conditions.append(false())
    if filters.severity is not None:
        conditions.append(severity == filters.severity.value)
    if filters.event_type is not None:
        conditions.append(event_type == filters.event_type.value)
    table, first, last, occurrences = _source_windows(filters, conditions, seen, occurrences)
    if bucket_start is not None:
        conditions.extend(
            (seen >= bucket_start, seen < bucket_start + timedelta(seconds=BUCKET_SECONDS + 2))
        )
    return select(
        SourceObject.source_tenant_id.label("tenant_id"),
        SourceObject.connector_id.label("device_id"),
        SourceObject.source_product.label("source_product"),
        event_type.label("event_type"),
        name.label("event_name"),
        _source_field("chain_rule_id").label("chain_rule"),
        _source_field("ioc_rule_id").label("ioc_rule"),
        bundle.label("bundle"),
        process.label("process"),
        pid.label("pid"),
        _source_field("uid").label("uid"),
        _parameter_key(_source_field, SourceObject.source_object_id).label("probe_key"),
        _parameter_bucket(_source_field, seen).label("bucket"),
        *_parameter_columns(_source_field),
        null().label("command_role"),
        null().label("command_generation"),
        null().label("explicit_option"),
        SourceObject.source_object_id.label("event_id"),
        func.coalesce(_source_field("title"), name).label("title"),
        null().label("status"),
        severity.label("severity"),
        first.label("seen_at"),
        last.label("last_at"),
        occurrences.label("occurrence_count"),
    ).select_from(table).where(*conditions).subquery()


async def list_groups(db: AsyncSession, scope: Scope, filters: GroupFilters) -> AlertGroupPage:
    if filters.category == "telemetry":
        c = _telemetry_rows(scope, filters).c
    else:
        c = _filtered(scope, filters, "alerts").c
    levels = list(Severity)
    rank = case({s.value: i for i, s in enumerate(levels)}, value=c.severity, else_=0)
    grouped = (
        select(
            *_keys(c),
            func.count().label("event_count"),
            func.sum(c.occurrence_count).label("occurrence_count"),
            func.min(c.seen_at).label("first_seen"),
            func.max(c.last_at if filters.category == "telemetry" else c.seen_at).label(
                "last_seen"
            ),
            func.max(rank).label("severity_rank"),
            *(
                []
                if filters.category == "telemetry"
                else [
                    func.count(func.distinct(c.actor_boot)).label("boots"),
                    func.count(func.distinct(c.actor_key)).label("instances"),
                    func.count().filter(c.status != "closed").label("pending"),
                    # 级别为单个数字。平级取稳定 ID，避免对大分组构造无界数组。
                    func.substr(func.max(cast(rank, Text) + c.event_id), 2).label("representative"),
                ]
            ),
        )
        .group_by(*_keys(c))
        .subquery()
    )
    g = grouped.c
    stmt = select(grouped, _digest(g).label("digest")).order_by(g.last_seen.desc(), "digest")
    rows, total = await _page(db, stmt, filters)
    prefix = "a" if filters.category == "alerts" else "t"
    items = [
        AlertGroup(
            group_id=f"{prefix}.{r.bucket}.{r.digest}",
            tenant_id=r.tenant_id,
            device_id=r.device_id,
            source_product=r.source_product,
            event_type=r.event_type,
            event_name=r.event_name,
            rule_id=r.chain_rule or r.ioc_rule,
            subject=r.bundle or r.process or (f"PID {r.pid}" if r.pid else None),
            severity=levels[r.severity_rank],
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
    return AlertGroupPage(
        category=filters.category,
        page=filters.page,
        page_size=filters.page_size,
        total=total,
        items=items,
    )


async def list_members(
    db: AsyncSession, scope: Scope, filters: BoardFilters, group_id: str
) -> GroupMemberPage:
    prefix, ordinal, digest = group_id.split(".")
    try:
        start = datetime.fromtimestamp(int(ordinal) * BUCKET_SECONDS, UTC)
        # Reject ordinals whose exclusive upper bound cannot be represented.
        _ = start + timedelta(seconds=BUCKET_SECONDS)
    except (OverflowError, OSError, ValueError):
        return GroupMemberPage(page=filters.page, page_size=filters.page_size, total=0, items=[])
    if prefix == "t":
        c = _telemetry_rows(scope, filters, start).c
    else:
        c = _filtered(scope, filters, "alerts", start).c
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
        .where(_digest(c) == digest)
        .order_by(c.parameter_sequence.asc().nulls_last(), (c.command_role == "parent").desc(),
                  c.seen_at.desc(), c.event_id)
    )
    rows, total = await _page(db, stmt, filters)
    return GroupMemberPage(
        page=filters.page,
        page_size=filters.page_size,
        total=total,
        items=[GroupMember.model_validate(row, from_attributes=True) for row in rows],
    )


async def list_raw_sources(db: AsyncSession, scope: Scope, filters: BoardFilters) -> RawSourcePage:
    """来源检索。未关联安全事件的遥测也会返回，且不带案件状态。"""
    seen = _source_seen()
    name = func.coalesce(_source_field("source_event_name"), SourceObject.source_object_id)
    raw_type = func.coalesce(_source_field("event_type"), "A9_SYS_LOG")
    event_type = case((raw_type.in_(tuple(item.value for item in EventType)), raw_type), else_="A9_SYS_LOG")
    raw_severity = func.lower(func.coalesce(_source_field("probe_severity"), _source_field("severity"), "low"))
    severity = case((raw_severity.in_(tuple(item.value for item in Severity)), raw_severity), else_="low")
    count = _source_field("window_agg_count")
    occurrences = case((count.op("~")("^[1-9][0-9]{0,9}$"), cast(count, BigInteger)), else_=1)
    linked_event = (
        select(SourceEventLink.event_id)
        .where(SourceEventLink.source_record_id == SourceObject.source_record_id)
        .order_by(SourceEventLink.id)
        .limit(1)
        .scalar_subquery()
    )
    conditions = _source_scope(scope)
    if filters.status is not None:
        conditions.append(
            exists(
                select(SourceEventLink.id)
                .join(Event, Event.event_id == SourceEventLink.event_id)
                .where(
                    SourceEventLink.source_record_id == SourceObject.source_record_id,
                    Event.status == filters.status.value,
                )
            )
        )
    if filters.severity is not None:
        conditions.append(severity == filters.severity.value)
    if filters.event_type is not None:
        conditions.append(event_type == filters.event_type.value)
    table, first, last, occurrences = _source_windows(filters, conditions, seen, occurrences)
    stmt = (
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
        .order_by(last.desc(), SourceObject.source_object_id)
    )
    rows, total = await _page(db, stmt, filters)
    return RawSourcePage(
        page=filters.page,
        page_size=filters.page_size,
        total=total,
        items=[RawSourceRecord.model_validate(row, from_attributes=True) for row in rows],
    )
