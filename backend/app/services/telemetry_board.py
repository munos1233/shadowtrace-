"""普通遥测看板列固化、分时段增量聚合与可恢复后台回填。"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Text,
    and_,
    case,
    cast,
    delete,
    exists,
    func,
    insert,
    literal,
    or_,
    select,
    text,
)
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.contracts import get_parameter_view_port, get_telemetry_evidence_port
from app.core.probe_access import PROBE_PRODUCTS
from app.db.models import (
    ProbeTelemetryBackfill,
    ProbeTelemetryBucket,
    ProbeTelemetryBucketStat,
    ProbeTelemetryDirty,
    SourceEventLink,
    SourceObject,
)
from app.models.enums import EventType, Severity

BUCKET_SECONDS = 600
BACKFILL_TASK_KEY = "source_board_backfill"
_WEIGHT = re.compile(r"^[1-9][0-9]{0,9}$")
_MS = re.compile(r"^[1-9][0-9]{0,12}$")
_BATCH = re.compile(r"^[1-9][0-9]{12}$")
_PARAM_KEY = re.compile(r"^persist\.[a-zA-Z0-9_.:-]{1,240}$")
_PARAM_DIGEST = re.compile(r"^A5:PARAM:[a-f0-9]{64}$")
_WINDOW_NAMES = frozenset({"HILOG_SELINUX_DENIED", "COLLECTOR_GAP"})
_EVENT_TYPES = frozenset(item.value for item in EventType)
_SEVERITIES = frozenset(item.value for item in Severity)
_SEVERITY_RANK = {item.value: idx for idx, item in enumerate(Severity)}
_RANK_TO_SEVERITY = {idx: item.value for idx, item in enumerate(Severity)}


def _text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    stripped = str(value).strip()
    return stripped or None


def _seen(row: SourceObject) -> datetime:
    return (
        row.source_updated_at
        or row.ingested_at
        or row.created_at
        or row.board_seen_at
        or datetime.now(UTC)
    )


def _is_parameter_row(normalized: dict[str, Any]) -> bool:
    name = _text(normalized.get("source_event_name")) or ""
    agg = _text(normalized.get("agg_key")) or ""
    action = _text(normalized.get("action")) or ""
    return (
        name == get_parameter_view_port().parameter_event_name
        or agg.startswith("A5:PARAM:")
        or action == "parameter_change"
    )


def _clock_segment(normalized: dict[str, Any], raw_payload: dict[str, Any]) -> str:
    attrs = normalized.get("attributes")
    attrs = attrs if isinstance(attrs, dict) else {}
    boot_raw = (
        normalized.get("boot_id")
        or attrs.get("boot_id")
        or raw_payload.get("bootId")
    )
    boot = get_telemetry_evidence_port().normalized_boot_id(boot_raw) or (_text(boot_raw) if isinstance(boot_raw, str) else "")
    if boot and len(boot) > 64:
        boot = boot[:64]
    event_clock = raw_payload.get("eventClock")
    event_clock = event_clock if isinstance(event_clock, dict) else {}
    seg_raw = (
        attrs.get("clock_segment")
        if attrs.get("clock_segment") is not None
        else normalized.get("clock_segment")
        if normalized.get("clock_segment") is not None
        else event_clock.get("segment")
    )
    seg = ""
    if isinstance(seg_raw, int) and not isinstance(seg_raw, bool) and seg_raw >= 0:
        seg = str(seg_raw)
    elif isinstance(seg_raw, str) and seg_raw.strip().isdigit():
        seg = seg_raw.strip()[:20]
    if boot and seg:
        return f"{boot}:{seg}"
    if seg:
        return f":{seg}"
    if boot:
        return f"{boot}:"
    return ""


def _rule_revision(
    normalized: dict[str, Any], raw_payload: dict[str, Any], state_version: int | None
) -> str:
    attrs = normalized.get("attributes")
    attrs = attrs if isinstance(attrs, dict) else {}
    rule_rev = (
        _text(normalized.get("rule_revision"))
        or _text(attrs.get("rule_revision"))
        or _text(normalized.get("rule_version"))
        or _text(attrs.get("rule_version"))
        or _text(normalized.get("ioc_rule_version"))
        or _text(attrs.get("ioc_rule_version"))
    )
    exec_obj = raw_payload.get("execRevision")
    exec_obj = exec_obj if isinstance(exec_obj, dict) else {}
    exec_rev = (
        _text(normalized.get("exec_revision"))
        or _text(attrs.get("exec_revision"))
        or _text(exec_obj.get("number"))
    )
    source_rev = int(state_version or 1)
    parts: list[str] = []
    if rule_rev:
        parts.append(f"r={rule_rev[:64]}")
    if exec_rev:
        parts.append(f"e={exec_rev[:32]}")
    if source_rev > 1 or parts:
        parts.append(f"s={source_rev}")
    return "|".join(parts)


def _gap_reason(
    name: str, normalized: dict[str, Any], raw_payload: dict[str, Any]
) -> str:
    if name != "COLLECTOR_GAP":
        return ""
    attrs = normalized.get("attributes")
    attrs = attrs if isinstance(attrs, dict) else {}
    source = raw_payload.get("source")
    source = source if isinstance(source, dict) else {}
    payload = raw_payload.get("payload")
    payload = payload if isinstance(payload, dict) else {}
    layer = (
        _text(normalized.get("source_layer"))
        or _text(attrs.get("source_layer"))
        or _text(source.get("layer"))
    )
    reason = (
        _text(normalized.get("gap_reason"))
        or _text(attrs.get("gap_reason"))
        or _text(attrs.get("reason"))
        or _text(payload.get("reason"))
    )
    if not layer and not reason:
        return ""
    return f"{(layer or '')[:48]}:{(reason or '')[:64]}"


def stamp_source_board(row: SourceObject) -> None:
    """将来源对象的看板时间、权重、分桶与抗吞并维度固化到可索引列。"""
    normalized = row.normalized if isinstance(row.normalized, dict) else {}
    raw_payload = row.raw_payload if isinstance(row.raw_payload, dict) else {}
    seen = _seen(row)
    name = _text(normalized.get("source_event_name")) or row.source_object_id
    raw_type = _text(normalized.get("event_type")) or "A9_SYS_LOG"
    event_type = raw_type if raw_type in _EVENT_TYPES else "A9_SYS_LOG"
    raw_severity = (
        _text(normalized.get("probe_severity")) or _text(normalized.get("severity")) or "low"
    ).lower()
    severity = raw_severity if raw_severity in _SEVERITIES else "low"
    parameter = _is_parameter_row(normalized)
    if parameter:
        bundle = None
        process = None
        pid = None
        uid = None
        title = get_parameter_view_port().redacted_title
    else:
        bundle = _text(normalized.get("bundle_name"))
        process = _text(normalized.get("process_name"))
        pid = _text(normalized.get("pid")) if bundle is None and process is None else None
        uid = _text(normalized.get("uid"))
        title = _text(normalized.get("title")) or name
    weight_raw = _text(normalized.get("window_agg_count"))
    weight = int(weight_raw) if weight_raw and _WEIGHT.fullmatch(weight_raw) else 1
    last = seen
    window_valid = False
    if row.source_product in PROBE_PRODUCTS and name in _WINDOW_NAMES:
        last_ms = _text(normalized.get("telemetry_last_ms"))
        if last_ms and _MS.fullmatch(last_ms):
            last = datetime.fromtimestamp(int(last_ms) / 1000, tz=UTC)
        windows = normalized.get("telemetry_windows")
        if isinstance(windows, list) and 2 <= len(windows) <= 12:
            window_valid = True
    bucket_ms = int(seen.timestamp() * 1000)
    if name == get_parameter_view_port().parameter_event_name:
        batch = _text(normalized.get("parameter_batch_start_ms"))
        if batch and _BATCH.fullmatch(batch):
            batch_ms = int(batch)
            if 0 <= bucket_ms - batch_ms <= 2000:
                bucket_ms = batch_ms
    probe_key = _text(normalized.get("agg_key"))
    if parameter and probe_key and not _PARAM_DIGEST.fullmatch(probe_key):
        probe_key = None
    if name == get_parameter_view_port().parameter_event_name:
        probe_key = "/".join(
            [
                probe_key or row.source_object_id,
                _text(normalized.get("parameter_transition")) or "",
                _text(normalized.get("parameter_risk")) or "",
                _text(normalized.get("ioc_matched")) or "",
                _text(normalized.get("explicit_alert")) or "",
            ]
        )
        key = _text(normalized.get("parameter_key"))
        row.board_parameter_key = key if key and _PARAM_KEY.fullmatch(key) else None
    else:
        row.board_parameter_key = None
    row.board_seen_at = seen
    row.board_last_at = last
    row.board_weight = weight
    row.board_bucket = bucket_ms // (1000 * BUCKET_SECONDS)
    row.board_event_name = name
    row.board_event_type = event_type
    row.board_severity = severity
    row.board_bundle = bundle
    row.board_process = process
    row.board_pid = pid
    row.board_uid = uid
    row.board_probe_key = probe_key
    row.board_chain_rule = _text(normalized.get("chain_rule_id"))
    row.board_ioc_rule = _text(normalized.get("ioc_rule_id"))
    row.board_title = title
    row.board_window_valid = window_valid
    row.board_clock_segment = _clock_segment(normalized, raw_payload)
    row.board_rule_revision = _rule_revision(
        normalized, raw_payload, getattr(row, "current_state_version", 1)
    )
    row.board_gap_reason = _gap_reason(name, normalized, raw_payload)


def telemetry_key_columns(c: Any) -> list[Any]:
    """普通遥测分组唯一维度，与增量预聚合表和原始成员钻取共用同一键定义。"""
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
        c.clock_segment,
        c.rule_revision,
        c.gap_reason,
    ]


def telemetry_digest_expr(c: Any) -> Any:
    identity = cast(func.jsonb_build_array(*telemetry_key_columns(c)), Text)
    return func.encode(func.sha256(func.convert_to(identity, "UTF8")), "hex")


async def _rebuild_bucket_keys(
    session: AsyncSession, bucket_keys: list[tuple[str, str, int]]
) -> int:
    if not bucket_keys:
        return 0
    await session.execute(text("SET LOCAL jit=off"))
    unique_keys = sorted(set(bucket_keys))
    by_device: dict[tuple[str, str], list[int]] = defaultdict(list)
    for tenant_id, device_id, bucket in unique_keys:
        by_device[(tenant_id, device_id)].append(bucket)

    src = SourceObject
    for (tenant_id, device_id), all_buckets in by_device.items():
        # 按单设备每批 16 个桶精确走 ix_source_object_probe_bucket，避免跨设备全表扫描与落盘排序。
        for offset in range(0, len(all_buckets), 16):
            bkts = all_buckets[offset : offset + 16]
            await session.execute(
                delete(ProbeTelemetryBucket).where(
                    ProbeTelemetryBucket.tenant_id == tenant_id,
                    ProbeTelemetryBucket.device_id == device_id,
                    ProbeTelemetryBucket.bucket.in_(bkts),
                )
            )
            await session.execute(
                delete(ProbeTelemetryBucketStat).where(
                    ProbeTelemetryBucketStat.tenant_id == tenant_id,
                    ProbeTelemetryBucketStat.device_id == device_id,
                    ProbeTelemetryBucketStat.bucket.in_(bkts),
                )
            )
            raw = (
                select(
                    src.source_tenant_id.label("tenant_id"),
                    src.connector_id.label("device_id"),
                    src.source_product.label("source_product"),
                    src.board_event_type.label("event_type"),
                    src.board_event_name.label("event_name"),
                    src.board_chain_rule.label("chain_rule"),
                    src.board_ioc_rule.label("ioc_rule"),
                    src.board_bundle.label("bundle"),
                    src.board_process.label("process"),
                    src.board_pid.label("pid"),
                    src.board_uid.label("uid"),
                    src.board_probe_key.label("probe_key"),
                    src.board_bucket.label("bucket"),
                    func.coalesce(src.board_clock_segment, "").label("clock_segment"),
                    func.coalesce(src.board_rule_revision, "").label("rule_revision"),
                    func.coalesce(src.board_gap_reason, "").label("gap_reason"),
                    src.board_severity.label("severity"),
                    src.board_seen_at.label("seen_at"),
                    src.board_last_at.label("last_at"),
                    func.coalesce(src.board_weight, 1).label("occurrence_count"),
                    func.coalesce(src.board_window_valid, False).label("window_valid"),
                )
                .where(
                    src.source_tenant_id == tenant_id,
                    src.connector_id == device_id,
                    src.board_bucket.in_(bkts),
                    src.board_seen_at.is_not(None),
                    src.board_clock_segment.is_not(None),
                    ~exists(
                        select(SourceEventLink.id).where(
                            SourceEventLink.source_record_id == src.source_record_id
                        )
                    ),
                )
                .subquery("raw_bucket")
            )
            rc = raw.c
            key_cols = telemetry_key_columns(rc)
            by_sev = (
                select(
                    *key_cols,
                    telemetry_digest_expr(rc).label("group_digest"),
                    rc.severity.label("severity"),
                    func.count().label("event_count"),
                    func.sum(cast(rc.occurrence_count, BigInteger)).label("occurrence_count"),
                    func.min(rc.seen_at).label("first_seen"),
                    func.max(rc.last_at).label("last_seen"),
                    func.min(rc.seen_at).label("min_source_seen"),
                    func.max(rc.last_at).label("max_source_last"),
                    func.bool_or(rc.window_valid).label("has_window_rows"),
                )
                .group_by(*key_cols, rc.severity)
                .cte("by_sev")
            )
            bc = by_sev.c
            bc_keys = telemetry_key_columns(bc)
            rank_expr = case(_SEVERITY_RANK, value=bc.severity, else_=0)
            max_sev_expr = case(_RANK_TO_SEVERITY, value=func.max(rank_expr), else_="low")
            combined = (
                select(
                    *bc_keys,
                    bc.group_digest,
                    literal("*").label("severity_slice"),
                    max_sev_expr.label("severity"),
                    (func.count() == 1).label("single_severity"),
                    func.sum(bc.event_count).label("event_count"),
                    func.sum(bc.occurrence_count).label("occurrence_count"),
                    func.min(bc.first_seen).label("first_seen"),
                    func.max(bc.last_seen).label("last_seen"),
                    func.min(bc.min_source_seen).label("min_source_seen"),
                    func.max(bc.max_source_last).label("max_source_last"),
                    func.bool_or(bc.has_window_rows).label("has_window_rows"),
                )
                .group_by(*bc_keys, bc.group_digest)
                .cte("combined")
            )
            cc = combined.c
            cols = [
                "tenant_id",
                "device_id",
                "source_product",
                "event_type",
                "event_name",
                "chain_rule",
                "ioc_rule",
                "bundle",
                "process",
                "pid",
                "uid",
                "probe_key",
                "bucket",
                "clock_segment",
                "rule_revision",
                "gap_reason",
                "group_digest",
                "severity_slice",
                "severity",
                "single_severity",
                "event_count",
                "occurrence_count",
                "first_seen",
                "last_seen",
                "min_source_seen",
                "max_source_last",
                "has_window_rows",
            ]
            all_rows = select(*[cc[name] for name in cols])
            multi_rows = (
                select(
                    bc.tenant_id,
                    bc.device_id,
                    bc.source_product,
                    bc.event_type,
                    bc.event_name,
                    bc.chain_rule,
                    bc.ioc_rule,
                    bc.bundle,
                    bc.process,
                    bc.pid,
                    bc.uid,
                    bc.probe_key,
                    bc.bucket,
                    bc.clock_segment,
                    bc.rule_revision,
                    bc.gap_reason,
                    bc.group_digest,
                    bc.severity.label("severity_slice"),
                    bc.severity,
                    literal(False).label("single_severity"),
                    bc.event_count,
                    bc.occurrence_count,
                    bc.first_seen,
                    bc.last_seen,
                    bc.min_source_seen,
                    bc.max_source_last,
                    bc.has_window_rows,
                )
                .select_from(
                    by_sev.join(
                        combined,
                        and_(
                            bc.tenant_id == cc.tenant_id,
                            bc.device_id == cc.device_id,
                            bc.source_product == cc.source_product,
                            bc.bucket == cc.bucket,
                            bc.group_digest == cc.group_digest,
                            cc.single_severity.is_(False),
                        ),
                    )
                )
            )
            await session.execute(
                insert(ProbeTelemetryBucket).from_select(cols, all_rows.union_all(multi_rows))
            )
            b = ProbeTelemetryBucket
            stat_cols = [
                "tenant_id",
                "device_id",
                "bucket",
                "source_product",
                "event_type",
                "severity_slice",
                "severity",
                "single_severity",
                "group_count",
                "min_source_seen",
                "max_source_last",
            ]
            await session.execute(
                insert(ProbeTelemetryBucketStat).from_select(
                    stat_cols,
                    select(
                        b.tenant_id,
                        b.device_id,
                        b.bucket,
                        b.source_product,
                        b.event_type,
                        b.severity_slice,
                        b.severity,
                        b.single_severity,
                        func.count().label("group_count"),
                        func.min(b.min_source_seen).label("min_source_seen"),
                        func.max(b.max_source_last).label("max_source_last"),
                    )
                    .where(
                        b.tenant_id == tenant_id,
                        b.device_id == device_id,
                        b.bucket.in_(bkts),
                    )
                    .group_by(
                        b.tenant_id,
                        b.device_id,
                        b.bucket,
                        b.source_product,
                        b.event_type,
                        b.severity_slice,
                        b.severity,
                        b.single_severity,
                    ),
                )
            )
    return len(unique_keys)


async def refresh_dirty_buckets_batch(
    session: AsyncSession, *, limit: int = 32
) -> int:
    """原子认领脏桶并重算对应 10 分钟聚合切片，MVCC 下不丢失并发写入。"""
    claimed = (
        await session.execute(
            text("""
                WITH claimed AS (
                    SELECT tenant_id, device_id, bucket
                    FROM probe_telemetry_dirty
                    ORDER BY dirty_at ASC, tenant_id ASC, device_id ASC, bucket ASC
                    LIMIT :limit
                    FOR UPDATE SKIP LOCKED
                )
                DELETE FROM probe_telemetry_dirty d
                USING claimed c
                WHERE d.tenant_id = c.tenant_id
                  AND d.device_id = c.device_id
                  AND d.bucket = c.bucket
                RETURNING d.tenant_id, d.device_id, d.bucket
            """),
            {"limit": limit},
        )
    ).all()
    if not claimed:
        return 0
    return await _rebuild_bucket_keys(
        session, [(str(row[0]), str(row[1]), int(row[2])) for row in claimed]
    )


async def backfill_board_stamps_batch(
    session: AsyncSession, *, limit: int = 2000
) -> dict[str, Any]:
    """可恢复后台任务：分批为历史来源记录补齐 board_* 列并推进游标。"""
    progress = await session.get(ProbeTelemetryBackfill, BACKFILL_TASK_KEY)
    if progress is None:
        progress = ProbeTelemetryBackfill(
            task_key=BACKFILL_TASK_KEY,
            processed_count=0,
            state="running",
        )
        session.add(progress)
        await session.flush()

    rows = list(
        await session.scalars(
            select(SourceObject)
            .where(
                or_(
                    SourceObject.board_seen_at.is_(None),
                    SourceObject.board_clock_segment.is_(None),
                )
            )
            .order_by(SourceObject.created_at, SourceObject.source_record_id)
            .limit(limit)
            .with_for_update(skip_locked=True)
        )
    )
    if not rows:
        progress.state = "done"
        progress.updated_at = datetime.now(UTC)
        return {
            "processed": 0,
            "done": True,
            "total_processed": int(progress.processed_count or 0),
        }

    for row in rows:
        stamp_source_board(row)
    await session.flush()
    last = rows[-1]
    progress.cursor_created_at = last.created_at
    progress.cursor_record_id = last.source_record_id
    progress.processed_count = int(progress.processed_count or 0) + len(rows)
    progress.state = "done" if len(rows) < limit else "running"
    progress.updated_at = datetime.now(UTC)
    return {
        "processed": len(rows),
        "done": progress.state == "done",
        "total_processed": int(progress.processed_count),
    }


async def run_telemetry_maintenance_once(
    session: AsyncSession,
    *,
    backfill_limit: int = 2000,
    dirty_limit: int = 64,
) -> dict[str, Any]:
    """执行一轮后台维护：历史补列 + 脏桶增量聚合。"""
    backfill = await backfill_board_stamps_batch(session, limit=backfill_limit)
    refreshed = await refresh_dirty_buckets_batch(session, limit=dirty_limit)
    return {"backfill": backfill, "refreshed_buckets": refreshed}


async def maintenance_status(
    session: AsyncSession,
    scope: tuple[str | None, frozenset[str]] | None = None,
) -> dict[str, Any]:
    """返回遥测聚合维护状态，不读取原始正文，也不修改数据库。

    ``ready`` 只在历史补列和脏桶都清空时成立。未完成时读路径仍保留完整
    实时回退，但运营页可以明确知道结果的精确性和维护阶段。
    """
    now = datetime.now(UTC)
    progress = await session.get(ProbeTelemetryBackfill, BACKFILL_TASK_KEY)

    def conditions(tenant_column: Any, device_column: Any) -> list[Any]:
        if scope is None:
            return []
        tenant, devices = scope
        # 未配置策略的本地开发环境也要按所选设备过滤。
        filters = [device_column.in_(devices)]
        if tenant is not None:
            filters.append(tenant_column == tenant)
        return filters

    dirty_count, oldest_dirty = (
        await session.execute(
            select(func.count(), func.min(ProbeTelemetryDirty.dirty_at)).where(
                *conditions(ProbeTelemetryDirty.tenant_id, ProbeTelemetryDirty.device_id)
            )
        )
    ).one()

    unstamped_conditions: list[Any] = [
        *conditions(SourceObject.source_tenant_id, SourceObject.connector_id),
        SourceObject.source_product.in_(PROBE_PRODUCTS),
        or_(
            SourceObject.board_seen_at.is_(None),
            SourceObject.board_clock_segment.is_(None),
        ),
    ]
    unstamped = int(
        await session.scalar(
            select(func.count()).select_from(SourceObject).where(*unstamped_conditions)
        )
        or 0
    )
    bucket_conditions = conditions(ProbeTelemetryBucket.tenant_id, ProbeTelemetryBucket.device_id)
    bucket_count = int(
        await session.scalar(
            select(func.count()).select_from(ProbeTelemetryBucket).where(*bucket_conditions)
        )
        or 0
    )
    dirty_count = int(dirty_count or 0)
    state = (
        "ready"
        if unstamped == 0 and dirty_count == 0 and progress and progress.state == "done"
        else "backfill"
        if unstamped
        else "rebuilding"
        if dirty_count
        else "initializing"
    )
    return {
        "status": state,
        "exact": state == "ready",
        "sampled_at": now,
        "backfill": {
            "state": progress.state if progress else "not_started",
            # 后台任务共用全库游标，不能把其他设备的记录标识和累计量返回给受限用户。
            "processed_count": (
                None if scope is not None else int(progress.processed_count or 0) if progress else 0
            ),
            "cursor_created_at": progress.cursor_created_at if progress and scope is None else None,
            "cursor_record_id": progress.cursor_record_id if progress and scope is None else None,
            "updated_at": progress.updated_at if progress else None,
            "unstamped_count": unstamped,
        },
        "dirty": {
            "bucket_count": dirty_count,
            "oldest_at": oldest_dirty,
            "oldest_age_ms": (
                max(0, int((now - oldest_dirty).total_seconds() * 1000))
                if oldest_dirty
                else None
            ),
        },
        "bucket_count": bucket_count,
        "read_mode": "rollup" if state == "ready" else "rollup_plus_live_tail",
    }


async def rebuild_all_buckets(
    session: AsyncSession, scope: tuple[str, frozenset[str]] | None = None
) -> int:
    """显式全量重建指定范围的遥测分桶（仅用于运维/校验，不走读路径）。"""
    backfill_done = False
    while not backfill_done:
        step = await backfill_board_stamps_batch(session, limit=2000)
        backfill_done = step["done"]
    query = select(
        SourceObject.source_tenant_id,
        SourceObject.connector_id,
        SourceObject.board_bucket,
    ).where(
        SourceObject.board_seen_at.is_not(None),
        SourceObject.board_clock_segment.is_not(None),
        SourceObject.board_bucket.is_not(None),
    )
    delete_dirty = delete(ProbeTelemetryDirty)
    delete_buckets = delete(ProbeTelemetryBucket)
    if scope is not None:
        tenant, devices = scope
        query = query.where(
            SourceObject.source_tenant_id == tenant,
            SourceObject.connector_id.in_(devices),
        )
        delete_dirty = delete_dirty.where(
            ProbeTelemetryDirty.tenant_id == tenant,
            ProbeTelemetryDirty.device_id.in_(devices),
        )
        delete_buckets = delete_buckets.where(
            ProbeTelemetryBucket.tenant_id == tenant,
            ProbeTelemetryBucket.device_id.in_(devices),
        )
    keys = [
        (str(r[0]), str(r[1]), int(r[2]))
        for r in (await session.execute(query.distinct())).all()
    ]
    await session.execute(delete_dirty)
    await session.execute(delete_buckets)
    return await _rebuild_bucket_keys(session, keys)


async def ensure_board_stamps(
    db: AsyncSession, scope: tuple[str, frozenset[str]] | None = None
) -> None:
    """兼容旧调用方（如运维脚本）：委托给可恢复分批回填，读路径不再调用本函数。"""
    del scope
    while True:
        step = await backfill_board_stamps_batch(db, limit=2000)
        await db.commit()
        if step["done"]:
            break
