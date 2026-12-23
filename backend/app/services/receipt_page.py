"""同一授权设备内按命令分页。游标只标识位置，不授予任何读取权限。"""

import base64
import hashlib
import json
from datetime import datetime

from fastapi import HTTPException
from sqlalchemy import Text, cast, func, null, select, text, tuple_, union_all

from app.db.models import DispositionOutbox as Outbox
from app.db.models import ProbeUplinkReceipt as Receipt


async def read_commands(db, device, pending, command, event, page, principal):
    records = select(Receipt).where(Receipt.device_id == device)
    if command is not None:
        records = records.where(Receipt.command_id == command)
        pending = pending.where(Outbox.probe_command_id == command)
    if event is not None:
        # 事件只用于定位命令。目标冲突的另一条回执也必须参加裁决。
        matches = records.where(Receipt.receipt["event_id"].as_string() == event)
        pending = pending.where(Outbox.event_id == event)
        ids = matches.with_only_columns(Receipt.command_id).union(
            pending.with_only_columns(Outbox.probe_command_id)
        )
        records = records.where(Receipt.command_id.in_(ids))
    if command is None and event is None:
        if not db.in_transaction():
            await db.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
        if page is None:
            page = {}
        times = union_all(
            records.with_only_columns(
                Receipt.command_id.label("cid"),
                Receipt.committed_at.label("receipt_at"),
                null().label("pending_at"),
                Receipt.delivery_id.label("marker"),
            ),
            pending.with_only_columns(
                Outbox.probe_command_id,
                None,
                Outbox.created_at,
                Outbox.probe_dispatch_state,
            ),
        ).subquery()
        # 对只追加的交付标识及待执行状态计算版本，避免新增、迟到冲突或清理导致跨页重漏。
        marker = cast(
            func.jsonb_build_array(
                times.c.cid, times.c.marker, times.c.receipt_at, times.c.pending_at
            ),
            Text,
        )
        groups = (
            select(
                times.c.cid,
                func.coalesce(func.max(times.c.receipt_at), func.max(times.c.pending_at)).label(
                    "latest"
                ),
                func.sum(func.hashtextextended(marker, 0)).label("stamp"),
            )
            .where(times.c.cid != "")
            .group_by(times.c.cid)
            .subquery()
        )
        limit = page.get("limit", 128)
        # 单次分组，窗口汇总只看索引字段，不反序列化历史正文。
        summary = select(
            groups.c.cid,
            groups.c.latest,
            func.count().over().label("total"),
            func.sum(groups.c.stamp).over().label("version"),
        ).subquery()
        stmt = select(summary)
        cursor = page.pop("cursor", None)
        if cursor:
            try:
                ts, cid, expected = json.loads(
                    base64.b64decode(cursor, altchars=b"-_", validate=True)
                )
                if not isinstance(expected, str) or len(expected) != 64:
                    raise ValueError
                if ts is not None or cid is not None:
                    at = datetime.fromisoformat(ts)
                    if not at.tzinfo or not isinstance(cid, str) or not cid or "\x00" in cid:
                        raise ValueError
                    if not 2 <= at.year <= 9998:
                        raise ValueError
                    cid.encode()
                    stmt = stmt.where(tuple_(summary.c.latest, summary.c.cid) < tuple_(at, cid))
            except (ValueError, TypeError, OverflowError, RecursionError) as exc:
                raise HTTPException(422, "无效的命令分页游标") from exc
        rows = (
            await db.execute(
                stmt.order_by(summary.c.latest.desc(), summary.c.cid.desc()).limit(limit + 1)
            )
        ).all()
        total = rows[0].total if rows else 0
        version = hashlib.sha256(
            json.dumps(
                [
                    device,
                    getattr(principal, "tenant_id", None),
                    getattr(principal, "subject", None),
                    total,
                    str(rows[0].version) if rows else None,
                ]
            ).encode()
        ).hexdigest()
        if cursor and expected != version:
            raise HTTPException(409, "命令归档已更新，请从第一页重新读取")
        after = None
        if len(rows) > limit:
            last = rows[limit - 1]
            after = base64.urlsafe_b64encode(
                json.dumps([last.latest.isoformat(), last.cid, version]).encode()
            ).decode()
        commands = [r.cid for r in rows[:limit]]
        first = base64.urlsafe_b64encode(json.dumps([None, None, version]).encode()).decode()
        page.update(total=total, first=first, next=after, order=commands)
        pending = pending.where(Outbox.probe_command_id.in_(commands))
        records = records.where(Receipt.command_id.in_(commands))
    return (
        (
            await db.scalars(
                records.order_by(Receipt.committed_at.desc(), Receipt.delivery_id.desc())
            )
        ).all(),
        (await db.scalars(pending.order_by(Outbox.created_at.desc()))).all(),
    )
