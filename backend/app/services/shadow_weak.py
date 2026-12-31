"""弱线索以 UTC 日和主机分桶，每个观察只追加一次。强匹配独立选证。"""

import hashlib
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import String, any_, column, delete, func, literal, select, true, values
from sqlalchemy.dialects.postgresql import ARRAY, insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import models as m

WINDOW_LIMIT = 256
SAMPLE_LIMIT = 16
RETENTION_DAYS = 30
Member = m.SequenceWeakMember
Note = m.SequenceWeakContext


def _ids(values: Iterable[str]) -> Any:
    return any_(literal(sorted(values), type_=ARRAY(String)))


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def add_members(
    target: dict[tuple[str, str], dict[str, Any]], cursor: Any, page: list[Any], changed: set[str]
) -> None:
    for host, obs_id, at, user in page:
        if obs_id not in changed:
            continue
        day = at.astimezone(UTC).date().isoformat()
        key = "sweak-" + _digest(f"{cursor.cursor_id}|{day}|{host}")[:32]
        target[key, obs_id] = dict(
            cursor_id=cursor.cursor_id,
            note_id=key,
            observation_id=obs_id,
            observed_at=at,
            user_key=_digest(user) if user else None,
        )


async def persist(
    db: AsyncSession, cursor: Any, rows: dict[tuple[str, str], dict[str, Any]], replaced: set[str]
) -> int:
    scope = Member.cursor_id == cursor.cursor_id
    windows = dict(cursor.weak_windows or {})
    touched: set[str] = set()
    if replaced:
        touched.update(
            await db.scalars(
                delete(Member)
                .where(scope, Member.observation_id == _ids(replaced))
                .returning(Member.note_id)
            )
        )
    # 只在撤销时重算受影响的统计，普通追加使用数据库实际插入的增量。
    if touched:
        for key in touched:
            windows.pop(key, None)
        for key, count, first, last, users, low, high in await db.execute(
            select(
                Member.note_id,
                func.count(),
                func.min(Member.observed_at),
                func.max(Member.observed_at),
                func.count(Member.user_key),
                func.min(Member.user_key),
                func.max(Member.user_key),
            )
            .where(scope, Member.note_id == _ids(touched))
            .group_by(Member.note_id)
        ):
            windows[key] = [
                count,
                first.isoformat(),
                last.isoformat(),
                low if count == users and low == high else None,
            ]
    batch = list(rows.values())
    for pos in range(0, len(batch), 512):
        query = (
            insert(Member)
            .values(batch[pos : pos + 512])
            .on_conflict_do_nothing()
            .returning(Member.note_id, Member.observed_at, Member.user_key)
        )
        for key, at, user in await db.execute(query):
            touched.add(key)
            stamp = at.astimezone(UTC).isoformat()
            count, first, last, unique = windows.get(key, [0, stamp, stamp, user])
            windows[key] = [
                count + 1,
                min(first, stamp),
                max(last, stamp),
                unique if unique == user else None,
            ]
    if not touched:
        return 0

    # UTC 自然日桶按规则事件水位淘汰。未形成弱线索的单用户桶也占用配额。
    newest = max((item[2] for item in windows.values()), default=None)
    cutoff = None
    if newest:
        latest = datetime.fromisoformat(newest)
        latest = max(latest, cursor.event_watermark or latest)
        cutoff = (latest.date() - timedelta(days=RETENTION_DAYS - 1)).isoformat()
    ordered = sorted(windows, key=lambda k: (windows[k][2], k), reverse=True)
    discarded = {
        key
        for idx, key in enumerate(ordered)
        if idx >= WINDOW_LIMIT or (cutoff and windows[key][2][:10] < cutoff)
    }
    if discarded:
        await db.execute(delete(Member).where(scope, Member.note_id == _ids(discarded)))
        touched.update(discarded)
        for key in discarded:
            del windows[key]
    cursor.weak_windows = windows

    # 每个桶只读取有序预览，完整引用按游标翻页。相同用户的连续事件不算弱线索。
    visible = {
        key for key in touched if key in windows and windows[key][0] > 1 and windows[key][3] is None
    }
    if touched - visible:
        await db.execute(
            delete(Note).where(
                Note.source_tenant_id == cursor.source_tenant_id,
                Note.note_id == _ids(touched - visible),
            )
        )
    if not visible:
        return 0
    buckets = values(column("key", String), name="buckets").data([(k,) for k in sorted(visible)])
    page = (
        select(Member.observation_id, Member.observed_at)
        .where(Member.note_id == buckets.c.key, scope)
        .order_by(Member.observed_at, Member.observation_id)
        .limit(SAMPLE_LIMIT)
        .correlate(buckets)
        .lateral()
    )
    preview: dict[str, list[str]] = {key: [] for key in visible}
    for key, obs_id in await db.execute(
        select(buckets.c.key, page.c.observation_id)
        .select_from(buckets.join(page, true()))
        .order_by(buckets.c.key, page.c.observed_at, page.c.observation_id)
    ):
        preview[key].append(obs_id)
    existing = {
        note.note_id: note
        for note in await db.scalars(
            select(Note).where(
                Note.source_tenant_id == cursor.source_tenant_id, Note.note_id == _ids(visible)
            )
        )
    }
    for key, ids in preview.items():
        note = existing.get(key)
        if note is None:
            note = Note(
                note_id=key,
                idempotency_key=key,
                source_tenant_id=cursor.source_tenant_id,
                detection_scope_id=cursor.detection_scope_id,
                rule_id=cursor.rule_id,
                rule_version=cursor.rule_version,
                sequence_hash=cursor.sequence_hash,
                subject_strength="host_only",
                reason="shared_host_without_unique_user",
            )
            db.add(note)
        count, first, last, _ = windows[key]
        note.observation_ids = ids
        note.reference_count = count
        note.first_seen = datetime.fromisoformat(first)
        note.last_seen = datetime.fromisoformat(last)
    await db.flush()
    return len(visible) - len(existing)
