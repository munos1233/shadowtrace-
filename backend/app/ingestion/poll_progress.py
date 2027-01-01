"""每个连接器、类型和订阅范围独立的可恢复扫描。"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from app.adapters.source.base import SourcePage


def _stamp(value: Any) -> datetime | None:
    if value is None:
        return None
    stamp = value if isinstance(value, datetime) else datetime.fromisoformat(value)
    return stamp.astimezone(UTC) if stamp.tzinfo else stamp.replace(tzinfo=UTC)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


@dataclass(frozen=True, slots=True)
class Scan:
    completed: datetime | None
    lower: datetime | None
    cursor: str | None = None
    maximum: datetime | None = None
    untimed: bool = False
    anchor: str | None = None
    distance: int = 0
    span: int = 1

    @classmethod
    def resume(cls, saved: dict[str, Any] | None, overlap_s: int) -> Scan:
        row = saved or {}
        completed = _stamp(row.get("updated_after"))
        # 旧断点只有游标，无法证明之前各页的最大位置，按已提交时间重放。
        if row.get("cursor") and "scan_after" in row and "scan_max" in row:
            return cls(
                completed,
                _stamp(row["scan_after"]),
                row["cursor"],
                _stamp(row["scan_max"]),
                row.get("untimed", False),
                row.get("anchor"),
                row.get("distance", 0),
                row.get("span", 1),
            )
        lower = completed
        if completed is not None:
            # 兼容严格大于的接口。相同时间戳可能有不同 ID，不能丢掉边界。
            try:
                lower = completed - timedelta(seconds=overlap_s, microseconds=1)
            except OverflowError:
                lower = None
        return cls(completed, lower)

    def reset(self) -> dict[str, Any]:
        return {"cursor": None, "updated_after": _iso(self.completed)}

    def advance(self, page: SourcePage) -> dict[str, Any]:
        maximum = self.maximum
        untimed = self.untimed
        for item in page.items:
            stamp = _stamp(getattr(getattr(item, "reference", None), "source_updated_at", None))
            if stamp is None:
                untimed = True
            elif maximum is None or stamp > maximum:
                maximum = stamp
        result = self.reset()
        if not page.has_more:
            # 空尾页也发布本轮最大值。无时间的快照只能重放，绝不拿服务器时钟代替。
            if not untimed and maximum and (not self.completed or maximum > self.completed):
                result["updated_after"] = _iso(maximum)
            return result

        cursor = page.next_cursor
        if not cursor or not cursor.strip() or "\0" in cursor or len(cursor.encode()) > 4096:
            raise ValueError("invalid_pagination")
        # Brent 判圈只需一个摘要和两个计数器，也能发现跨重启的多页循环。
        digest = hashlib.sha256(cursor.encode()).hexdigest()
        if self.anchor == digest or cursor == self.cursor:
            raise ValueError("cursor_loop")
        anchor, distance, span = self.anchor, self.distance + 1, self.span
        if not anchor or distance >= span:
            anchor, distance, span = digest, 0, span * 2
        return dict(
            result,
            cursor=cursor,
            scan_after=_iso(self.lower),
            scan_max=_iso(maximum),
            untimed=untimed,
            anchor=anchor,
            distance=distance,
            span=span,
        )
