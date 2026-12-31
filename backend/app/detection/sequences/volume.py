"""上传计量。输入已经按签发域、租户、账号、设备和会话实例隔离并去重。"""

from __future__ import annotations

from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from operator import itemgetter
from typing import Any, Generic

from app.detection.sequences.evidence import Point, StepRef
from app.detection.sequences.releases import LARGE_UPLOAD, READ_SECONDS

_TransferKey = tuple[str | None, str | None, str | None, str | None]
_TransferScope = tuple[str | None, str | None, str | None, bool, str | None, str | None]
UploadKind = tuple[str | None, bool, bool, bool]
Run = tuple[list[Point], int, int, int]
_Entry = tuple[datetime, Point, Run[Point] | None]


def task(row: Point) -> str | None:
    value: str | None = row.normalized_attributes.get("task_alias")
    return value


def compatible(chain: Iterable[Point]) -> bool:
    return len({task(row) for row in chain if task(row)}) <= 1


def evidence_ref(row: Point) -> dict[str, str | int]:
    return {
        "observation_id": row.observation_id,
        "source_revision": row.source_ref.source_revision
        if not isinstance(row, StepRef)
        else row.source_revision,
    }


def decorate(row: Point, **fields: Any) -> Point:
    attrs = {**row.normalized_attributes, **fields}
    if not isinstance(row, StepRef):
        return row.model_copy(update={"normalized_attributes": attrs})
    return row._replace(normalized_attributes=attrs)


def windows(row: Point) -> dict[str, Any]:
    attrs = row.normalized_attributes
    return {k: attrs[k] for k in ("read_window", "upload_window") if k in attrs}


def large(attrs: dict[str, Any]) -> bool:
    return bool((attrs.get("upload_bytes") or 0) >= LARGE_UPLOAD or attrs.get("upload_window"))


def _scope(row: Point) -> _TransferScope:
    a = row.normalized_attributes
    return (
        task(row),
        a.get("destination_alias") or a.get("destination_fingerprint"),
        a.get("destination_trust"),
        bool(a.get("destination_new")),
        a.get("transfer_alias"),
        a.get("volume_kind"),
    )


def _transfer_key(row: Point) -> _TransferKey:
    a = row.normalized_attributes
    return (
        task(row),
        a.get("destination_alias") or a.get("destination_fingerprint"),
        a.get("transfer_alias"),
        a.get("volume_kind"),
    )


def metered(rows: Iterable[Point]) -> list[Point]:
    """只在计量路径折叠同一签发分片。原始记录仍在会话中可查。"""
    stream = []
    first: dict[tuple[_TransferKey, str], Point] = {}
    conflicts = set()
    high_water: dict[_TransferKey, int] = {}
    for row in rows:
        a = row.normalized_attributes
        mode = a.get("volume_kind")
        if row.action != "egress" or not mode:
            stream.append(row)
            continue
        key = _transfer_key(row)
        size = a.get("upload_bytes")
        if not key[1] or not key[2] or type(size) is not int:
            continue
        if mode == "snapshot":
            # 快照是本传输已接收总量。重复、回退或仅风险标签变化不能重置上传发生时间。
            if size > high_water.get(key, -1):
                high_water[key] = size
                stream.append(row)
        elif mode == "delta" and a.get("part_alias"):
            token = key, a["part_alias"]
            if token in first:
                prior = first[token]
                if prior.normalized_attributes["upload_bytes"] != size:
                    conflicts.add(prior.observation_id)
                continue
            first[token] = row
            stream.append(row)
    return [r for r in stream if r.observation_id not in conflicts] if conflicts else stream


def _fragments(rows: Iterable[Point]) -> Iterator[tuple[datetime, Point, Run[Point]]]:
    groups: defaultdict[_TransferScope, list[Point]] = defaultdict(list)
    for row in rows:
        a = row.normalized_attributes
        key = _scope(row)
        size = a.get("upload_bytes")
        if (
            a.get("audit_issuer")
            and key[1]
            and a.get("result") == "success"
            and type(size) is int
            and size > 0
            and a.get("volume_kind") in (None, "delta")
        ):
            groups[key].append(row)

    for parts in groups.values():
        total = left = 0
        # 每个终点只保留最短达标后缀。事件时间窗内左右指针各走一次。
        for right, row in enumerate(parts):
            total += row.normalized_attributes["upload_bytes"]
            cutoff = row.observed_at - timedelta(seconds=READ_SECONDS)
            while left < right:
                first = parts[left]
                size = first.normalized_attributes["upload_bytes"]
                if first.observed_at >= cutoff and total - size < LARGE_UPLOAD:
                    break
                total -= size
                left += 1
            if total >= LARGE_UPLOAD and left < right:
                yield parts[left].observed_at, row, (parts, left, right, total)


@dataclass(frozen=True, slots=True)
class _FragmentRange(Generic[Point]):
    parts: list[Point]
    left: int
    right: int


def expand(row: Point) -> Point:
    # 评分时仅传区间，只有最终选中的传输才展开逐片凭据。
    proof = row.normalized_attributes.get("upload_window")
    if not proof or not isinstance(refs := proof["refs"], _FragmentRange):
        return row
    detail = [evidence_ref(refs.parts[i]) for i in range(refs.left, refs.right + 1)]
    return decorate(row, upload_window={**proof, "refs": detail})


def _proof(row: Point, run: Run[Point] | None) -> Point:
    if not run:
        return row
    parts, left, right, total = run
    a = row.normalized_attributes
    return decorate(
        row,
        upload_window={
            "seconds": READ_SECONDS,
            "reported_bytes": total,
            "upload_count": right - left + 1,
            "first_at": parts[left].observed_at.isoformat(),
            "last_at": row.observed_at.isoformat(),
            "estimated": not (a.get("volume_kind") and a.get("session_instance") and task(row)),
            "mode": a.get("volume_kind") or "legacy",
            "refs": _FragmentRange(parts, left, right),
        },
    )


class UploadIndex(Generic[Point]):
    """按任务和信任档找读取之后最早完成的有效传输，避免重复扫描整段会话。"""

    def __init__(self, rows: Iterable[Point]) -> None:
        uploads = [r for r in rows if r.action == "egress"]
        self.buckets: defaultdict[str | None, defaultdict[UploadKind, list[_Entry[Point]]]] = (
            defaultdict(lambda: defaultdict(list))
        )

        def add(start: datetime, row: Point, run: Run[Point] | None) -> None:
            a = row.normalized_attributes
            kind = (
                a.get("destination_trust"),
                bool(a.get("destination_new")),
                a.get("result") == "success",
                bool(run) or large(a),
            )
            for scope in (task(row), "*"):
                self.buckets[scope][kind].append((start, row, run))

        for row in uploads:
            if not row.normalized_attributes.get("fragment_only"):
                add(row.observed_at, row, None)
        for start, row, fragment in _fragments(uploads):
            add(start, row, fragment)
        # 不同目标达到阈值的次序可能与起始次序相反。按起点二分，后缀取最早终点。
        for groups in self.buckets.values():
            for entries in groups.values():
                entries.sort(key=itemgetter(0))
                best: tuple[Point, Run[Point] | None] | None = None
                for i in range(len(entries) - 1, -1, -1):
                    start, row, run = entries[i]
                    if best is None or (row.observed_at, row.observation_id) <= (
                        best[0].observed_at,
                        best[0].observation_id,
                    ):
                        best = row, run
                    entries[i] = (start, best[0], best[1])

    def after(
        self, point: Point, scope: str | None
    ) -> Iterator[tuple[UploadKind, Point, Run[Point] | None]]:
        for key in (scope, None) if scope else ("*",):
            for kind, entries in self.buckets.get(key, {}).items():
                i = bisect_right(entries, point.observed_at, key=itemgetter(0))
                if i < len(entries):
                    _, row, run = entries[i]
                    yield kind, row, run

    @staticmethod
    def point(row: Point, run: Run[Point] | None) -> Point:
        return _proof(row, run)
