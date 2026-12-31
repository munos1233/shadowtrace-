"""同一签发主体内的传输待核。输入已按观察标识去重、按事件时间排序。"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterator
from datetime import timedelta
from itertools import accumulate
from operator import attrgetter
from typing import Any

from app.detection.sequences.evidence import Point
from app.detection.sequences.releases import (
    BULK_MINIMUM,
    CUMULATIVE_TRANSFER,
    ORDINARY_TRANSFER,
    READ_SECONDS,
    UNKNOWN_TRANSFER,
    SequenceRelease,
)
from app.detection.sequences.volume import (
    Run,
    UploadIndex,
    UploadKind,
    decorate,
    evidence_ref,
    expand,
    task,
)

_clock = attrgetter("observed_at")


def _window(reads: list[Point], session_only: bool) -> dict[str, Any]:
    aliases = {r.normalized_attributes.get("resource_alias") for r in reads} - {None}
    quantities = [r.normalized_attributes["quantity"] for r in reads]
    return {
        "seconds": READ_SECONDS,
        "reported_quantity": max(quantities) if session_only else sum(quantities),
        "read_count": len(reads),
        "distinct_resources": len(aliases),
        "may_repeat": True,
        "session_only": session_only,
        "first_at": reads[0].observed_at.isoformat(),
        "last_at": reads[-1].observed_at.isoformat(),
        "refs": [evidence_ref(r) for r in reads],
    }


def _eligible(release: SequenceRelease, strength: int, kind: UploadKind) -> bool:
    trust, new, _, large = kind
    # 同样的读取总量，无论由一条还是多条记录证明，均用同一目的地门槛。
    if release in (ORDINARY_TRANSFER, UNKNOWN_TRANSFER):
        return large
    return large or trust == "untrusted" or (bool(strength) and (new or trust == "new"))


def transfers(
    rows: list[Point], release: SequenceRelease, window: float
) -> Iterator[tuple[list[Point], list[Point]]]:
    aggregate = release == CUMULATIVE_TRANSFER
    span = timedelta(seconds=min(window, release.max_window_seconds))
    logins: defaultdict[str | None, defaultdict[int, list[Point]]] = defaultdict(
        lambda: defaultdict(list)
    )
    groups: defaultdict[tuple[str | None, str | None, bool], list[Point]] = defaultdict(list)
    for row in rows:
        attrs = row.normalized_attributes
        if row.category == "identity":
            tier = 2 if row.action == "anomalous_login" else int(bool(attrs.get("new_device")))
            for scope in (task(row), "*"):
                logins[scope][tier].append(row)
        if row.category == "data_access":
            resource = attrs.get("resource_alias")
            if not aggregate or resource:
                groups[task(row), resource if aggregate else None, False].append(row)
            # 旧签发源缺少任务时仍可为强登录保留跨资源共现，不能核成一个资源的总量。
            if aggregate and not task(row):
                groups[None, None, True].append(row)
    if not groups or not logins:
        return
    uploads = UploadIndex(rows)
    best: dict[
        tuple[str, UploadKind, str | None, bool],
        tuple[tuple[int, bool, int], Point, Point, Point, Run[Point] | None],
    ] = {}
    for (read_task, _resource, session_only), reads in groups.items():
        # 不同资源仅可佐证会话内出现了多种读取。这个分支不计算跨资源总量。
        if session_only:
            if len({r.normalized_attributes.get("resource_alias") for r in reads}) < 2:
                continue
            prefix: list[int] = []
        else:
            prefix = list(
                accumulate((r.normalized_attributes["quantity"] for r in reads), initial=0)
            )
        alternate = -1
        consumed: dict[tuple[UploadKind, int, str | None], int] = {}
        for hi, read in enumerate(reads, 1):
            if session_only:
                if hi > 1 and (
                    reads[hi - 2].normalized_attributes.get("resource_alias")
                    != read.normalized_attributes.get("resource_alias")
                ):
                    alternate = hi - 2
                if alternate < 0:
                    continue
            elif prefix[hi] < BULK_MINIMUM:
                continue
            for kind, upload, run in uploads.after(read, read_task):
                scope = read_task or task(upload)
                end = upload.observed_at
                if end - read.observed_at > span:
                    continue
                for strength in (2, 1, 0):
                    if not _eligible(release, strength, kind):
                        continue
                    if session_only and (not strength or scope or not kind[-1]):
                        continue
                    key = (kind, strength, task(upload))
                    lo = hi - 1
                    if session_only:
                        lo = latest = alternate
                        if lo < consumed.get(key, 0) or end - reads[lo].observed_at > timedelta(
                            seconds=READ_SECONDS
                        ):
                            continue
                    elif aggregate:
                        lo = max(
                            bisect_left(reads, end - timedelta(seconds=READ_SECONDS), key=_clock),
                            consumed.get(key, 0),
                            hi - BULK_MINIMUM,
                        )
                        if prefix[hi] - prefix[lo] < BULK_MINIMUM:
                            continue
                        # 最晚可行首读之前的最近登录。更早的读取只在同一登录之后才计入。
                        latest = bisect_right(prefix, prefix[hi] - BULK_MINIMUM, lo, hi) - 1
                    else:
                        latest = lo
                    login = None
                    for login_task in (scope, None) if scope else ("*",):
                        group = logins.get(login_task)
                        if not group or not (starts := group.get(strength)):
                            continue
                        i = bisect_left(starts, reads[latest].observed_at, key=_clock)
                        if i and (not login or starts[i - 1].observed_at > login.observed_at):
                            login = starts[i - 1]
                    if not login or end - login.observed_at > span:
                        continue
                    if strength and release == ORDINARY_TRANSFER:
                        break
                    if aggregate:
                        lo = max(lo, bisect_right(reads, login.observed_at, key=_clock))
                        proof = _window(
                            [reads[lo], read] if session_only else reads[lo:hi], session_only
                        )
                        if session_only and proof["distinct_resources"] < 2:
                            continue
                        proof["lower_bound"] = (
                            not session_only and hi - lo == BULK_MINIMUM and lo > 0
                        )
                        point = decorate(read, read_window=proof)
                        consumed[key] = hi
                    else:
                        point = read
                    # 同一上传只选最强前序，避免碎片数与读取数相乘。
                    target = (upload.observation_id, kind, scope, session_only)
                    rank = (
                        strength,
                        bool(read_task and task(upload)),
                        0 if session_only else prefix[hi] - prefix[lo],
                    )
                    if target not in best or best[target][0] < rank:
                        best[target] = rank, login, point, upload, run
                    break
    for _, login, read, upload, run in best.values():
        path = [login, read, expand(uploads.point(upload, run))]
        yield path, path
