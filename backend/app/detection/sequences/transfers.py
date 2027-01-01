"""同一签发主体内的传输待核。输入已按观察标识去重、按事件时间排序。"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterator
from datetime import datetime, timedelta
from itertools import accumulate, chain
from operator import attrgetter, itemgetter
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
_Logins = defaultdict[str | None, defaultdict[int, list[Point]]]
_ReadGroups = defaultdict[tuple[str | None, str | None, bool], list[Point]]
_Candidates = list[tuple[UploadKind, Point, Run[Point] | None]]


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
    trust, new, large = kind.trust, kind.new, kind.large
    # 同样的读取总量，无论由一条还是多条记录证明，均用同一目的地门槛。
    if release in (ORDINARY_TRANSFER, UNKNOWN_TRANSFER):
        return large
    return large or trust == "untrusted" or (bool(strength) and (new or trust == "new"))


def _task_uploads(
    uploads: UploadIndex[Point],
    logins: _Logins[Point],
    groups: _ReadGroups[Point],
    release: SequenceRelease,
    span: timedelta,
) -> dict[str, _Candidates[Point]]:
    """先确认上传任务有合格登录，再合并同档上传。普通登录还要排除窗内强登录。"""
    if not any(kind.scoped for _, kind, _, _ in uploads.entries):
        return {}
    queries: defaultdict[str | None, list[tuple[datetime, datetime, str]]] = defaultdict(list)
    for (scope, _, session_only), reads in groups.items():
        if session_only or (scope and release != ORDINARY_TRANSFER):
            continue
        # 累计读取必须在登录后有足额证据，不能只检查最后一条读取。
        prefix = list(accumulate((r.normalized_attributes["quantity"] for r in reads), initial=0))
        for hi, read in enumerate(reads, 1):
            if prefix[hi] >= BULK_MINIMUM:
                latest = bisect_right(prefix, prefix[hi] - BULK_MINIMUM, 0, hi) - 1
                queries[scope].append(
                    (reads[latest].observed_at, read.observed_at, read.observation_id)
                )
    if not queries:
        return {}
    for requests in queries.values():
        requests.sort()
    times_by_task = {key: sorted({at for _, at, _ in q}) for key, q in queries.items()}
    candidates: defaultdict[
        tuple[str | None, UploadKind, int], list[tuple[datetime, int, Point, Run[Point] | None]]
    ] = defaultdict(list)
    for start, kind, upload, run in uploads.entries:
        scope = task(upload)
        if not scope:
            continue
        # 对每种登录强度单独求可达区间。普通登录不能覆盖同任务已有的强登录。
        strong = None
        for strength in (2, 1, 0):
            if not _eligible(release, strength, kind):
                continue
            earliest = None
            for key in (scope, None):
                available = logins.get(key)
                if not available:
                    continue
                starts = available.get(strength, [])
                i = bisect_left(starts, upload.observed_at - span, key=_clock)
                if i < len(starts) and (not earliest or starts[i].observed_at < earliest):
                    earliest = starts[i].observed_at
            if earliest is None or earliest >= start:
                continue
            if strength and release == ORDINARY_TRANSFER:
                strong = min(earliest, strong) if strong else earliest
                continue
            for read_scope in (scope, None):
                times = times_by_task.get(read_scope, [])
                until = bisect_left(times, start)
                if strong:
                    until = min(until, bisect_right(times, strong))
                if until:
                    candidates[read_scope, kind, strength].append((earliest, until, upload, run))

    result: defaultdict[str, _Candidates[Point]] = defaultdict(list)
    # 多资源读取的首尾时间未必同序。按首读激活候选，倒排末读坐标的树状数组
    # 查询尚可使用的最早完成上传，随后仍由原计量逻辑校验完整范围及窗口。
    for (read_scope, kind, _), options in candidates.items():
        times = times_by_task[read_scope]
        options.sort(key=itemgetter(0))
        tree: list[tuple[Point, Run[Point] | None] | None] = [None] * (len(times) + 1)
        pos = 0
        for first, last, ref in queries[read_scope]:
            while pos < len(options) and options[pos][0] < first:
                _, right, row, fragment = options[pos]
                pos += 1
                index = len(times) - right + 1
                while index < len(tree):
                    prior = tree[index]
                    if not prior or row.observed_at < prior[0].observed_at:
                        tree[index] = row, fragment
                    index += index & -index
            best = None
            index = len(times) - bisect_left(times, last)
            while index:
                entry = tree[index]
                if entry and (not best or entry[0].observed_at < best[0].observed_at):
                    best = entry
                index -= index & -index
            if best:
                result[ref].append((kind, best[0], best[1]))
    return result


def transfers(
    rows: list[Point], release: SequenceRelease, window: float
) -> Iterator[tuple[list[Point], list[Point]]]:
    aggregate = release == CUMULATIVE_TRANSFER
    span = timedelta(seconds=min(window, release.max_window_seconds))
    logins: _Logins[Point] = defaultdict(lambda: defaultdict(list))
    any_task: defaultdict[int, list[Point]] = defaultdict(list)
    groups: _ReadGroups[Point] = defaultdict(list)
    for row in rows:
        attrs = row.normalized_attributes
        if row.category == "identity":
            tier = 2 if row.action == "anomalous_login" else int(bool(attrs.get("new_device")))
            logins[task(row)][tier].append(row)
            any_task[tier].append(row)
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
    alternatives = _task_uploads(uploads, logins, groups, release, span)
    best: dict[
        tuple[str, UploadKind, str | None, bool, int, bool],
        tuple[tuple[int, bool, int], Point, Point, Point, Run[Point] | None],
    ] = {}
    for (read_task, _resource, session_only), reads in groups.items():
        applicable = (logins.get(read_task), logins.get(None)) if read_task else (any_task,)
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
            if release == ORDINARY_TRANSFER:
                # 截止时间只用于无任务上传。这些上传没有确认分片，起止时间相同。
                # 不能让较早的强登录一直排除已经超出其时窗的普通登录链。
                cutoff = read.observed_at
                for group in applicable:
                    if not group:
                        continue
                    for tier in (2, 1):
                        stronger = group.get(tier, [])
                        pos = bisect_left(stronger, read.observed_at, key=_clock)
                        if pos:
                            cutoff = max(cutoff, stronger[pos - 1].observed_at + span)
                direct = uploads.after(cutoff, None, exact=True)
            else:
                direct = uploads.after(read, read_task, exact=not read_task)
            for kind, upload, run in chain(
                direct,
                alternatives.get(read.observation_id, ()) if not session_only else (),
            ):
                scope = read_task or task(upload)
                end = upload.observed_at
                if end - read.observed_at > span:
                    continue
                for strength in (2, 1, 0):
                    if not _eligible(release, strength, kind):
                        continue
                    if session_only and (not strength or scope or not kind.large):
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
                    for group in (logins.get(scope), logins.get(None)) if scope else (any_task,):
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
                    # 不同登录强度和任务完整性分档，防止先合并掉可命中历史偏离的高量读取。
                    target = (
                        upload.observation_id,
                        kind,
                        scope,
                        session_only,
                        0 if aggregate else strength,
                        bool(not aggregate and read_task),
                    )
                    rank = (
                        strength,
                        bool(read_task and task(upload)),
                        0 if session_only else prefix[hi] - prefix[lo],
                    )
                    if target not in best or best[target][0] < rank:
                        best[target] = rank, login, point, upload, run
                    break
    expanded: dict[tuple[str, UploadKind], Point] = {}
    for (ref, kind, *_), (_, login, read, upload, run) in best.items():
        if (ref, kind) not in expanded:
            expanded[ref, kind] = expand(uploads.point(upload, run))
        path = [login, read, expanded[ref, kind]]
        yield path, path
