"""冻结序列选证。保留独立触发，不枚举登录、读取与上传的笛卡尔积。"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import datetime, timedelta
from heapq import heappop, heappush
from operator import attrgetter, itemgetter
from typing import Generic

from app.detection.sequences.evidence import Point
from app.detection.sequences.privileges import assessed
from app.detection.sequences.releases import (
    ACCOUNT_EXFIL_SEQUENCE_V1,
    GEO_SENSITIVE_SEQUENCE_V2,
    SequenceRelease,
    eligible_rows,
    eligible_step,
)
from app.detection.sequences.risk import HISTORY_BONUS, score_chain
from app.detection.sequences.volume import (
    Run,
    UploadIndex,
    UploadKind,
    compatible,
    expand,
    metered,
    task,
)
from app.models.behavior_observation import BehaviorObservation


def _rank(chain: list[Point], release: SequenceRelease) -> tuple[int, int]:
    # 同一分区的信任加分、端侧绑定加分对各链相同。历史偏离是唯一与读取量
    # 有关的动态项，保留所有有机会在应用历史后胜出的链。
    score = score_chain(chain, release, trusted=False)[0]
    amount = next(
        (
            r.normalized_attributes.get("quantity")
            for r in chain
            if r.action in ("sensitive_access", "bulk_read")
        ),
        0,
    )
    return score, amount if type(amount) is int else 0


_clock = attrgetter("observed_at")


@dataclass(frozen=True, slots=True)
class _Prefix(Generic[Point]):
    login: Point
    first: Point
    last: Point
    common: list[Point] | None = None

    def through(self, read: Point) -> list[Point]:
        if self.first is self.login:
            return [self.login, read]
        grant = self.first
        if self.common:
            # 该登录可接的一组无任务授权。只取读取前、单步时限内的最近一条。
            grant = (
                self.last
                if self.last.observed_at < read.observed_at
                else self.common[bisect_left(self.common, read.observed_at, key=_clock) - 1]
            )
        return [self.login, grant, read]


def _previous(
    starts: dict[str | None, list[Point]], scope: str | None, before: datetime
) -> Point | None:
    latest = None
    for key in (scope, None) if scope else (None,):
        group = starts.get(key, [])
        i = bisect_left(group, before, key=_clock)
        if i and (not latest or group[i - 1].observed_at > latest.observed_at):
            latest = group[i - 1]
    return latest


def _prefixes(
    starts: dict[str | None, list[Point]], grants: list[Point] | None, gap: timedelta
) -> dict[tuple[str | None, bool], list[_Prefix[Point]]]:
    # 每组的登录、最早前驱、最晚前驱时间均单调。无任务授权不按任务复制。
    groups: defaultdict[tuple[str | None, bool], list[_Prefix[Point]]] = defaultdict(list)
    if grants is None:
        for scope, logins in starts.items():
            groups[scope, False] = [_Prefix(r, r, r) for r in logins]
        return groups
    common = []
    for grant in grants:
        scope = task(grant)
        if not scope:
            common.append(grant)
        login = _previous(starts, scope, grant.observed_at)
        if login and grant.observed_at - login.observed_at <= gap:
            groups[scope, False].append(_Prefix(login, grant, grant))
    if common:
        for scope, logins in starts.items():
            if not scope:
                continue
            for login in logins:
                lo = bisect_right(common, login.observed_at, key=_clock)
                hi = bisect_right(common, login.observed_at + gap, key=_clock)
                if lo < hi:
                    # 可接授权都在同一步长内，各自的有效读取窗相交，合并成连续区间。
                    groups[scope, True].append(_Prefix(login, common[lo], common[hi - 1], common))
    return groups


def _bridges(
    reads: list[Point],
    groups: dict[tuple[str | None, bool], list[_Prefix[Point]]],
    uploads: UploadIndex[Point],
    gap: timedelta,
    span: timedelta,
) -> Iterator[list[Point]]:
    """无任务读取不能指定前驱任务。先在同任务内对齐两端，再合并可达读取区间。"""
    if not reads:
        return
    intervals: defaultdict[
        UploadKind, list[tuple[int, int, _Prefix[Point], Point, Run[Point] | None]]
    ] = defaultdict(list)
    for start, kind, upload, run in uploads.entries:
        scope = task(upload)
        if not scope:
            continue
        end = upload.observed_at
        cutoff = end - gap
        lo = bisect_left(reads, cutoff, key=_clock)
        hi = bisect_left(reads, start, key=_clock)
        if lo >= hi:
            continue
        for key in ((scope, False), (scope, True), (None, False)):
            options = groups.get(key)
            if not options:
                continue
            # 只看总窗内的登录。前驱早于 cutoff 时，最后一个的到期时间最晚；
            # 此后的前驱都能覆盖到上传，最早一个覆盖最广。每组最多两个区间。
            first = bisect_left(options, end - span, key=attrgetter("login.observed_at"))
            pivot = bisect_left(options, cutoff, first, key=attrgetter("first.observed_at"))
            for i in range(max(first, pivot - 1), min(pivot + 1, len(options))):
                prefix = options[i]
                left = bisect_right(reads, prefix.first.observed_at, lo, hi, key=_clock)
                right = bisect_right(reads, prefix.last.observed_at + gap, left, hi, key=_clock)
                if left < right:
                    intervals[kind].append((left, right, prefix, upload, run))

    for candidates in intervals.values():
        # 同一分档、同一读取对应的分值相同。每条读取最多输出一次，避免任务数乘读取数。
        covered = 0
        for left, right, prefix, upload, run in sorted(candidates, key=itemgetter(0)):
            for i in range(max(covered, left), right):
                yield prefix.through(reads[i]) + [uploads.point(upload, run)]
            covered = max(covered, right)


def _paths(
    rows: list[Point],
    release: SequenceRelease,
    window: float,
    *,
    steps: tuple[dict[str, object], ...] | None = None,
) -> Iterator[list[Point]]:
    actions = [str(step["action"]).split("|") for step in steps or release.sequence_steps]
    starts: defaultdict[str | None, list[Point]] = defaultdict(list)
    for row in rows:
        if row.action in actions[0]:
            starts[task(row)].append(row)
    if not starts:
        return
    gap = timedelta(seconds=release.max_step_gap_seconds)
    span = timedelta(seconds=window)
    uploads = UploadIndex(rows) if actions[-1] == ["egress"] else None
    if uploads and len(actions) == 2:
        for scope, logins in starts.items():
            for login in logins:
                for _, upload, run in uploads.after(login, scope):
                    if upload.observed_at - login.observed_at <= min(gap, span):
                        yield [login, uploads.point(upload, run)]
        return
    reads = [r for r in rows if r.action in actions[-2 if uploads else -1]]
    grants = [r for r in rows if r.action == "privilege_change"] if len(actions) == 4 else None
    if grants and uploads:
        # 只有同任务、同授权的签发使用证明能增加权限风险，必须独立于最近授权查找。
        linked = {
            row.normalized_attributes["grant_alias"]: row
            for row in grants
            if row.normalized_attributes.get("grant_alias")
        }
        for read in reads:
            grant = linked.get(read.normalized_attributes.get("used_grant_alias"))
            scope = task(read)
            if not grant or not scope or scope != task(grant):
                continue
            if not timedelta(0) < read.observed_at - grant.observed_at <= gap:
                continue
            prior = _previous(starts, scope, grant.observed_at)
            if not prior or grant.observed_at - prior.observed_at > gap:
                continue
            for _, upload, run in uploads.after(read, scope):
                if (
                    upload.observed_at - read.observed_at <= gap
                    and upload.observed_at - prior.observed_at <= span
                ):
                    yield [prior, grant, read, uploads.point(upload, run)]

    groups = _prefixes(starts, grants, gap)
    common = [r for r in reads if not task(r)]
    if uploads:
        yield from _bridges(common, groups, uploads, gap, span)

    # 读取有任务时只接同任务或未标任务的前驱。读取和终步均无任务时可用任一
    # 自身已验证的前缀，按登录时间维护活动堆，避免每条读取重新扫描所有任务。
    pending = (
        sorted(
            (p for options in groups.values() for p in options), key=attrgetter("first.observed_at")
        )
        if common
        else []
    )
    order = {r.observation_id: i for i, r in enumerate(rows)}
    active: list[tuple[int, int, _Prefix[Point]]] = []
    pos = 0
    for read in reads:
        scope = task(read)
        at = read.observed_at
        choices = []
        if scope:
            for key in ((scope, False), (scope, True), (None, False)):
                options = groups.get(key)
                if not options:
                    continue
                i = bisect_left(options, at, key=attrgetter("first.observed_at"))
                if i and at - options[i - 1].last.observed_at <= gap:
                    choices.append(options[i - 1])
        else:
            while pos < len(pending) and pending[pos].first.observed_at < at:
                item = pending[pos]
                heappush(active, (-order[item.login.observation_id], -pos, item))
                pos += 1
            while active and at - active[0][2].last.observed_at > gap:
                heappop(active)
            if active:
                choices.append(active[0][2])
        if not choices:
            continue
        best = max(choices, key=attrgetter("login.observed_at"))
        if not uploads:
            if at - best.login.observed_at <= span:
                yield best.through(read)
            continue
        for _, upload, run in uploads.after(read, scope, exact=not scope):
            if (
                upload.observed_at - at <= gap
                and upload.observed_at - best.login.observed_at <= span
            ):
                yield best.through(read) + [uploads.point(upload, run)]


def paired_paths(context: list[BehaviorObservation]) -> Iterator[list[BehaviorObservation]]:
    # 已同时命中两条短规则时，单独用原有规则条件验证共同登录、读取、上传。
    # 不能因较早的微量新地址上传挤掉原本可达的大额非新地址上传。
    geo, account = GEO_SENSITIVE_SEQUENCE_V2, ACCOUNT_EXFIL_SEQUENCE_V1
    steps = (*geo.sequence_steps, account.sequence_steps[1])
    kinds = {(a, s["category"]) for s in steps for a in str(s["action"]).split("|")}
    rows = [
        r
        for r in eligible_rows(account, context)
        if (r.action, r.category) in kinds and eligible_step(geo, r)
    ]
    yield from _paths(
        metered(rows), account, min(geo.max_window_seconds, account.max_window_seconds), steps=steps
    )


def _refs(chain: list[Point]) -> tuple[str, ...]:
    return tuple(o.observation_id for o in chain)


def select_evidence(
    rows: list[Point], release: SequenceRelease, window: float, triggers: list[list[Point]]
) -> Iterator[tuple[list[Point], list[Point]]]:
    """返回实际选证与对应的触发链。输入为同一主体已准入的有序去重步骤。"""
    triggers = [assessed(chain) for chain in triggers if compatible(chain)]
    # 同分优先复用原触发，避免凭空拆分独立命中。每个整数分值只存一个代表。
    winners: dict[int, tuple[int, list[Point]]] = {}

    def consider(chain: list[Point]) -> None:
        score, quantity = _rank(chain, release)
        if score not in winners or quantity > winners[score][0]:
            winners[score] = quantity, chain

    for chain in triggers:
        consider(chain)
    for chain in _paths(rows, release, window):
        consider(assessed(chain))
    selected = {_refs(chain): (chain, chain) for chain in triggers}
    used = {key: refs for refs in selected for key in refs}
    largest = -1
    for score in sorted(winners, reverse=True):
        amount, path = winners[score]
        if score + HISTORY_BONUS < max(winners):
            break
        if amount <= largest:
            continue
        largest = amount
        refs = _refs(path)
        if refs in selected:
            if score > _rank(selected[refs][0], release)[0]:
                selected[refs] = path, selected[refs][1]
            continue
        overlap = {used[key] for key in refs if key in used}
        trigger = path
        if len(overlap) == 1:
            original = next(iter(overlap))
            # 只替换被全面支配的单条触发。跨多条命中的备选不消费原独立凭据。
            # 两个任务可以分别引用同一条未标任务的读取，但不能互借触发凭据。
            if original in selected and compatible(selected[original][1] + path):
                previous = selected[original][0]
                old_score, old_amount = _rank(previous, release)
                if (
                    score >= old_score and amount >= old_amount
                ) or score > old_score + HISTORY_BONUS:
                    _, trigger = selected.pop(original)
        selected[refs] = path, trigger
    for path, trigger in selected.values():
        yield path[:-1] + [expand(path[-1])], trigger[:-1] + [expand(trigger[-1])]
