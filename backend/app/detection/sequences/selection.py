"""冻结序列选证。保留独立触发，不枚举登录、读取与上传的笛卡尔积。"""

from bisect import bisect_left
from collections import defaultdict
from collections.abc import Iterator
from datetime import datetime, timedelta

from app.detection.sequences.evidence import Point
from app.detection.sequences.privileges import assessed
from app.detection.sequences.releases import (
    ACCOUNT_EXFIL_SEQUENCE_V1,
    GEO_SENSITIVE_SEQUENCE_V1,
    SequenceRelease,
    eligible_rows,
    eligible_step,
)
from app.detection.sequences.risk import HISTORY_BONUS, score_chain
from app.detection.sequences.volume import UploadIndex, compatible, expand, metered, task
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


def _paths(
    rows: list[Point],
    release: SequenceRelease,
    window: float,
    *,
    steps: tuple[dict[str, object], ...] | None = None,
) -> Iterator[list[Point]]:
    # 各种权限方向与等级的可达性分别计算，避免迟到的弱变更挤掉有效授权。
    if steps is None and len(release.sequence_steps) == 4:
        variants: defaultdict[tuple[str | None, str | None], list[Point]] = defaultdict(list)
        common: list[Point] = []
        for r in rows:
            if r.action == "privilege_change":
                a = r.normalized_attributes
                variants[(a.get("privilege_direction"), a.get("privilege_level"))].append(r)
            else:
                common.append(r)
        for variant in variants.values():
            yield from _paths(common + variant, release, window, steps=release.sequence_steps)
        return
    # 从每条读取（无读取时从终步）向前取最晚可达前缀。更早前驱无法使
    # 过期的相邻间隔或总窗重新有效。严格不等排除同一时刻的虚假先后。
    actions = [step["action"] for step in steps or release.sequence_steps]
    by_action: defaultdict[object, list[Point]] = defaultdict(list)
    scoped: defaultdict[tuple[object, str | None], list[Point]] = defaultdict(list)
    for row in rows:
        by_action[row.action].append(row)
        scoped[row.action, task(row)].append(row)
    uploads = UploadIndex(rows) if actions[-1] == "egress" else None
    gap = timedelta(seconds=release.max_step_gap_seconds)
    span = timedelta(seconds=window)
    pivot = len(actions) - (2 if uploads else 1)

    def clock(row: Point) -> datetime:
        return row.observed_at

    # 读取引用的授权不能被稍后另一笔同等级授权覆盖。按授权标识直接取证。
    if len(actions) == 4 and uploads is not None:
        linked = {
            row.normalized_attributes["grant_alias"]: row
            for row in by_action["privilege_change"]
            if row.normalized_attributes.get("grant_alias")
        }
        for read in by_action[actions[pivot]]:
            grant = linked.get(read.normalized_attributes.get("used_grant_alias"))
            if (
                not grant
                or not compatible([grant, read])
                or not timedelta(0) < clock(read) - clock(grant) <= gap
            ):
                continue
            scope = task(read) or task(grant)
            for key in (scope, None) if scope else (None,):
                starts = scoped[actions[0], key]
                pos = bisect_left(starts, clock(grant), key=clock)
                if not pos or clock(grant) - clock(starts[pos - 1]) > gap:
                    continue
                for _, upload, run in uploads.after(read, scope):
                    if (
                        clock(upload) - clock(read) <= gap
                        and clock(upload) - clock(starts[pos - 1]) <= span
                    ):
                        yield [starts[pos - 1], grant, read, uploads.point(upload, run)]

    for point in by_action[actions[pivot]]:
        path = [point]
        scope = task(point)
        for action in reversed(actions[:pivot]):
            at = clock(path[0])
            choices = []
            for prior in (
                [scoped[action, scope], scoped[action, None]] if scope else [by_action[action]]
            ):
                i = bisect_left(prior, at, key=clock)
                if i and at - clock(prior[i - 1]) <= gap:
                    choices.append(prior[i - 1])
            if not choices:
                break
            previous = max(choices, key=clock)
            scope = scope or task(previous)
            path.insert(0, previous)
        else:
            if clock(point) - clock(path[0]) > span:
                continue
            if not uploads:
                yield path
                continue
            for _, upload, run in uploads.after(point, scope):
                end = clock(upload)
                if end - clock(point) <= gap and end - clock(path[0]) <= span:
                    yield path + [uploads.point(upload, run)]


def paired_paths(context: list[BehaviorObservation]) -> Iterator[list[BehaviorObservation]]:
    # 已同时命中两条短规则时，单独用原有规则条件验证共同登录、读取、上传。
    # 不能因较早的微量新地址上传挤掉原本可达的大额非新地址上传。
    geo, account = GEO_SENSITIVE_SEQUENCE_V1, ACCOUNT_EXFIL_SEQUENCE_V1
    steps = (*geo.sequence_steps, account.sequence_steps[1])
    kinds = {(s["action"], s["category"]) for s in steps}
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
            if original in selected:
                previous = selected[original][0]
                old_score, old_amount = _rank(previous, release)
                if (
                    score >= old_score and amount >= old_amount
                ) or score > old_score + HISTORY_BONUS:
                    _, trigger = selected.pop(original)
        selected[refs] = path, trigger
    for path, trigger in selected.values():
        yield path[:-1] + [expand(path[-1])], trigger[:-1] + [expand(trigger[-1])]
