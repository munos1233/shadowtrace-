"""冻结序列选证。保留独立触发，不枚举登录、读取与上传的笛卡尔积。"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from datetime import timedelta
from typing import Any

from app.detection.sequences.releases import (
    ACCOUNT_EXFIL_SEQUENCE_V1,
    GEO_SENSITIVE_SEQUENCE_V1,
    eligible_step,
)
from app.detection.sequences.risk import HISTORY_BONUS, LARGE_UPLOAD, score_chain


def _rank(chain, release):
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


def _paths(rows, release, window, *, steps=None):
    # 各种权限方向与等级的可达性分别计算，避免迟到的弱变更挤掉有效授权。
    if steps is None and len(release.sequence_steps) == 4:
        variants = defaultdict(list)
        common = []
        for r in rows:
            if r.action == "privilege_change":
                a = r.normalized_attributes
                variants[(a.get("privilege_direction"), a.get("privilege_level"))].append(r)
            else:
                common.append(r)
        for variant in variants.values():
            yield from _paths([*common, *variant], release, window, steps=release.sequence_steps)
        return
    # 从每条读取（无读取时从终步）向前取最晚可达前缀。更早前驱无法使
    # 过期的相邻间隔或总窗重新有效。严格不等排除同一时刻的虚假先后。
    actions = [step["action"] for step in steps or release.sequence_steps]
    by_action = defaultdict(list)
    destinations = defaultdict(list)
    for row in rows:
        by_action[row.action].append(row)
        if len(actions) > 2 and row.action == "egress":
            attrs = row.normalized_attributes
            key = (
                attrs.get("destination_trust"),
                attrs.get("destination_new"),
                attrs.get("result") == "success",
                (attrs.get("upload_bytes") or 0) >= LARGE_UPLOAD,
            )
            destinations[key].append(row)
    gap = timedelta(seconds=release.max_step_gap_seconds)
    span = timedelta(seconds=window)
    pivot = len(actions) - (2 if len(actions) > 2 else 1)

    def clock(row):
        return row.observed_at

    for point in by_action[actions[pivot]]:
        path = [point]
        for action in reversed(actions[:pivot]):
            prior = by_action[action]
            at = clock(path[0])
            i = bisect_left(prior, at, key=clock)
            if not i or at - clock(prior[i - 1]) > gap:
                break
            path.insert(0, prior[i - 1])
        else:
            if clock(point) - clock(path[0]) > span:
                continue
            if pivot + 1 == len(actions):
                yield path
                continue
            # 每个上传分值只需最早可达的那笔，之后的同分上传不会扩大可用窗。
            for uploads in destinations.values():
                i = bisect_right(uploads, clock(point), key=clock)
                if i == len(uploads):
                    continue
                end = clock(uploads[i])
                if end - clock(point) <= gap and end - clock(path[0]) <= span:
                    yield [*path, uploads[i]]


def paired_paths(context):
    # 已同时命中两条短规则时，单独用原有规则条件验证共同登录、读取、上传。
    # 不能因较早的微量新地址上传挤掉原本可达的大额非新地址上传。
    geo, account = GEO_SENSITIVE_SEQUENCE_V1, ACCOUNT_EXFIL_SEQUENCE_V1
    steps = (*geo.sequence_steps, account.sequence_steps[1])
    kinds = {(s["action"], s["category"]) for s in steps}
    rows = [
        r
        for r in context
        if (r.action, r.category) in kinds and eligible_step(geo, r) and eligible_step(account, r)
    ]
    yield from _paths(
        rows, account, min(geo.max_window_seconds, account.max_window_seconds), steps=steps
    )


def _refs(chain):
    return tuple(o.observation_id for o in chain)


def select_evidence(rows, release, window, triggers):
    """返回实际选证与对应的触发链。输入为同一主体已准入的有序去重步骤。"""
    if not triggers:
        return
    # 同分优先复用原触发，避免凭空拆分独立命中。每个整数分值只存一个代表。
    winners: dict[int, tuple[int, list[Any]]] = {}

    def consider(chain):
        score, quantity = _rank(chain, release)
        if score not in winners or quantity > winners[score][0]:
            winners[score] = quantity, chain

    for chain in triggers:
        consider(chain)
    for chain in _paths(rows, release, window):
        consider(chain)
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
            continue
        overlap = {used[key] for key in refs if key in used}
        trigger = triggers[0]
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
    yield from selected.values()
