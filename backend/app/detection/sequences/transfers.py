"""同一签发主体内的传输待核。输入已按观察标识去重、按事件时间排序。"""

from bisect import bisect_left, bisect_right
from collections import deque
from datetime import timedelta
from itertools import accumulate
from operator import attrgetter

from app.detection.sequences.releases import (
    BULK_MINIMUM,
    CUMULATIVE_TRANSFER,
    LARGE_UPLOAD,
    ORDINARY_TRANSFER,
    READ_SECONDS,
)

_clock = attrgetter("observed_at")


def _window(reads):
    # 每次读取至少一项，最近一千条足以证明过线。截断时仅报告有证据的下界。
    aliases = {
        r.normalized_attributes["resource_alias"]
        for r in reads
        if r.normalized_attributes.get("resource_alias")
    }
    proof = {
        "seconds": READ_SECONDS,
        "reported_quantity": sum(r.normalized_attributes["quantity"] for r in reads),
        "read_count": len(reads),
        "distinct_resources": len(aliases),
        "may_repeat": True,
        "first_at": reads[0].observed_at.isoformat(),
        "last_at": reads[-1].observed_at.isoformat(),
        "refs": [
            {
                "observation_id": r.observation_id,
                "source_revision": r.source_ref.source_revision
                if hasattr(r, "source_ref")
                else r.source_revision,
            }
            for r in reads
        ],
    }
    return proof


def transfers(rows, release, window):
    logins = [r for r in rows if r.category == "identity"]
    reads = [r for r in rows if r.category == "data_access"]
    if not logins or not reads:
        return
    aggregate = release == CUMULATIVE_TRANSFER
    span = timedelta(seconds=min(window, release.max_window_seconds))

    def quantity(row):
        return row.normalized_attributes["quantity"]

    prefix = list(accumulate(map(quantity, reads), initial=0))

    # 异常登录、新设备、普通成功登录分别选证。弱登录和较小的晚到读取不能挤掉强前序。
    def tier(row):
        return (
            2
            if row.action == "anomalous_login"
            else int(bool(row.normalized_attributes.get("new_device")))
        )

    for strength in (2, 1, 0):
        if strength and release == ORDINARY_TRANSFER:
            continue
        starts = [r for r in logins if tier(r) == strength]
        stronger = [r for r in logins if tier(r) > strength]
        if not starts:
            continue
        consumed = {}
        seen = set()
        largest = deque()
        advanced = 0
        for upload in rows:
            if upload.action != "egress":
                continue
            end = upload.observed_at
            start = bisect_left(starts, end - span, key=_clock)
            if start == len(starts):
                continue
            lo = bisect_right(reads, starts[start].observed_at, key=_clock)
            hi = bisect_left(reads, end, key=_clock)
            attrs = upload.normalized_attributes
            kind = (
                attrs.get("destination_trust"),
                attrs.get("destination_new"),
                (attrs.get("upload_bytes") or 0) >= LARGE_UPLOAD,
            )
            if aggregate:
                # 仅展开达到门槛的独立触发。每个信任与量级档位最多引用每条读取一次。
                lo = max(
                    lo,
                    bisect_left(reads, end - timedelta(seconds=READ_SECONDS), key=_clock),
                    consumed.get(kind, 0),
                )
                if hi <= lo or prefix[hi] - prefix[lo] < BULK_MINIMUM:
                    continue
                consumed[kind] = hi
                proof = _window(reads[max(lo, hi - BULK_MINIMUM) : hi])
                proof["lower_bound"] = hi - lo > BULK_MINIMUM
                read = reads[hi - 1]
                attrs = {**read.normalized_attributes, "read_window": proof}
                read = (
                    read.model_copy(update={"normalized_attributes": attrs})
                    if hasattr(read, "model_copy")
                    else read._replace(normalized_attributes=attrs)
                )
            else:
                # 单调队列保留窗内最大量。读取移出有效窗口后再由次强证据接续。
                while advanced < hi:
                    while largest and quantity(reads[largest[-1]]) < quantity(reads[advanced]):
                        largest.pop()
                    largest.append(advanced)
                    advanced += 1
                while largest and largest[0] < lo:
                    largest.popleft()
                if not largest:
                    continue
                lo = largest[0]
                if (lo, kind) in seen:
                    continue
                seen.add((lo, kind))
                read = reads[lo]
            # 同一读、传已有更强的可达登录时，普通登录只作背景。不得重开已办案。
            j = bisect_left(stronger, end - span, key=_clock)
            if j < len(stronger) and stronger[j].observed_at < reads[lo].observed_at:
                continue
            login = starts[bisect_left(starts, reads[lo].observed_at, key=_clock) - 1]
            path = [login, read, upload]
            yield path, path
