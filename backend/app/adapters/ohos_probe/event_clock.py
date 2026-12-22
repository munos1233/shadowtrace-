"""只用本帧的采集和交付锚点估计时延。后来的心跳不能追认早期墙钟。"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, replace
from typing import Any

from app.adapters.ohos_probe.coverage import epoch_ms

SAMPLE_LIMIT = 64
# 与探针 ClockSegments 的切段精度一致。只检查时钟偏差，不限制离线时长。
CLOCK_TOLERANCE_MS = 2000
_OBSERVER = re.compile(r"[0-9]{1,10}-[0-9]{1,20}")
_BOOT = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")


def anchor(value: Any) -> tuple[int, int, int] | None:
    if not isinstance(value, dict):
        return None
    wall, mono, segment = (epoch_ms(value.get(k)) for k in ("wallMs", "monoMs", "segment"))
    return (wall, mono, segment) if wall and mono and segment else None


@dataclass(frozen=True, slots=True)
class Sample:
    committed: int
    ingest: int
    reason: str
    replay: bool = False
    elapsed: int | None = None
    age: int | None = None
    event: int | None = None
    mono: int | None = None
    segment: int | None = None
    boot: str = ""
    observer: str = ""

    @property
    def trusted(self) -> bool:
        return self.reason in ("live", "replay")


def observe(msg: dict, received: int, envelope: bool = False) -> Sample:
    captured = anchor(msg.get("eventClock"))
    delivery = msg.get("deliveryClock")
    sent = anchor(delivery)
    event = epoch_ms(msg.get("timestampMs"))
    replay = envelope or (isinstance(delivery, dict) and delivery.get("replay") is True)
    boot, observer = msg.get("bootId"), msg.get("processObserverId")
    sample = Sample(
        received,
        0,
        "missing_anchor",
        replay,
        event=event,
        mono=captured[1] if captured else None,
        segment=captured[2] if captured else None,
        boot=boot if isinstance(boot, str) and _BOOT.fullmatch(boot) else "",
        observer=observer if isinstance(observer, str) and _OBSERVER.fullmatch(observer) else "",
    )
    if not captured or not sent or type(delivery.get("replay")) is not bool:
        return sample
    if not sample.boot or sample.boot != delivery.get("bootId"):
        return replace(sample, reason="different_boot")
    wall, mono, segment = captured
    send_wall, send_mono, send_segment = sent
    delta = send_mono - mono
    if delta < 0:
        return replace(sample, reason="reversed_monotonic")
    # 同一启动内即使墙钟跳变，仍然可以单独核算实际排队时间。
    if replay:
        sample = replace(sample, age=delta)
    sender = delivery.get("observer")
    if not sample.observer or not isinstance(sender, str) or not _OBSERVER.fullmatch(sender):
        return replace(sample, reason="missing_observer")
    if sender == observer:
        if segment != send_segment:
            return replace(sample, reason="clock_step")
    elif not replay:
        return replace(sample, reason="different_observer")
    if abs(send_wall - wall - delta) > CLOCK_TOLERANCE_MS:
        return replace(sample, reason="offset_changed")
    if abs(send_wall - received) > CLOCK_TOLERANCE_MS:
        return replace(sample, reason="sender_skew")
    if not event or event > received or abs(wall - event) > CLOCK_TOLERANCE_MS:
        return replace(sample, reason="source_skew")
    return replace(sample, reason="replay" if replay else "live")


def finish(sample: Sample, committed: int, ingest: int, request_ms: int) -> Sample:
    # 以单调耗时交叉校验 SOC 自己的墙钟，排除提交期间的校时。
    elapsed = committed - sample.committed
    sample = replace(sample, committed=committed, ingest=ingest)
    if elapsed < 0 or abs(elapsed - request_ms) > CLOCK_TOLERANCE_MS:
        return replace(sample, reason="receiver_step")
    if sample.reason == "live" and sample.event:
        return replace(sample, elapsed=committed - sample.event)
    return sample


def restore(items: Any) -> list[Sample]:
    samples = []
    if not isinstance(items, list):
        return samples
    for item in items[-SAMPLE_LIMIT:]:
        if isinstance(item, list) and len(item) == 3:
            # 旧格式没有采集锚点。保留提交时间和 SOC 耗时，旧 P95 不可沿用。
            wall = None
            if epoch_ms(item[0]) and type(item[1]) is int and item[1] >= 0:
                wall = epoch_ms(item[0] - item[1])
            item = {"committed": item[0], "ingest": item[2], "reason": "legacy", "event": wall}
        if not isinstance(item, dict):
            continue
        try:
            sample = Sample(**item)
        except TypeError:
            continue
        if (
            not epoch_ms(sample.committed)
            or not isinstance(sample.reason, str)
            or len(sample.reason) > 40
        ):
            continue
        values = (sample.age, sample.elapsed, sample.event, sample.mono, sample.segment)
        if (
            type(sample.replay) is not bool
            or type(sample.ingest) is not int
            or sample.ingest < 0
            or any(v is not None and (type(v) is not int or not 0 <= v < 2**63) for v in values)
        ):
            continue
        if not all(isinstance(v, str) and len(v) <= 36 for v in (sample.boot, sample.observer)):
            continue
        if sample.trusted and (
            not sample.event
            or not sample.mono
            or not sample.segment
            or not _BOOT.fullmatch(sample.boot)
            or not _OBSERVER.fullmatch(sample.observer)
            or sample.replay != (sample.reason == "replay")
            or (not sample.replay and sample.elapsed != sample.committed - sample.event)
            or (sample.replay and (sample.elapsed is not None or sample.age is None))
        ):
            continue
        samples.append(sample)
    return samples


def restore_counters(session: dict) -> tuple[list[Sample], int]:
    items = session.get("alert_ingest_samples")
    samples = restore(items)
    previous = session.get("alert_ingest_clock_invalid")
    invalid = previous if type(previous) is int and previous >= 0 else 0
    if isinstance(items, list):
        # 旧格式 elapsed 为空的已经计过异常。只补记此前被当成有效的无锚点样本。
        invalid += sum(
            isinstance(item, list)
            and len(item) == 3
            and epoch_ms(item[0]) is not None
            and type(item[1]) is int
            and item[1] >= 0
            and type(item[2]) is int
            and item[2] >= 0
            for item in items[-SAMPLE_LIMIT:]
        )
    return samples, max(invalid, sum(not sample.trusted for sample in samples))


def status(samples: list[Sample], invalid: int, rule_only: int) -> dict[str, Any]:
    live = sorted(s.elapsed for s in samples if s.reason == "live" and s.elapsed is not None)
    ages = [s.age for s in samples if s.replay and s.age is not None]
    last = samples[-1] if samples else None
    return {
        "recent_count": len(samples),
        "recent_valid_clock_count": sum(s.trusted for s in samples),
        "recent_realtime_count": len(live),
        "recent_replay_count": sum(s.replay for s in samples),
        "recent_untrusted_count": sum(not s.trusted for s in samples),
        "recent_untrusted_reasons": dict(Counter(s.reason for s in samples if not s.trusted)),
        "invalid_clock_total": invalid,
        "rule_only_total": rule_only,
        "last_clock_reason": last.reason if last else None,
        "last_event_at_ms": last.event if last else None,
        "last_committed_at_ms": last.committed if last else None,
        "last_event_to_commit_ms": last.elapsed if last and last.reason == "live" else None,
        "last_soc_ingest_ms": last.ingest if last else None,
        "last_replay_age_ms": ages[-1] if ages else None,
        "recent_max_replay_age_ms": max(ages, default=None),
        "recent_p95_event_to_commit_ms": live[(len(live) * 95 + 99) // 100 - 1] if live else None,
    }
