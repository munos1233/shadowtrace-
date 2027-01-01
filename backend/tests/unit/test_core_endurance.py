"""验收记录不能把短测、延迟补跑或未成案观察算成持续负载通过。"""

import json
from unittest.mock import AsyncMock

import pytest

from app.audit_export.producer import parse_event
from tests.soak import workload


def test_distinct_schedules_and_nearest_rank():
    assert workload.schedule("smoke") == (12, 0, 4)
    count, interval, burst = workload.schedule("soak24")
    assert (count - 1) * interval == 86400 and burst * interval == 3600
    assert workload.distribution([]) == dict(n=0, p50=None, p95=None, p99=None)
    assert workload.distribution(range(100, 0, -1)) == dict(n=100, p50=50, p95=95, p99=99)
    with pytest.raises(RuntimeError):
        workload.schedule("accelerated")
    with pytest.raises(RuntimeError):
        workload.check_clock(0, 91.86, 1)
    for lag, drift in [(30, 0), (0, 30), (0, -40)]:
        with pytest.raises(RuntimeError):
            workload.check_clock(lag, drift, interval)


def test_mixed_workload_exact_totals_and_rotation():
    for name, total, case_count in (("smoke", 480, 26), ("soak24", 29028, 5824)):
        n, _, burst = workload.schedule(name)
        size = 0
        sessions = set()
        for wave in range(n):
            pairs = 32 if wave % burst == 0 else 1
            rows = list(workload.events(wave, pairs))
            if wave < 4:
                for row in rows:
                    parse_event(json.dumps(row).encode())
            size += len(rows)
            sessions.update((r["session"]["tenant_id"], r["session"]["session_id"]) for r in rows)
        assert (size, len(sessions)) == (total, case_count)


async def test_first_committed_reference_only_and_missing_rejected():
    stats = workload.Measurements()
    stats.expect = {"src": ("lab", "one")}
    record = dict(
        seq=1,
        org="lab",
        session_id="one",
        level="high",
        source_object_id="src",
        ms=25,
        source_tenant_id="lab",
        source_session="one",
    )
    conn = AsyncMock()
    conn.fetch.return_value = [record, dict(record, seq=2, ms=100, level="critical")]
    await stats.collect(conn)
    assert stats.latency == {"high": [25]} and stats.seq == 2
    conn.fetch.return_value = [dict(record, seq=3, source_tenant_id="other")]
    with pytest.raises(RuntimeError, match="跨域"):
        await stats.collect(conn)
    conn.fetch.return_value = []
    stats.expect["lost"] = ("lab", "one")
    with pytest.raises(RuntimeError, match="未被案件"):
        await stats.collect(conn)
