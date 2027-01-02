"""同一队列的长会话、短会话及同名多租户回放。仅使用 audit_db 的临时 schema。

在独立测试库中运行 pytest -q -s tests/unit/test_correlation_capacity.py。
CORRELATION_ROUNDS / PAIRS / SHORT / TENANTS 分别控制轮数、每租户每轮长会话
追加的登录上传对数、短会话数及租户数。单独进程运行便于比较进程峰值 RSS。
"""

import json
import os
import resource
import sys
from collections import defaultdict
from time import perf_counter

import pytest
from sqlalchemy import event, func, insert, select

from app.db import models as m
from app.detection.sequences.releases import ACCOUNT_EXFIL_SEQUENCE_V1 as PAIR
from app.ingestion.audit_sources import audit_entity_refs, project_audit_source
from app.services import correlation_worker as worker
from tests.unit import test_p1_3_sequence_shadow as shadow
from tests.unit.test_p2_cross_domain import audit_db as audit_db


def _peak_mib():
    # macOS 返回字节，Linux 返回 KiB。此值包含测试进程，不包含数据库进程。
    return round(
        resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        / (1024**2 if sys.platform == "darwin" else 1024),
        2,
    )


def _observation(key, tenant, session, seconds, step):
    product = "upload_audit" if step else "account_audit"
    data = {
        "tenant_id": tenant,
        "audit_issuer": "main",
        "account": "alice",
        "session_id": session,
        "trusted_device": "A",
        "audit_action": PAIR.sequence_steps[step]["action"],
        "result": "success",
    }
    if step:
        data.update(
            destination="archive", direction="upload", upload_bytes=512, destination_trust="new"
        )
    else:
        data.update(login_result="success", new_device=True)
    attrs = project_audit_source(product, data, verified=True)
    assert attrs["action"] == data["audit_action"]
    row = shadow._observation(key, seconds, attrs, scope=tenant)
    row.source_tenant_id = tenant
    row.detection_scope_id = tenant
    row.source_product = product
    row.source_kind = "log"
    row.connector_id = f"ta-{tenant}-{product}"
    row.source_object_type = "trusted-audit-v1"
    row.source_ref.update(
        source_product=product,
        source_kind=row.source_kind,
        connector_id=row.connector_id,
        source_object_type=row.source_object_type,
    )
    row.normalized_attributes = attrs
    row.entity_refs = [ref.model_dump(mode="json") for ref in audit_entity_refs(attrs)]
    return row


async def _enqueue(factory, wave, pairs, short, tenants, expected):
    # 同批先放长会话再排短会话，两个租户使用相同账号、设备和会话名称。
    queue = []
    async with factory() as db, db.begin():
        for i in range(pairs + short):
            session = "long" if i < pairs else f"short-{wave}-{i}"
            for tenant in tenants:
                for step in (0, 1):
                    key = f"audit-{wave:06}-{i:06}-{tenant}-{step}"
                    seconds = 2 * (wave * (pairs + short) + i) + step
                    db.add(_observation(key, tenant, session, seconds, step))
                    expected[tenant, session].append(key)
                    queue.append({"observation_id": key, "source_tenant_id": tenant})
                if len(queue) % 512 == 0:
                    await db.flush()
        await db.flush()
        await db.execute(insert(m.CorrelationEntry).values(ready_at=func.now()), queue)
    return len(queue)


async def _verify(factory, expected):
    async with factory() as db:
        cases = list(await db.scalars(select(m.CrossDomainIncident)))
        assert len(cases) == len(expected)
        assert {(c.source_tenant_id, c.session_id) for c in cases} == expected.keys()
        referenced = set()
        for case in cases:
            ids = expected[case.source_tenant_id, case.session_id]
            assert case.account_id == "alice"
            assert case.identity_scope["strength"] == "trusted_partition"
            assert PAIR.sequence_id in case.sequence_ids
            assert case.observation_ids == sorted(ids)
            assert [step["source_id"] for step in case.timeline] == ids
            assert case.candidate_ids and not referenced.intersection(case.candidate_ids)
            referenced.update(case.candidate_ids)
        assert (
            set(await db.scalars(select(m.CandidateDetection.candidate_detection_id))) == referenced
        )
        assert not await db.scalar(select(m.ShadowRetry))
        assert not await db.scalar(select(m.Action))
        return len(referenced)


@pytest.mark.asyncio
async def test_correlation_capacity(audit_db):
    rounds = int(os.getenv("CORRELATION_ROUNDS", "4"))
    pairs = int(os.getenv("CORRELATION_PAIRS", "16"))
    short = int(os.getenv("CORRELATION_SHORT", "1"))
    tenant_count = int(os.getenv("CORRELATION_TENANTS", "2"))
    assert rounds >= 2 and pairs > 0 and short > 0 and tenant_count >= 2
    total = 2 * rounds * (pairs + short) * tenant_count
    assert total <= 100_000
    tenants = [f"lab-{i:03}" for i in range(tenant_count)]
    expected = defaultdict(list)
    batches = []
    engine = audit_db.kw["bind"].sync_engine
    sql_count = 0

    def count_sql(*args):
        nonlocal sql_count
        sql_count += 1

    entry = m.CorrelationEntry
    incident = m.CrossDomainIncident
    backlog = select(func.count()).select_from(entry).where(entry.ready_at.is_not(None))
    # 持续模式在每次消费前追加一轮，积压不清空。末轮后持续排空并核对全部业务对象。
    continuous = os.getenv("CORRELATION_CONTINUOUS", "0") == "1"
    remaining = 0
    for wave in range(rounds):
        remaining += await _enqueue(audit_db, wave, pairs, short, tenants, expected)
        async with audit_db() as db:
            assert await db.scalar(backlog) == remaining
        short_done = None
        elapsed = 0.0
        while remaining:
            sql_count = 0
            event.listen(engine, "before_cursor_execute", count_sql)
            try:
                start = perf_counter()
                count = await worker.drain_once(audit_db)
                seconds = perf_counter() - start
            finally:
                event.remove(engine, "before_cursor_execute", count_sql)
            elapsed += seconds
            async with audit_db() as db:
                after = await db.scalar(backlog)
                latest = list(await db.scalars(select(m.CorrelationProgress)))
                load = [
                    x.stats.get("session_load", {}) for x in latest if x.source_tenant_id in tenants
                ]
                published = await db.scalar(
                    select(func.count())
                    .select_from(incident)
                    .where(incident.session_id.like(f"short-{wave}-%"))
                )
            assert 0 < count <= remaining and after == remaining - count
            if published == short * tenant_count and short_done is None:
                short_done = round(elapsed * 1000, 2)
            batches.append(
                dict(
                    wave=wave + 1,
                    before=remaining,
                    loaded=sum(item.get("session_rows", 0) for item in load),
                    reused=sum(item.get("coalesced_rows", 0) for item in load),
                    peak_page=max((item.get("peak_page_rows", 0) for item in load), default=0),
                    after=after,
                    processed=count,
                    sql=sql_count,
                    ms=round(seconds * 1000, 3),
                    rows_per_s=round(count / seconds, 1),
                    peak_rss_mib=_peak_mib(),
                    short_published=published,
                    short_drain_ms=short_done,
                )
            )
            remaining = after
            if continuous and wave + 1 < rounds:
                break
        if not remaining:
            assert short_done is not None
            candidates = await _verify(audit_db, expected)
    assert remaining == 0
    assert sum(b["processed"] for b in batches) == total
    assert await worker.drain_once(audit_db) == 0
    duration_ms = sum(b["ms"] for b in batches)
    print(
        json.dumps(
            dict(
                benchmark="correlation_capacity",
                rounds=rounds,
                pairs=pairs,
                short=short,
                tenants=tenant_count,
                observations=total,
                continuous=continuous,
                max_queue=max(b["before"] for b in batches),
                cases=len(expected),
                candidates=candidates,
                drain_ms=round(duration_ms, 3),
                rows_per_s=round(total * 1000 / duration_ms, 1),
                sql=sum(b["sql"] for b in batches),
                peak_rss_mib=_peak_mib(),
                batches=batches,
            )
        )
    )
