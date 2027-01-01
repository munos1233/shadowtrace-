"""受信审计 → PostgreSQL 提交 → 独立关联进程 → 案件提交，按首次引用计时。"""

import asyncio
import json
import math
import multiprocessing
import os
import secrets
import time
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

import asyncpg
import httpx
from fastapi import FastAPI

from app.api.v1.source_records import service_router
from app.audit_export.producer import AuditExporter, ExportConfig, parse_event
from app.db.session import get_engine
from tests.soak.run import require

TENANTS = ("soak-a", "soak-b")
LEVELS = ("low", "medium", "high", "critical")

# 在专用测试库旁记发布事务，不能用首次建案时间代替后续补证时间。
CAPTURE = """
CREATE TABLE sample_commit (
    seq bigserial PRIMARY KEY, org text, session_id text, level text, ids jsonb
);
CREATE FUNCTION sample_publish() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  INSERT INTO sample_commit(org,session_id,level,ids)
    VALUES (NEW.source_tenant_id,NEW.session_id,NEW.risk_level,NEW.observation_ids);
  RETURN NEW;
END $$;
CREATE TRIGGER sample_publish AFTER INSERT OR UPDATE OF observation_ids ON cross_domain_incident
FOR EACH ROW EXECUTE FUNCTION sample_publish();
"""
SAMPLES = """
SELECT s.seq, s.org, s.session_id, s.level, o.source_object_id,
       1000 * extract(epoch FROM pg_xact_commit_timestamp(s.xmin) -
                                 pg_xact_commit_timestamp(o.xmin)) AS ms,
       o.source_tenant_id, o.normalized_attributes->>'session_id' AS source_session
FROM sample_commit s CROSS JOIN LATERAL jsonb_array_elements_text(s.ids) id
JOIN behavior_observation o ON o.observation_id=id
WHERE s.seq > $1 ORDER BY s.seq
"""
BACKLOG = """
SELECT count(*) AS pending,
       coalesce(extract(epoch FROM clock_timestamp() - min(queued_at)), 0) AS age,
       coalesce(max(attempts),0) AS retries FROM correlation_entry WHERE ready_at IS NOT NULL
"""


def schedule(profile):
    if profile == "smoke":
        return 12, 0, 4
    require(profile == "soak24", "未知负载配置")
    # t=0 起送，t=86400 再送一轮，不能靠末批排空凑足时长。
    return 2881, 30, 120


def check_clock(lag, drift, period):
    require(0 <= lag < period and abs(drift) < period, "持续负载采样中断")


def distribution(values):
    ordered = sorted(values)
    return {
        "n": len(ordered),
        **{
            f"p{p}": round(ordered[math.ceil(len(ordered) * p / 100) - 1], 3) if ordered else None
            for p in (50, 95, 99)
        },
    }


def events(wave, pairs):
    # 同名账号、会话、设备跨两个组织；同一组织内连续追加热点会话。
    now = datetime.now(UTC) - timedelta(seconds=2)
    for i in range(pairs + 1):
        hot = i < pairs
        sid = f"long-{wave // 96}" if hot else f"short-{wave}"
        for org in TENANTS:
            session = dict(
                tenant_id=org,
                device="station",
                account="alice",
                session_id=sid,
                session_instance=sid,
            )
            level = 1 if hot else wave % 4
            key = f"w{wave}-{i}"
            at = now + timedelta(milliseconds=i * 10)
            yield dict(
                kind="login",
                event_id=key + "-l",
                revision=1,
                session=session,
                completed_at=at.isoformat(),
                outcome="success",
                anomalous=True,
                coarse_location="west",
                new_device=True,
            )
            if level >= 2:
                yield dict(
                    kind="read",
                    event_id=key + "-r",
                    revision=1,
                    session=session,
                    completed_at=(at + timedelta(milliseconds=1)).isoformat(),
                    outcome="success",
                    resource_id="payroll",
                    returned_rows=1500,
                    classification="restricted" if level == 3 else "sensitive",
                )
            size = (10, 1000000, 100000000, 100000000)[level]
            destination = "archive" if level < 2 else "offsite"
            transfer = dict(
                session=session, transfer_id=key, destination=destination, sha256="a" * 64
            )
            yield dict(
                **transfer,
                kind="upload",
                event_id=key + "-u",
                revision=1,
                completed_at=(at + timedelta(milliseconds=2)).isoformat(),
                destination_trust="trusted" if level < 2 else "untrusted",
                destination_new=False,
                sent_bytes=size,
                receipt=dict(**transfer, outcome="success", committed_bytes=size),
            )


def consume():
    from app.services.correlation_worker import CorrelationWorker

    worker = CorrelationWorker(os.environ["DATABASE_URL"])
    worker.start()
    worker.thread.join()
    raise RuntimeError("消费线程提前终止")


def launch():
    child = multiprocessing.get_context("spawn").Process(target=consume, daemon=True)
    child.start()
    return child


def terminate(child):
    if child.is_alive():
        child.kill()
    child.join(10)
    require(not child.is_alive(), "消费进程未能回收")
    child.close()


async def clients(folder, local):
    settings = {
        org: dict(
            key_hex=secrets.token_hex(32),
            tenant_id=org,
            devices=["station"],
            products=["account_audit", "business_audit", "upload_audit"],
        )
        for org in TENANTS
    }
    path = folder / "issuers.json"
    path.write_text(json.dumps(settings))
    os.environ["SOC_TRUSTED_AUDIT_FILE"] = str(path)
    result = {}
    for issuer, cfg in settings.items():
        sender = AuditExporter(ExportConfig(issuer=issuer, origin="https://soak.invalid", **cfg))
        await sender._client.aclose()
        sender._client = local
        result[issuer] = sender
    return result


class Measurements:
    def __init__(self):
        self.expect = {}
        self.received = set()
        self.latency = defaultdict(list)
        self.ack = []
        self.head = 0.0
        self.peak = 0
        self.seq = 0
        self.drain = []
        self.failures = {}
        self.lag = 0.0

    async def backlog(self, conn):
        row = await conn.fetchrow(BACKLOG)
        self.head = max(self.head, float(row["age"]))
        self.peak = max(self.peak, row["pending"])
        require(not row["retries"], "出现未预期的关联重试")
        return row["pending"]

    async def collect(self, conn):
        for row in await conn.fetch(SAMPLES, self.seq):
            self.seq = row["seq"]
            key = row["source_object_id"]
            pair = row["org"], row["session_id"]
            require(
                pair == self.expect.get(key) == (row["source_tenant_id"], row["source_session"]),
                "跨域或会话证据错误",
            )
            if key in self.received:
                continue
            require(
                row["ms"] is not None and row["ms"] >= 0 and row["level"] in LEVELS,
                "无效提交时间或风险等级",
            )
            self.received.add(key)
            self.latency[row["level"]].append(float(row["ms"]))
        require(
            len(self.received) == len(self.expect),
            f"未被案件引用 {len(self.expect) - len(self.received)} 条",
        )

    async def verify(self, conn):
        count = len(self.expect)
        for table in ("source_object", "behavior_observation"):
            require(
                await conn.fetchval(f"SELECT count(*) FROM {table}") == count, "来源与投影对账不等"
            )
        for table in ("action", "shadow_retry", "behavior_observation_projection_failure"):
            require(not await conn.fetchval(f"SELECT EXISTS(SELECT FROM {table})"), f"{table} 非空")
        seen = set()
        sessions = set()
        longest = 0
        candidates = {}
        # 每个已签发上传都必须产生一条直接的登录→传输命中。
        # 不能用某个额外规则的重复命中抵消另一笔漏报。
        uploads = set(
            await conn.fetch(
                "SELECT observation_id FROM behavior_observation "
                "WHERE source_product='upload_audit'"
            )
        )
        remaining = {row[0] for row in uploads}
        rows = await conn.fetch(
            "SELECT source_tenant_id,session_id,risk_level,observation_ids,candidate_ids "
            "FROM cross_domain_incident"
        )
        expect_ids = dict(
            await conn.fetch("SELECT observation_id,source_object_id FROM behavior_observation")
        )
        for org, sid, level, ids, refs in rows:
            keys = json.loads(ids)
            references = json.loads(refs)
            longest = max(longest, len(keys))
            require(references and keys and (org, sid) not in sessions, "重复或空案件")
            sessions.add((org, sid))
            if sid.startswith("short-"):
                require(
                    level == LEVELS[int(sid.split("-")[1]) % 4], f"短案件分级错误 {sid} {level}"
                )
            for cid in references:
                require(cid not in candidates, "重复或跨案件候选复用")
                candidates[cid] = org, sid
            for key in keys:
                require(
                    key not in seen and self.expect[expect_ids[key]] == (org, sid),
                    "当前案件证据不一致",
                )
                seen.add(key)
        require(
            seen == set(expect_ids) and sessions == set(self.expect.values()),
            "当前证据或会话未对齐",
        )
        actual = await conn.fetch(
            "SELECT candidate_detection_id,source_tenant_id,group_key->>'session_id',"
            "provenance->'ordered_observation_ids',rule_id FROM candidate_detection"
        )
        require(len(candidates) == len(actual), "候选未对齐")
        for cid, org, sid, ordered, rule in actual:
            chain = json.loads(ordered)
            require(
                candidates.get(cid) == (org, sid)
                and chain
                and all(self.expect[expect_ids[oid]] == (org, sid) for oid in chain),
                "候选与案件证据错配",
            )
            if rule == "account-exfil-v1":
                require(chain[-1] in remaining, "重复直接命中")
                remaining.remove(chain[-1])
        require(not remaining, f"直接传输命中缺口 {len(remaining)}")
        require(all(self.latency[level] for level in LEVELS), "缺少分级观测")
        return dict(
            observations=count,
            cases=len(sessions),
            candidates=len(candidates),
            direct_uploads=len(uploads),
            longest=longest,
            ack_ms=distribution(self.ack),
            publication_ms={key: distribution(values) for key, values in self.latency.items()},
            peak_pending=self.peak,
            max_head_s=round(self.head, 3),
            max_drain_s=round(max(self.drain), 3),
            max_lag_s=round(self.lag, 3),
            recovery_to_empty_s=self.failures,
        )


async def send_wave(senders, rows, stats, conn):
    async def send(item, duplicate=False):
        org = item["session"]["tenant_id"]
        start = time.monotonic()
        ack = await senders[org].send(parse_event(json.dumps(item).encode()))
        elapsed = (time.monotonic() - start) * 1000
        key = ack["source_record_id"]
        require(
            ack["duplicate"] is duplicate and (key in stats.expect) == duplicate, "ACK 去重判定错误"
        )
        if not duplicate:
            stats.ack.append(elapsed)
            stats.expect[key] = org, item["session"]["session_id"]

    for offset in range(0, len(rows), 8):
        await asyncio.gather(*(send(item) for item in rows[offset : offset + 8]))
        await stats.backlog(conn)
    await send(rows[0], True)


async def blocked(conn):
    # 确认消费者持有真实事务，正在等待案件表，避免把空闲重启当作恢复验证。
    for _ in range(200):
        if await conn.fetchval("""
          SELECT EXISTS(SELECT FROM pg_locks WHERE relation='cross_domain_incident'::regclass
                        AND pid<>pg_backend_pid() AND NOT granted)
        """):
            return
        await asyncio.sleep(0.05)
    raise RuntimeError("未观察到在途事务")


async def exercise(profile: str, folder: Path, url: str, restart):
    app = FastAPI()
    app.include_router(service_router, prefix="/api/v1")
    stats = Measurements()
    full = profile == "soak24"
    waves, period, bursts = schedule(profile)
    faults = {waves // 3: "worker", 2 * waves // 3: "postgres"}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), trust_env=False) as local:
        senders = await clients(folder, local)
        conn = await asyncpg.connect(url, command_timeout=30)
        await conn.execute(CAPTURE)
        child = launch()
        try:
            start, wall = time.monotonic(), time.time()
            started_at = datetime.now(UTC).isoformat()
            print("SOC_ENDURANCE_START", profile, started_at, flush=True)
            for wave in range(waves):
                target = start + period * wave
                if full:
                    await asyncio.sleep(max(0, target - time.monotonic()))
                    lag = time.monotonic() - target
                    stats.lag = max(stats.lag, lag)
                    check_clock(lag, time.time() - wall - (time.monotonic() - start), period)
                fault = faults.get(wave)
                burst = wave % bursts == 0 or fault
                rows = list(events(wave, 32 if burst else 1))
                if fault:
                    await conn.execute(
                        "BEGIN; LOCK TABLE cross_domain_incident IN ACCESS EXCLUSIVE MODE"
                    )
                await send_wave(senders, rows, stats, conn)
                end_send = time.monotonic()
                if fault:
                    await blocked(conn)
                    require(await stats.backlog(conn) == len(rows), "故障前队列缺失")
                    fault_at = time.monotonic()
                    if fault == "worker":
                        terminate(child)
                        await conn.execute("ROLLBACK")
                        child = launch()
                    else:
                        before = await conn.fetchval("SELECT pg_postmaster_start_time()")
                        await asyncio.to_thread(restart)
                        await conn.close()
                        conn = await asyncpg.connect(url, command_timeout=30)
                        require(
                            await conn.fetchval("SELECT pg_postmaster_start_time()") > before,
                            "PG 未重启",
                        )
                    first = rows[0]
                    repeat = await senders[first["session"]["tenant_id"]].send(
                        parse_event(json.dumps(first).encode())
                    )
                    require(
                        repeat["duplicate"] and repeat["source_record_id"] in stats.expect,
                        "重启后 ACK 丢失",
                    )
                while await stats.backlog(conn):
                    require(
                        child.is_alive() and time.monotonic() - end_send < 120,
                        "关联消费中断或排空超限",
                    )
                    await asyncio.sleep(0.05)
                require(child.is_alive(), "关联进程提前退出")
                elapsed = time.monotonic()
                stats.drain.append(elapsed - end_send)
                if fault:
                    stats.failures[fault] = round(elapsed - fault_at, 3)
                await stats.collect(conn)
                print(
                    "SOC_ENDURANCE_WAVE",
                    json.dumps(
                        dict(
                            wave=wave + 1,
                            count=len(rows),
                            elapsed_s=round(elapsed - start, 3),
                            drain_s=round(stats.drain[-1], 3),
                            observations=len(stats.received),
                            peak_pending=stats.peak,
                            max_head_s=round(stats.head, 3),
                            fault=fault,
                        )
                    ),
                    flush=True,
                )
            duration = time.monotonic() - start
            require(not full or duration >= 86400, "未满 24 小时")
            # macOS 单调时钟在主机休眠时可停走。短测同样拒绝失真的耗时。
            wall_duration = time.time() - wall
            check_clock(0, wall_duration - duration, period if full else 1)
            require(not full or wall_duration >= 86400, "墙钟未满 24 小时")
            finished = datetime.now(UTC).isoformat()
            totals = await stats.verify(conn)
            target_counts = (29028, 5824, 254) if full else (480, 26, 210)
            require(
                (totals["observations"], totals["cases"], totals["longest"]) == target_counts,
                "负载规模与约定不一致",
            )
            require(
                set(stats.failures) == {"worker", "postgres"} and not await stats.backlog(conn),
                "重启演练或排空未完成",
            )
            return dict(
                profile=profile,
                duration_s=round(duration, 3),
                started_at=started_at,
                finished_at=finished,
                wall_duration_s=round(wall_duration, 3),
                pending=0,
                replay_acks=waves + len(stats.failures),
                waves=waves,
                **totals,
            )
        finally:
            terminate(child)
            await conn.close()
            await get_engine().dispose()
