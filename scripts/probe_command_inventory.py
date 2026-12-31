#!/usr/bin/env python3
"""V3 §4.1 切换前只读清点。先暂停新复合审批，再对同一设备域的库和会话快照执行。

从独立中控根目录运行 backend/.venv/bin/python -B scripts/probe_command_inventory.py
--state /path/to/gateway-state.json。数据库只读取环境中的 DATABASE_URL。
输出逐设备 NDJSON，device_ref 为设备 ID 的 SHA-256 前 16 位。只读快照不能证明
板端没有未交付结果。执行提示只供对账，不代表回执验证通过，绝不据此拆单或重发。
须读到末行 complete=true 才可采用计数。退出码 0 无存量，1 存在待核对项，2 不完整。
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine
from sqlalchemy.pool import NullPool

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.adapters.ohos_probe.command import ProbeCommandValidationError  # noqa: E402
from app.adapters.ohos_probe.command_contract import classify, is_mixed  # noqa: E402

STATE_LIMIT = 32 * 1024 * 1024
KINDS = (
    "pending_approval",
    "frozen",
    "unsent",
    "sent_unknown",
    "execution_reported_no_receipt",
)
Key = tuple[str, str]
Record = Mapping[str, Any]

# 仅投影令牌以外的判定字段；已发送的旧记录即使被取代也须对账。
# 最新审批轮次与 approval_scope.latest_approval 使用同样的三项限制。
QUERY = text("""
WITH active AS (
    SELECT COALESCE(NULLIF(o.probe_device_id, ''),
                    NULLIF(o.command_payload #>> '{source_locator,connector_id}', ''),
                    NULLIF(a.disposition_source_ref ->> 'connector_id', ''),
                    e.creation_source_ref ->> 'connector_id') AS device,
           a.status, o.probe_command_id AS cmd, o.probe_dispatch_state AS dispatch,
           o.outbox_id IS NOT NULL AS staged, o.probe_claimed_at IS NOT NULL AS claimed,
           o.superseded_by_disposition_id IS NOT NULL AS superseded,
           o.probe_command_body AS body,
           COALESCE(ap.frozen, false) AS frozen,
           a.executed_at IS NOT NULL AND a.status IN ('success', 'partial_success') AS executed
    FROM action a JOIN security_event e ON e.event_id = a.event_id
    LEFT JOIN disposition_outbox o
      ON o.action_id = a.action_id AND o.event_id = a.event_id
     AND o.intent_kind = 'entity_action_submit'
    LEFT JOIN LATERAL (
        SELECT r.decided_at IS NOT NULL AND
               jsonb_typeof(r.detail -> 'approval_freeze') = 'object' AS frozen
          FROM approval_record r
         WHERE r.action_id = a.action_id AND r.event_id = a.event_id
           AND r.plan_revision = a.plan_revision
         ORDER BY r.approval_cycle DESC LIMIT 1
    ) ap ON true
    WHERE (o.probe_dispatch_state IN ('queued', 'in_flight', 'unknown')
       OR (o.probe_command_id = ANY(CAST(:ids AS text[])))
       OR (o.probe_dispatch_state IS NULL AND a.status IN
          ('pending','waiting_approval','approved','executing','unknown')
           AND (a.execution_owner IS NULL OR a.execution_owner = 'xdr_managed')
           AND COALESCE(o.command_payload #>> '{source_locator,source_product}',
                        a.disposition_source_ref ->> 'source_product',
                        e.creation_source_ref ->> 'source_product')
               IN ('ohos_edr_probe','ohos_probe')))
)
SELECT device, cmd, status, dispatch, frozen, staged, claimed, superseded, executed,
       CASE WHEN octet_length(body::text) <= 1048576 THEN body END AS body,
       EXISTS (SELECT 1 FROM probe_uplink_receipt p
                WHERE p.device_id = active.device AND p.command_id = active.cmd) AS archived
  FROM active
 ORDER BY device COLLATE "C" NULLS FIRST
""")


@dataclass
class Snapshot:
    pending: dict[Key, Record]
    reported: dict[Key, str]


def load_state(path: Path) -> Snapshot:
    # 不实例化会话管理器，避免运行时锁、文件重写以及令牌加载。
    with path.open("rb") as stream:
        data = stream.read(STATE_LIMIT + 1)
    if len(data) > STATE_LIMIT:
        raise ValueError("state_too_large")
    raw = json.loads(data)
    if not isinstance(raw, dict) or not isinstance(raw.get("in_flight"), list):
        raise ValueError("invalid_state")
    sessions = raw.get("sessions")
    if not isinstance(sessions, list) or len(raw["in_flight"]) > 1024:
        raise ValueError("invalid_state")
    reported: dict[Key, str] = {}
    for session in sessions:
        device = session["device_id"]
        info = session.get("disposition_json") or {}
        cmd = info.get("lastCommandId")
        if isinstance(cmd, str) and cmd and info.get("lastAllSucceeded") is True:
            reported[device, cmd] = session.get("boot_id") or ""

    pending: dict[Key, Record] = {}
    for entry in raw["in_flight"]:
        device, cmd = entry["device_id"], entry["command_id"]
        if not all(isinstance(x, str) and 0 < len(x) <= 256 for x in (device, cmd)):
            raise ValueError("invalid_identity")
        if entry.get("receipt_received") is True or entry.get("verified") is True:
            continue
        if (device, cmd) in pending:
            raise ValueError("duplicate_in_flight")
        pending[device, cmd] = {
            "device": device,
            "cmd": cmd,
            "dispatch": "unknown",
            "body": entry.get("command_payload"),
        }
    return Snapshot(pending, reported)


def category(row: Record, snapshot: Snapshot) -> str | None:
    state = row.get("dispatch")
    if state == "settled":
        return None
    if state in ("in_flight", "unknown") or row.get("claimed") or row.get("status") == "unknown":
        # 领取事务在真实写入前提交，不用 in_flight 推断执行。回执争议仍保持未知。
        key = (row["device"], row.get("cmd"))
        body = row.get("body")
        boot = body.get("claimBootId") if isinstance(body, dict) else None
        hint = key in snapshot.reported and (not boot or snapshot.reported[key] == boot)
        if not row.get("archived") and (hint or row.get("executed")):
            return "execution_reported_no_receipt"
        return "sent_unknown"
    if row.get("superseded"):
        return None
    if state == "queued" or row.get("staged"):
        return "unsent"
    if row.get("frozen") or row.get("status") in ("approved", "executing"):
        return "frozen"
    return "pending_approval"


def envelope(row: Record) -> str:
    body = row.get("body")
    if not isinstance(body, dict) or not ("operations" in body or "iocUpdate" in body):
        return "unclassified" if row.get("cmd") or row.get("dispatch") else "unassembled"
    try:
        steps = classify(body.get("operations", []), body.get("iocUpdate"))
    except ProbeCommandValidationError:
        return "unclassified"
    return "mixed" if is_mixed(steps) else "one_owner"


async def inventory(
    conn: AsyncConnection, snapshot: Snapshot, emit: Callable[[dict[str, Any]], None]
) -> int:
    # 在专用连接的同一只读快照内流式读取，设备数量增长时不保留全量设备字典。
    await conn.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
    pending: dict[str, dict[str, Record]] = {}
    for (did, cid), entry in snapshot.pending.items():
        pending.setdefault(did, {})[cid] = entry
    ids = [cid for _, cid in snapshot.pending]
    totals = dict.fromkeys(KINDS, 0)
    counts: dict[str, int] = {}
    device = ""

    def add(row: Record) -> None:
        kind = category(row, snapshot)
        if kind is not None:
            counts[kind] += 1
            counts[envelope(row)] += 1
            totals[kind] += 1

    def finish(device: str) -> None:
        for entry in pending.pop(device, {}).values():
            add(entry)
        if any(counts.values()):
            emit({"device_ref": hashlib.sha256(device.encode()).hexdigest()[:16], **counts})

    async with conn.stream(QUERY, {"ids": ids}, execution_options={"yield_per": 8}) as result:
        async for item in result.mappings():
            row = dict(item)
            did = row["device"]
            if not isinstance(did, str) or not did:
                raise ValueError("missing_device")
            if device != did:
                if device:
                    finish(device)
                device = did
                counts = dict.fromkeys(
                    (*KINDS, "mixed", "one_owner", "unclassified", "unassembled"), 0
                )
            pending.get(device, {}).pop(row["cmd"], None)
            add(row)
    if device:
        finish(device)
    for device in sorted(pending):
        counts = dict.fromkeys((*KINDS, "mixed", "one_owner", "unclassified", "unassembled"), 0)
        finish(device)
    emit({"complete": True, "counts": totals})
    return int(any(totals.values()))


async def run(path: Path) -> int:
    url = os.environ["DATABASE_URL"]
    if not url.startswith("postgresql+asyncpg://"):
        raise ValueError("postgresql_asyncpg_required")
    snapshot = load_state(path)
    engine = create_async_engine(
        url,
        poolclass=NullPool,
        hide_parameters=True,
        connect_args={"server_settings": {"default_transaction_read_only": "on"}},
    )
    try:
        async with engine.connect() as conn:
            return await inventory(conn, snapshot, lambda item: print(json.dumps(item)))
    finally:
        await engine.dispose()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state", required=True, type=Path)
    try:
        code = asyncio.run(run(parser.parse_args().state))
    except Exception:
        # 不打印 SQL 参数、DSN、快照字段或堆栈。
        print(json.dumps({"complete": False, "error": "inventory_unavailable"}))
        code = 2
    sys.exit(code)
