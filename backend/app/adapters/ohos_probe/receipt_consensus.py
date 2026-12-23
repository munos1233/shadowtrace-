"""命令回执的唯一裁决。输入按持久化时间、投递编号降序排列。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any

from sqlalchemy import select

from app.adapters.ohos_probe.receipt_view import completed_ioc_readback, ioc_target
from app.db.models import ProbeUplinkReceipt as Receipt

CONFLICT = "conflicting_receipts"


@dataclass
class Consensus:
    receipt: dict[str, Any]
    conflict: bool = False
    saw_supplement: bool = False

    def add(self, row: Receipt) -> None:
        saved = self.receipt
        item = row.receipt
        saved["delivery_count"] += 1
        if self.conflict:
            return
        if (
            item.get("device_id", row.device_id) != row.device_id
            or item.get("command_id", row.command_id) != row.command_id
            or saved.get("event_id") != item.get("event_id")
        ):
            self.conflict = True
            return
        if completed_ioc_readback(saved, item):
            self.saw_supplement = True
            reasons = saved.setdefault("prior_unverified_reasons", [])
            if item["verification_reason"] not in reasons:
                reasons.append(item["verification_reason"])
            return
        if self.saw_supplement:
            # 倒序扫描发现更早已有终态，说明中间又出现缺证。重投终态不能抹掉它。
            self.conflict = True
            return
        # 多次未读到版本不代表成功或互斥终态，后续仍可按冻结目标补证。
        pending = ioc_target(saved, confirmed=False)
        if pending and pending == ioc_target(item, confirmed=False):
            return
        if (
            (saved.get("verified") is True) != (item.get("verified") is True)
            or (saved.get("orphan") is True) != (item.get("orphan") is True)
            or saved.get("results") != item.get("results")
            or saved.get("execution_status") != item.get("execution_status")
            or (saved.get("all_succeeded") is True) != (item.get("all_succeeded") is True)
        ):
            self.conflict = True

    @classmethod
    def first(cls, row: Receipt) -> Consensus:
        entry = cls(
            dict(
                row.receipt,
                command_id=row.command_id,
                device_id=row.device_id,
                archived_at=row.committed_at.isoformat(),
                delivery_count=0,
            )
        )
        entry.add(row)
        return entry


def group_receipts(records) -> dict[str, Consensus]:
    groups = {}
    for row in records:
        if row.command_id in groups:
            groups[row.command_id].add(row)
        else:
            groups[row.command_id] = Consensus.first(row)
    return groups


def delivery_variant(existing: dict, incoming: dict, delivery_id: str) -> str | None:
    """设备重用同一个交付号时，也不能丢弃不同执行证据。重送同一变体只存一次。"""

    def content(receipt):
        return json.dumps(
            [receipt.get(k) for k in ("command_id", "event_id", "all_succeeded", "results")],
            sort_keys=True,
            separators=(",", ":"),
        )

    payload = content(incoming)
    if content(existing) == payload:
        return None
    return hashlib.sha256(
        ("probe-variant-v1\n" + delivery_id + "\n" + payload).encode()
    ).hexdigest()


async def command_consensus(
    db, device: str, command: str, event: str | None = None, *, incoming=None
):
    """只读当前命令。历史重算与在线写入共用索引和同一判定，冲突即可提前结束。"""
    stmt = (
        select(Receipt)
        .where(Receipt.device_id == device, Receipt.command_id == command)
        .order_by(Receipt.committed_at.desc(), Receipt.delivery_id.desc())
        .execution_options(yield_per=32)
    )
    rows = await db.stream_scalars(stmt)
    result = Consensus.first(incoming) if incoming is not None else None
    try:
        async for row in rows:
            if result is None:
                result = Consensus.first(row)
            else:
                result.add(row)
            if event is not None and result.receipt.get("event_id") != event:
                result.conflict = True
            if result.conflict:
                break
    finally:
        await rows.close()
    return result
