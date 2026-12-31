"""Phase 2A 存量核对。测试库由 dispatch_db 隔离，脚本查询事务始终只读。"""

import hashlib
import json
import sys
from pathlib import Path

import pytest
from sqlalchemy import text
from test_ohos_probe_dispatch import DEVICE, _approved
from test_ohos_probe_dispatch import dispatch_db as dispatch_db

from app.db import models as orm

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "scripts"))

import probe_command_inventory as inv  # noqa: E402

MIXED = {
    "iocUpdate": {"version": "secret-version"},
    "operations": [{"op": "SET_MUTE_POLICY", "params": {"sensor": "CAMERA", "mute": True}}],
}


def test_owner_and_execution_hints_do_not_prove_delivery():
    assert inv.envelope({"body": MIXED}) == "mixed"
    assert inv.envelope({"body": {"iocUpdate": {}}}) == "one_owner"
    assert inv.envelope({"body": {"operations": [{"op": "BAD_OP"}]}}) == "unclassified"
    assert inv.envelope({"body": {"approval": {}}}) == "unassembled"
    assert inv.envelope({"cmd": "missing"}) == "unclassified"
    snap = inv.Snapshot({}, {("A", "one"): "boot"})
    active = {"device": "A", "cmd": "one", "dispatch": "in_flight"}
    assert inv.category(active, snap) == "execution_reported_no_receipt"
    assert inv.category({**active, "device": "B"}, snap) == "sent_unknown"
    assert inv.category({**active, "archived": True}, snap) == "sent_unknown"
    assert inv.category({**active, "body": {"claimBootId": "old"}}, snap) == "sent_unknown"
    assert inv.category({**active, "dispatch": "queued"}, snap) == "unsent"
    assert inv.category({**active, "dispatch": "settled"}, snap) is None


def test_state_limit_and_duplicate(tmp_path):
    state = tmp_path / "state.json"
    entry = {"device_id": "a", "command_id": "b"}
    state.write_text(json.dumps({"sessions": [], "in_flight": [entry, entry]}))
    with pytest.raises(ValueError, match="duplicate_in_flight"):
        inv.load_state(state)
    with state.open("wb") as fh:
        fh.truncate(inv.STATE_LIMIT + 1)
    with pytest.raises(ValueError, match="state_too_large"):
        inv.load_state(state)


@pytest.mark.asyncio
async def test_inventory_postgres_five_categories_and_direct_dedup(dispatch_db, tmp_path):
    for key in ("pending", "frozen", "queued", "flight", "unknown", "done", "ready"):
        await _approved(dispatch_db, key)
    async with dispatch_db() as session, session.begin():
        for key in ("pending", "frozen"):
            await session.delete(await session.get(orm.DispositionOutbox, key))
            action = await session.get(orm.Action, "action-" + key)
            action.status = "approved" if key == "frozen" else "waiting_approval"
        # 旧轮次已经冻结，新轮次尚未审批。
        session.add(
            orm.ApprovalRecordORM(
                approval_id="next",
                action_id="action-pending",
                event_id="event-pending",
                plan_revision=1,
                approval_cycle=2,
                required_level="l3",
                decision="require_approval",
            )
        )
        for key, state in (
            ("queued", "queued"),
            ("flight", "in_flight"),
            ("unknown", "unknown"),
            ("done", "settled"),
        ):
            row = await session.get(orm.DispositionOutbox, key)
            row.probe_device_id = DEVICE
            row.probe_command_id = "cmd-" + key
            row.probe_dispatch_state = state
            row.probe_command_body = MIXED
    state_file = tmp_path / "session.json"
    state_file.write_text(
        json.dumps(
            {
                "sessions": [
                    {
                        "device_id": DEVICE,
                        "boot_id": "boot",
                        "disposition_json": {
                            "lastCommandId": "cmd-flight",
                            "lastAllSucceeded": True,
                        },
                    }
                ],
                "in_flight": [
                    {
                        "device_id": device,
                        "command_id": cmd,
                        "command_payload": MIXED,
                        "receipt_received": ack,
                        "verification_reason": "timeout",
                    }
                    for device, cmd, ack in (
                        (DEVICE, "cmd-flight", False),
                        (DEVICE, "cmd-done", False),
                        ("other", "cmd-flight", False),
                        ("other", "already-received", True),
                    )
                ],
            }
        )
    )
    before = state_file.read_bytes()
    result = []
    async with dispatch_db() as session:
        conn = await session.connection()
        assert await inv.inventory(conn, inv.load_state(state_file), result.append) == 1
        assert await conn.scalar(text("SHOW transaction_read_only")) == "on"
        assert await conn.scalar(text("SHOW transaction_isolation")) == "repeatable read"
    assert state_file.read_bytes() == before
    assert len(result) == 3
    assert result[-1] == {
        "complete": True,
        "counts": {
            "pending_approval": 1,
            "frozen": 1,
            "unsent": 2,
            "sent_unknown": 2,
            "execution_reported_no_receipt": 1,
        },
    }
    by_device = {item["device_ref"]: item for item in result[:-1]}
    main = by_device[hashlib.sha256(DEVICE.encode()).hexdigest()[:16]]
    assert main["mixed"] == 3 and main["unassembled"] == 3
    public = json.dumps(result)
    for value in (DEVICE, "cmd-flight", "secret-version", "SET_MUTE_POLICY", "CAMERA"):
        assert value not in public
