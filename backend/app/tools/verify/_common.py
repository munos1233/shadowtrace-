"""Verification via probe COMMAND_RECEIPT readback (F3).

OpenHarmony probe actions are verified by the device's COMMAND_RECEIPT
(``readbackVerified``), not by polling ``check_*`` tools. This module exposes that
readback as a structured, side-effect-free query so the agent / UI can confirm
whether a dispatched command actually took effect on the device.
"""

from __future__ import annotations

from typing import Any


def readback_verification(
    *,
    device_id: str | None = None,
    command_id: str | None = None,
    event_id: str | None = None,
) -> dict[str, Any]:
    """Return readback verification for a command / event, or a coverage gap.

    Exactly one of ``command_id`` / ``event_id`` should be supplied. When the
    device session or receipt is absent the result is an explicit
    ``not_verified`` coverage gap (fail-closed), never a fabricated success.
    """
    from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

    manager = get_ohos_probe_session_manager()
    if command_id:
        receipt = manager.get_receipt(command_id)
        receipts = [receipt] if receipt is not None else []
    elif event_id:
        receipts = manager.get_receipts_for_event(event_id)
    else:
        return {
            "verified": False,
            "status": "not_verified",
            "reason": "command_id_or_event_id_required",
            "receipts": [],
        }

    if device_id:
        receipts = [r for r in receipts if r.device_id == device_id]

    if not receipts:
        return {
            "verified": False,
            "status": "not_verified",
            "reason": "no_receipt",
            "device_id": device_id,
            "command_id": command_id,
            "event_id": event_id,
            "receipts": [],
        }

    latest = max(receipts, key=lambda r: r.received_at)
    return {
        "verified": bool(latest.verified and latest.all_succeeded),
        "status": "verified" if latest.verified and latest.all_succeeded else "not_verified",
        "reason": latest.verification_reason or ("ok" if latest.verified else "readback_pending"),
        "device_id": latest.device_id,
        "command_id": latest.command_id,
        "event_id": latest.event_id,
        "all_succeeded": latest.all_succeeded,
        "receipts": [r.to_dict() for r in receipts],
    }