"""预览、决定与领取使用相同目标快照。只在处置路径读取，排除周期采样时间。"""

from __future__ import annotations

import hashlib
import json

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from app.adapters.ohos_probe.operation_catalog import mapping
from app.core.probe_access import policy_version
from app.db import models as orm


def _hash(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def _family(op):
    if op == "UPDATE_WATCH_DIRS":
        return "watch"
    if op in {"ISOLATE_HOST", "RELEASE_HOST_ISOLATION"}:
        return "network"
    if op in {"QUARANTINE_FILE", "RESTORE_QUARANTINED_FILE"}:
        return "staged"
    if op in {"SET_DISABLE_POLICY", "SET_MUTE_POLICY"}:
        return "privacy"
    if "_APP_" in op or op == "REVOKE_PERMISSION":
        return "application"
    return None


async def _epochs(db, did):
    table = orm.ProbeObservation
    kind = "ACTION_EPOCH"
    await db.execute(
        insert(table).values(device_id=did, kind=kind, state={}).on_conflict_do_nothing()
    )
    return await db.get(table, (did, kind), with_for_update=True, populate_existing=True)


async def advance_target(db, did, op):
    # 同设备跨案件串行化。即使动作超时或反向操作把状态改回原样，旧申请也不能复用。
    family = _family(op)
    if family:
        epochs = await _epochs(db, did)
        epochs.state = {**epochs.state, family: epochs.state.get(family, 0) + 1}
        return epochs.state[family]


async def target_version(db, did, device, op, params):
    if not device or device.device_id != did or not device.boot_id:
        return ""
    disposition = mapping(device.disposition_json)
    caps = mapping(disposition.get("operationCapabilities"))
    live = mapping(disposition.get("live"))
    latest = mapping(disposition.get("latestReadbacks"))
    family = _family(op)
    if op == "COLLECT_EVIDENCE" and params.get("kind") == "file":
        family = "staged"
    state = [did, device.boot_id, op, params]
    if family:
        state.append((await _epochs(db, did)).state.get(family, 0))
    if family == "watch":
        roots = live.get("watchedRoots")
        if not isinstance(roots, list) or not all(isinstance(root, str) for root in roots):
            return ""
        state.append(sorted(roots))
    elif family == "network":
        net = mapping(caps.get("network"))
        state += [net.get("state"), mapping(latest.get("network")).get("commandId")]
    elif family == "application":
        controls = live.get("runningControls")
        if not isinstance(controls, list):
            return ""
        state.append(
            [
                item
                for item in controls[:256]
                if isinstance(item, dict) and item.get("userId") == params.get("userId")
            ]
        )
    elif family == "privacy":
        state += [live.get("cameraDisabled"), live.get("microphoneDisabled")]
    elif family == "staged":
        state.append(
            sorted(
                (key, row.get("state"))
                for key, row in mapping(latest.get("staged")).items()
                if isinstance(row, dict) and (
                    row.get("stagingId") == params["stagingId"] if "stagingId" in params
                    else row.get("quarantineId") == params.get("quarantineId")
                )
            )
        )
    elif op == "KILL_NATIVE_PROCESS":
        state.append(device.process_observer_id)
    elif op == "UPDATE_IOC_RULES":
        from app.adapters.ohos_probe.ioc_state import freeze_baseline

        state.append(await freeze_baseline(db, did))
    return _hash(state)


async def reviewed_scope(db, did, op, params, device=None):
    if device is None:
        from app.adapters.ohos_probe.server import get_ohos_probe_session_manager

        device = get_ohos_probe_session_manager().get_session(did)
    return {
        "target_state_version": await target_version(db, did, device, op, params),
        "revocation_version": policy_version(),
    }


async def latest_approval(db, action):
    table = orm.ApprovalRecordORM
    return await db.scalar(
        select(table)
        .where(
            table.action_id == action.action_id,
            table.event_id == action.event_id,
            table.plan_revision == action.plan_revision,
        )
        .order_by(table.approval_cycle.desc())
        .limit(1)
    )


def pin(record):
    if not record or not record.decided_at:
        return {}
    detail = record.detail or {}
    freeze = mapping(detail.get("approval_freeze"))
    return {
        "approvalId": record.approval_id,
        "approvalCycle": record.approval_cycle,
        "expiresMs": freeze.get("business_expires_at_ms"),
        "binding": _hash([record.operator, record.decided_at.isoformat(), detail]),
    }
