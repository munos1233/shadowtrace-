"""审批链路的 IOC 基线。设备行与 outbox、回执共用事务，旧会话文件仅供直连。"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.adapters.ohos_probe.command import (
    IOC_UPDATE_CATEGORY_KEYS,
    ProbeCommandValidationError,
    empty_ioc_category,
    ioc_rollback_document,
    merge_ioc_document,
)
from app.db import models as orm
from app.models.enums import WritebackStatus

IOC_KIND = "IOC_BASELINE"
BUILTIN_VERSION = "builtin-2026.11"


def builtin_categories() -> dict[str, Any]:
    """对应此版本探针 ExportRulesJson 的八个可管理类目，不包含行为链。"""
    return {
        **{key: empty_ioc_category(key) for key in IOC_UPDATE_CATEGORY_KEYS},
        "pathBlacklist": [
            {
                "path": "/data/local/tmp/edr_ioc_test_bin",
                "ruleId": "IOC_PATH_TEST_MALWARE",
                "severity": "CRITICAL",
                "confidence": 90,
            }
        ],
        "cmdlineKeywords": [
            {
                "keyword": "edr_ioc_trigger_flag",
                "ruleId": "IOC_CMD_TEST_TRIGGER",
                "severity": "CRITICAL",
                "confidence": 40,
            }
        ],
    }


def merge_baseline(
    prior: dict[str, Any], delta: dict[str, Any], *, builtin: bool
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    # 只补此次要修改且尚未写过的类目。旧记录无出厂来源证明时不能猜成空集。
    touched = IOC_UPDATE_CATEGORY_KEYS.intersection(delta)
    if delta.get("scope") is not None:
        if not isinstance(delta["scope"], list) or not all(
            isinstance(k, str) for k in delta["scope"]
        ):
            raise ProbeCommandValidationError("ioc_invalid_scope")
        touched = touched.intersection(delta["scope"])
    if not touched:
        raise ProbeCommandValidationError("ioc_empty_scope")
    missing = touched.difference(prior)
    if missing and builtin:
        defaults = builtin_categories()
        prior = {**prior, **{key: defaults[key] for key in missing}}
    if delta.get("op", "replace") != "replace":
        for key in touched:
            if not isinstance(prior.get(key), type(empty_ioc_category(key))):
                raise ProbeCommandValidationError("ioc_baseline_unverified")
            if delta[key] is None:
                raise ProbeCommandValidationError("ioc_increment_requires_value")
    return merge_ioc_document(prior, delta), ioc_rollback_document(prior, delta)


async def locked_state(db: AsyncSession, device: str | None) -> orm.ProbeObservation:
    if not device:
        raise ProbeCommandValidationError("ioc_missing_device")
    table = orm.ProbeObservation
    await db.execute(
        insert(table).values(device_id=device, kind=IOC_KIND, state={}).on_conflict_do_nothing()
    )
    row = await db.get(table, (device, IOC_KIND), with_for_update=True, populate_existing=True)
    if row is None:
        raise RuntimeError("missing locked IOC baseline")
    return row


def anchor(state: dict[str, Any]) -> dict[str, Any]:
    return {
        "revision": state.get("revision", 0),
        "version": (state.get("confirmed") or {}).get("version", ""),
        "pending": state.get("command_id", ""),
        "unknown": state.get("unknown", False),
        "drift": state.get("drift", ""),
    }


async def freeze_baseline(db: AsyncSession, device: str) -> dict[str, Any]:
    return anchor((await locked_state(db, device)).state)


async def observe_version(db: AsyncSession, device: str, version: str) -> None:
    # 心跳只报告偏离，绝不提升为已确认文档。旧读回重现也需要重新核实。
    if not version:
        return
    row = await db.get(orm.ProbeObservation, (device, IOC_KIND))
    if not row:
        return
    row = await locked_state(db, device)
    state = row.state
    known = anchor(state)
    if (
        known["pending"]
        or not known["version"]
        or version == known["version"]
        or version == known["drift"]
    ):
        return
    row.state = {**state, "drift": version[:128], "revision": known["revision"] + 1}


async def prepare(
    db: AsyncSession,
    outbox: orm.DispositionOutbox,
    delta: dict[str, Any],
    freeze: dict[str, Any],
    reported: str,
) -> tuple[orm.ProbeObservation, dict[str, Any], dict[str, Any] | None]:
    device = outbox.probe_device_id
    row = await locked_state(db, device)
    state = row.state
    current = anchor(state)
    full = (
        delta.get("op") == "replace"
        and "scope" not in delta
        and IOC_UPDATE_CATEGORY_KEYS.issubset(delta)
    )
    # 结果未知的命令不能靠重试增量解除。仅允许针对该未决命令重新审批全量替换。
    if (
        not freeze
        or freeze.get("ioc_baseline") != current
        or (current["pending"] and not (current["unknown"] and full))
    ):
        raise ProbeCommandValidationError("ioc_reapproval_required")
    prior = state.get("confirmed", {})
    tenant = outbox.command_payload["source_locator"]["source_tenant_id"]
    if state.get("tenant", tenant) != tenant:
        raise ProbeCommandValidationError("ioc_scope_conflict")
    version = delta["version"]
    table = orm.DispositionOutbox
    # 即使基线回滚过，也不能为另一条命令重复使用曾经投放的版本。
    if not version.isprintable() or len(version) > 128:
        raise ProbeCommandValidationError("ioc_version_invalid")
    if version in (reported, current["version"], BUILTIN_VERSION) or await db.scalar(
        select(table.outbox_id)
        .where(
            table.probe_device_id == device,
            table.probe_claimed_at.is_not(None),
            table.probe_command_body["iocUpdate"]["version"].as_string() == version,
        )
        .limit(1)
    ):
        raise ProbeCommandValidationError("ioc_version_reused")
    if current["drift"] or reported != (current["version"] or BUILTIN_VERSION):
        if not full:
            raise ProbeCommandValidationError("ioc_baseline_unverified")
    merged, previous = merge_baseline(
        prior,
        delta,
        builtin=reported == BUILTIN_VERSION or state.get("builtin_base") == BUILTIN_VERSION,
    )
    if current["pending"] or current["drift"] or reported != current["version"]:
        previous = None
    if previous:
        if not outbox.probe_command_id:
            raise ProbeCommandValidationError("ioc_missing_command")
        previous["version"] = "rollback-" + outbox.probe_command_id
    return row, merged, previous


def reserve(
    row: orm.ProbeObservation, outbox: orm.DispositionOutbox, body: dict[str, Any], approval_id: str
) -> None:
    row.state = {
        **row.state,
        "revision": anchor(row.state)["revision"] + 1,
        "tenant": outbox.command_payload["source_locator"]["source_tenant_id"],
        "command_id": outbox.probe_command_id,
        "approval_id": approval_id,
        "sent": body["iocUpdate"],
        "unknown": False,
    }


async def mark_unknown(db: AsyncSession, outbox: orm.DispositionOutbox) -> None:
    row = await locked_state(db, outbox.probe_device_id)
    if row.state.get("command_id") == outbox.probe_command_id:
        row.state = {**row.state, "unknown": True}


async def apply_receipt(
    db: AsyncSession,
    outbox: orm.DispositionOutbox,
    assessment: WritebackStatus,
    reason: str,
    results: list[dict[str, Any]],
) -> tuple[WritebackStatus, str]:
    row = await locked_state(db, outbox.probe_device_id)
    state = dict(row.state)
    body = outbox.probe_command_body
    if (
        not body
        or state.get("command_id") != outbox.probe_command_id
        or state.get("sent") != body["iocUpdate"]
        or state.get("revision") != body.get("iocRevision")
        or state.get("approval_id") != body.get("iocApprovalId")
    ):
        return WritebackStatus.UNKNOWN, "ioc_claim_mismatch"
    if assessment is WritebackStatus.UNKNOWN:
        state["unknown"] = True
        if reason == "ioc_version_mismatch" and len(results) == 1:
            from app.adapters.ohos_probe.receipt_validation import ioc_readback

            state["drift"] = ioc_readback(results[0])[:128]
        row.state = state
        return assessment, reason
    if assessment is WritebackStatus.CONFIRMED:
        # 首次非全量投放只能从已核对的出厂版本开始。仅在确认事务内记录这一来源。
        if IOC_UPDATE_CATEGORY_KEYS.issubset(state["sent"]):
            state.pop("builtin_base", None)
        elif not state.get("confirmed"):
            state["builtin_base"] = BUILTIN_VERSION
        state["confirmed"] = state["sent"]
        state["confirmed_command_id"] = state["command_id"]
        state.pop("drift", None)
    elif reason != "command_rejected":
        state["drift"] = "update_failed"
    state.pop("unknown", None)
    state.pop("sent")
    state.pop("command_id")
    state["revision"] += 1
    row.state = state
    return assessment, reason
