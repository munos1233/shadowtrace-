"""Wire probe sessions into the existing event store and action tables."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

from app.adapters.ohos_probe.dispatch import ProbeCommandDispatcher, archive_probe_receipt
from app.adapters.ohos_probe.observations import (
    INVENTORY,
    inventory_health,
    network_sync_status,
    persist_observation,
    read_observation,
)
from app.adapters.ohos_probe.server import (
    CommandReceiptRecord,
    InFlightCommandRecord,
    OhosProbeSessionManager,
    OhosProbeTCPServer,
)
from app.adapters.ohos_probe.translator import TranslatedProbeEvent, build_source_alert

logger = logging.getLogger(__name__)
_CLOSED = "closed"
_SUCCESS = "success"
_FAILED = "failed"


def install_probe_hooks(server: OhosProbeTCPServer) -> None:
    """Register ingest and receipt callbacks. Called from application startup."""
    server.session_manager.set_event_ingest_callback(ingest_probe_event, durable=True)
    server.session_manager.set_receipt_processed_callback(apply_probe_receipt)
    server.session_manager.set_durable_receipt_callback(persist_probe_receipt)
    server.session_manager.set_observation_callbacks(
        persist_observation, probe_inventory_sync, network_sync_status
    )
    dispatcher: ProbeCommandDispatcher | None = None

    async def get_dispatcher() -> ProbeCommandDispatcher:
        nonlocal dispatcher
        if dispatcher is None:
            from app.api.v1.deps import get_disposition_sync

            dispatcher = ProbeCommandDispatcher(await get_disposition_sync())
        return dispatcher

    async def receive_approved(msg: dict) -> dict | None:
        handler = await get_dispatcher()
        result = await handler.receive(msg)
        if (result and result.get("status") in {"verified", "duplicate"} and
                any(isinstance(r, dict) and r.get("op") == "COLLECT_EVIDENCE"
                    for r in (msg.get("results") or []))):
            await handler.register_collection(server.session_manager.evidence_ledger,
                                              msg["deviceId"], msg["commandId"])
        return result

    async def dispatch_tick(manager: OhosProbeSessionManager, timeout_s: float) -> None:
        handler = await get_dispatcher()
        try:
            await handler.tick(manager, timeout_s)
        except Exception:
            logger.exception("探针网关 outbox 轮询失败")
        try:
            await handler.recover_catalog(manager.evidence_ledger)
        except Exception:
            logger.exception("探针网关证据目录补登失败")

    async def observe_ioc(device: str, version: str) -> None:
        from app.adapters.ohos_probe.ioc_state import observe_version

        async with (await get_dispatcher())._factory() as db, db.begin():
            await observe_version(db, device, version)

    async def observe_session_event(event_kind: str, device: str, connected: bool) -> None:
        from app.adapters.ohos_probe.gateway_bus import publish_probe_session_event
        from app.api.v1 import deps

        await publish_probe_session_event(
            deps._get_redis(),
            event_kind=event_kind,
            device_id=device,
            connected=connected,
        )

    server.session_manager.on_ioc_version = observe_ioc
    server.session_manager.on_session_event = observe_session_event
    server.session_manager.set_approved_receipt_callback(receive_approved)
    from app.adapters.ohos_probe.signature_merge import sweep_signatures

    server.on_signature_sweep = sweep_signatures
    server.on_dispatch_tick = dispatch_tick


async def probe_inventory_sync(device_id: str, last_scan: str, boot: str = "") -> dict:
    return inventory_health(
        await read_observation(device_id, INVENTORY, attribute="sync"), last_scan, device_boot=boot
    )


async def ingest_probe_event(translated: TranslatedProbeEvent) -> bool:
    """Persist one probe alert through SourceIngester.ingest_source_alert."""
    if not translated.accepted or translated.timeline_only or translated.event is None:
        raise ValueError("probe delivery has no persistable event")
    from app.adapters.ohos_probe.signature_merge import reconcile_signatures
    from app.api.v1.deps import get_event_service
    from app.db.session import get_session_factory
    from app.ingestion.source_ingester import SourceIngester

    if translated.is_signature_sample:
        return await reconcile_signatures(translated, get_session_factory())

    alert = build_source_alert(translated)
    ingester = SourceIngester(
        await get_event_service(),
        get_session_factory(),
        source_mode="ohos_probe",
    )
    result = await ingester.ingest_source_alert(alert, source_type="ohos_probe")
    if not result.accepted or not result.source_record_id:
        raise ValueError(f"probe event not committed: {result.error_code}")
    # 包括原帧补传。若上次在提交来源后中断，重试仍能完成待关联签名。
    await reconcile_signatures(translated, get_session_factory())
    # 增量任务已由投影事务登记。重复帧仍走签名补齐，不在 ACK 链路创建检测任务。
    return not result.idempotent


async def persist_probe_receipt(
    receipt: CommandReceiptRecord, in_flight: InFlightCommandRecord | None, delivery_id: str,
) -> bool | None:
    return await apply_probe_receipt(receipt, in_flight, delivery_id=delivery_id)


async def apply_probe_receipt(
    receipt: CommandReceiptRecord,
    in_flight: InFlightCommandRecord | None,
    *,
    session_factory: Any | None = None,
    delivery_id: str | None = None,
) -> bool | None:
    """归档旧链路回执和动作结果。事件状态由关单入口管理。"""
    if in_flight is None and delivery_id is None:
        return
    if not receipt.device_id or (in_flight is not None and receipt.device_id != in_flight.device_id):
        if delivery_id:
            raise ValueError("receipt has no matching device identity")
        return
    timed_out = receipt.verification_reason == "timeout"
    verified = bool(receipt.verified) and not timed_out
    factory = session_factory
    if factory is None:
        from app.db.session import get_session_factory

        factory = get_session_factory()
    from app.db import models as orm

    async with factory() as session:
        async with session.begin():
            if delivery_id is not None:
                if not await archive_probe_receipt(session, receipt, delivery_id):
                    return False
            if in_flight is None:
                return True
            for action_id in in_flight.action_ids:
                row = await session.get(orm.Action, action_id)
                if row is None:
                    continue
                event = await session.get(orm.SecurityEvent, row.event_id)
                if event is not None and event.status == _CLOSED and not verified:
                    continue
                if row.status == _SUCCESS and not verified:
                    continue
                if not verified:
                    row.status = ("unknown" if timed_out or receipt.execution_status == "unknown" else
                                  "partial_success" if receipt.execution_status == "partial" else _FAILED)
                    row.writeback_status = "partial" if row.status == "partial_success" else row.status
                    row.effect_verification_status = {
                        "unknown": "unknown", "partial_success": "partially_verified",
                        "failed": "readback_failed",
                    }[row.status]
                    row.updated_at = datetime.now(UTC)
                    continue
                row.status = _SUCCESS
                row.writeback_status = "confirmed"
                row.effect_verification_status = "readback_verified"
                row.executed_at = datetime.now(UTC)
                row.updated_at = datetime.now(UTC)
                if "iocUpdate" in in_flight.command_payload:
                    current = dict(row.parameters) if isinstance(row.parameters, dict) else {}
                    current.pop("previousIocUpdate", None)
                    if in_flight.previous_ioc_update:
                        current["previousIocUpdate"] = dict(in_flight.previous_ioc_update)
                    row.parameters = current
    return True

