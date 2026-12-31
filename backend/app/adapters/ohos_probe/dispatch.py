"""网关领取既有审批 outbox。领取与回执分别独立提交，网络失败不会重置领取。"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import time
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Protocol

from sqlalchemy import func, or_, select, tuple_
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import aliased

from app.adapters.ohos_probe import ioc_state
from app.adapters.ohos_probe.approval_scope import (
    advance_target,
    latest_approval,
    pin,
    target_version,
)
from app.adapters.ohos_probe.command import (
    ProbeCommandValidationError,
    build_command_frame,
    canonical_json,
)
from app.adapters.ohos_probe.command_contract import preflight
from app.adapters.ohos_probe.dispatch_policy import (
    probe_dispatch_rejection,
    requires_device_capability,
)
from app.adapters.ohos_probe.evidence_transfer import EVIDENCE_RETENTION_MS, EvidenceTransferError
from app.adapters.ohos_probe.receipt_consensus import CONFLICT, command_consensus, delivery_variant
from app.adapters.ohos_probe.receipt_correction import (
    invalidate_ioc,
    recheck_work,
    retract_projection,
)
from app.adapters.ohos_probe.receipt_validation import assess_receipt
from app.adapters.ohos_probe.server import CommandReceiptRecord, OhosProbeSessionManager
from app.core.config import get_settings, is_mock_tool_mode
from app.core.errors import ValidationError
from app.core.event_bus import writeback_payload
from app.core.probe_access import probe_access_policy, probe_action_digest, probe_dispatch_allowed
from app.db import models as orm
from app.models.disposition import DispositionCommand, DispositionReceipt
from app.models.enums import (
    ActionStatus,
    ConfirmationEvidence,
    ExecutionJobStatus,
    ExecutionOwner,
    WritebackStatus,
)
from app.services.writeback_side_effect_fence import assert_writeback_side_effects_allowed

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

    from app.services.disposition_sync_service import DispositionSyncService

logger = logging.getLogger(__name__)
_RECORD_ONLY = frozenset(
    {
        "GET_HOST_ISOLATION",
        "COLLECT_EVIDENCE",
        "QUARANTINE_FILE",
        "RESTORE_QUARANTINED_FILE",
        "UPDATE_WATCH_DIRS",
    }
)
_MAX_BATCH = 16
_DB_WRITER_BATCH = 256
_RESULT_STATE = {
    WritebackStatus.CONFIRMED: "readback_verified",
    WritebackStatus.FAILED: "readback_failed",
    WritebackStatus.UNKNOWN: "unknown",
    WritebackStatus.PARTIAL: "partially_verified",
}


async def archive_probe_receipt(
    session: AsyncSession,
    receipt: CommandReceiptRecord,
    delivery_id: str,
) -> bool:
    table = orm.ProbeUplinkReceipt
    statement = (
        insert(table)
        .values(
            device_id=receipt.device_id,
            delivery_id=delivery_id,
            command_id=receipt.command_id,
            receipt=receipt.to_dict(),
            # 事务起点可能早于另一写者。以取得命令锁后的归档时刻排序。
            committed_at=func.clock_timestamp(),
        )
        .on_conflict_do_nothing(index_elements=[table.device_id, table.delivery_id])
        .returning(table.delivery_id)
    )
    return await session.scalar(statement) is not None


class ReceiptCatalog(Protocol):
    def missing_reclaims(self) -> list[tuple[str, str]]: ...
    def register_receipt(self, receipt: dict[str, Any], committed_ms: int) -> None: ...


class ProbeCommandDispatcher:
    def __init__(self, sync: DispositionSyncService):
        self._sync = sync
        self._factory = sync._session_factory
        self._device_cursor = 0
        self._recovery_started = datetime.now(UTC)
        self._recovery_cursor: tuple[datetime, str, str] | None = None
        self._catalog_ready = False
        self._repair_after = 0.0
        self._repair_queue: list[tuple[str, str]] = []

    async def tick(self, manager: OhosProbeSessionManager, timeout_s: float) -> None:
        table = orm.DispositionOutbox
        now = datetime.now(UTC)
        cutoff = now - timedelta(seconds=timeout_s)
        async with self._factory() as session:
            expired = list(
                await session.scalars(
                    select(table.outbox_id)
                    .where(
                        table.probe_dispatch_state == "in_flight",
                        table.probe_claimed_at <= cutoff,
                    )
                    .order_by(table.probe_claimed_at)
                    .limit(_MAX_BATCH)
                )
            )
        for outbox_id in expired:
            try:
                identity = await self._timeout(outbox_id, cutoff)
                if identity:
                    await self._notify(*identity, WritebackStatus.UNKNOWN)
            except Exception:
                logger.exception("探针命令超时更新失败 outbox=%s", outbox_id)

        # 业务到期独立于 TCP 连接和发送开关。只结算尚未领取的记录。
        deadline = table.probe_command_body["approval"]["expiresMs"].as_string()
        async with self._factory() as session:
            overdue = list(
                await session.scalars(
                    select(table.outbox_id)
                    .where(
                        table.probe_dispatch_state == "queued",
                        or_(
                            deadline.is_(None),
                            ~deadline.op("~")("^[0-9]{13}$"),
                            deadline < str(int(now.timestamp() * 1000)),
                        ),
                    )
                    .order_by(table.created_at)
                    .limit(_MAX_BATCH)
                )
            )
        for key in overdue:
            async with self._factory() as session, session.begin():
                row = await self._locked_outbox(session, key)
                if row is None or row.probe_dispatch_state != "queued" or row.probe_claimed_at:
                    continue
                expires = ((row.probe_command_body or {}).get("approval") or {}).get("expiresMs")
                if (
                    type(expires) is int
                    and len(str(expires)) == 13
                    and expires >= int(now.timestamp() * 1000)
                ):
                    continue
                action = await self._sync._lock_action_after_execution_job(session, row.action_id)
                await self._project(
                    session,
                    row,
                    action,
                    WritebackStatus.FAILED,
                    "approval_business_expired"
                    if type(expires) is int
                    else "probe_approval_revoked",
                )
                identity = row.event_id, row.disposition_id, row.writeback_id
            await self._notify(*identity, WritebackStatus.FAILED)

        connected = manager.writable_device_ids()
        if not connected:
            return
        try:
            assert_writeback_side_effects_allowed(execution_owner=ExecutionOwner.XDR_MANAGED)
        except ValidationError:
            return
        start = self._device_cursor % len(connected)
        eligible = (connected[start:] + connected[:start])[:_DB_WRITER_BATCH]
        self._device_cursor = start + _DB_WRITER_BATCH
        active = aliased(table)
        async with self._factory() as session:
            queued = list(
                await session.scalars(
                    select(table.outbox_id)
                    .where(
                        table.probe_dispatch_state == "queued",
                        table.probe_device_id.in_(eligible),
                        ~select(active.outbox_id)
                        .where(
                            active.event_id == table.event_id,
                            active.probe_dispatch_state == "in_flight",
                        )
                        .exists(),
                    )
                    .order_by(table.created_at, table.outbox_id)
                    .limit(_MAX_BATCH)
                )
            )
        for outbox_id in queued:
            try:
                await self._send(outbox_id, manager)
            except Exception:
                logger.exception("探针网关领取失败 outbox=%s", outbox_id)

    async def _locked_outbox(self, session: AsyncSession, key: str) -> orm.DispositionOutbox | None:
        table = orm.DispositionOutbox
        event_id = await session.scalar(select(table.event_id).where(table.outbox_id == key))
        if event_id is None:
            return None
        await session.get(orm.SecurityEvent, event_id, with_for_update=True)
        return await session.get(table, key, with_for_update=True, populate_existing=True)

    async def _send(self, outbox_id: str, manager: OhosProbeSessionManager) -> None:
        from app.services.disposition_sync_service import _action_still_approved_for_delivery

        token = os.environ.get("OHOS_PROBE_TOKEN")
        if not token:
            return
        rejected = False
        async with self._factory() as session, session.begin():
            row = await self._locked_outbox(session, outbox_id)
            if row is None or row.probe_dispatch_state != "queued":
                return
            device_id, command_id, event_id = (
                row.probe_device_id,
                row.probe_command_id,
                row.event_id,
            )
            disposition_id, writeback_id = row.disposition_id, row.writeback_id
            if not device_id or not command_id:
                return
            writer = manager.writable_connection(device_id)
            if writer is None:
                return
            table = orm.DispositionOutbox
            if await session.scalar(
                select(table.outbox_id)
                .where(
                    table.event_id == event_id,
                    table.probe_dispatch_state == "in_flight",
                )
                .limit(1)
            ):
                return
            action = await self._sync._lock_action_after_execution_job(session, row.action_id)
            settings = get_settings()
            strict = bool(
                settings.is_production()
                or not is_mock_tool_mode(settings.tool_mode)
                or probe_access_policy() is not None
                or (action is not None and requires_device_capability(action.tool_name))
            )
            approval = None
            freeze = None
            if action is not None:
                approval = await latest_approval(session, action)
                detail = approval.detail if approval else None
                if isinstance(detail, dict):
                    freeze = detail.get("approval_freeze")
            reason = None
            if (
                action is None
                or not approval
                or not isinstance(freeze, dict)
                or type(freeze.get("business_expires_at_ms")) is not int
                or (row.probe_command_body or {}).get("approval") != pin(approval)
                or not _action_still_approved_for_delivery(action)
                or action.status not in (ActionStatus.APPROVED.value, ActionStatus.EXECUTING.value)
                or action.execution_owner != ExecutionOwner.XDR_MANAGED.value
                or row.superseded_by_disposition_id is not None
                or not await probe_dispatch_allowed(
                    session,
                    event_id,
                    action.action_id,
                    action.plan_revision,
                    device_id,
                    row.command_payload.get("source_locator"),
                    action_digest=probe_action_digest(action) if strict else None,
                    approval_id=approval.approval_id if approval else None,
                )
            ):
                reason = "probe_approval_revoked"
            elif strict:
                event = await session.get(orm.SecurityEvent, event_id)
                auth_info = (approval.detail or {}).get("autonomy") or {}
                if event and auth_info and action.action_category == "rollback":
                    from app.services.probe_compensation import recovery_view

                    event = await recovery_view(session, event, action)
                if event and auth_info.get("fact"):
                    from app.services.probe_autonomy import effective_event

                    event = await effective_event(session, event, auth_info["fact"])
                reason = probe_dispatch_rejection(
                    event, action, row, manager.get_session(device_id)
                )
                if (approval.detail or {}).get("manual_draft") and (
                    not event
                    or event.closed_at
                    or event.current_primary_source_record_id != row.source_record_id
                    or row.source_record_id != (approval.detail or {}).get("source_record_id")
                ):
                    reason = "probe_source_changed"
            # P0-05：批准后排队时效。读取审批冻结的业务到期时间，覆盖完整排队周期。
            from app.adapters.ohos_probe.dispatch_timing import dispatch_timing_rejection

            now_ms = int(datetime.now(UTC).timestamp() * 1000)
            queued_since_ms = (
                int(row.created_at.timestamp() * 1000) if row.created_at is not None else None
            )
            heartbeat_missing_only = reason == "probe_capability_heartbeat_stale"
            timing_reason = dispatch_timing_rejection(
                now_ms=now_ms,
                freeze=freeze if isinstance(freeze, dict) else None,
                heartbeat_missing_only=heartbeat_missing_only,
                queued_since_ms=queued_since_ms,
            )
            if timing_reason is not None:
                reason = timing_reason
            elif heartbeat_missing_only:
                # 仅缺心跳：有限等待，不立即结算失败；保留 queued 等待下次 tick。
                return
            # P0-05：目标状态版本变化（设备重启致 boot_id 变更等）需重新审批，
            # 接线目标变化守卫——冻结版本非空且与当前设备态不一致即终止。
            if reason is None and action is not None:
                from app.adapters.ohos_probe.dispatch_timing import target_state_rejection

                target_reason = target_state_rejection(
                    freeze=freeze if isinstance(freeze, dict) else None,
                    current_target_state_version=await target_version(
                        session,
                        device_id,
                        manager.get_session(device_id),
                        action.tool_name,
                        action.parameters or {},
                    ),
                )
                if target_reason is not None:
                    reason = (
                        "ioc_reapproval_required"
                        if action.tool_name == "UPDATE_IOC_RULES"
                        else target_reason
                    )
            if reason or action is None or approval is None or not isinstance(freeze, dict):
                await self._project(
                    session, row, action, WritebackStatus.FAILED, reason or "probe_approval_revoked"
                )
                rejected = True
            else:
                stored = row.probe_command_body or {}
                ioc = stored.get("iocUpdate")
                previous = None
                try:
                    # 在 IOC 预留、推进目标代次和领取之前校验整单，不拆分冻结动作。
                    contract = preflight(
                        device_id, manager.get_session(device_id), stored.get("operations"), ioc
                    )
                    if ioc is not None:
                        device = manager.get_session(device_id)
                        if device is None:
                            # 连接已退出，保留队列和原审批时限，不基于缺失版本领取命令。
                            return
                        reported = device.ioc_version
                        if (
                            not approval
                            or not isinstance(freeze, dict)
                            or freeze.get("approval_id") != approval.approval_id
                        ):
                            raise ProbeCommandValidationError("ioc_reapproval_required")
                        baseline, ioc, previous = await ioc_state.prepare(
                            session, row, ioc, freeze, reported
                        )
                    body, _ = build_command_frame(
                        command_id=command_id,
                        operations=stored.get("operations"),
                        ioc_update=ioc,
                        token=token,
                        contract=contract,
                    )
                except ProbeCommandValidationError as error:
                    code = (
                        str(error) if str(error).startswith(("ioc_", "probe_", "mixed_command_"))
                        else "probe_command_invalid"
                    )
                    await self._project(session, row, action, WritebackStatus.FAILED, code)
                    rejected = True
                else:
                    body.pop("mac", None)
                    body.pop("timestampMs", None)
                    if ioc is not None:
                        ioc_state.reserve(baseline, row, body, approval.approval_id)
                        body["iocRevision"] = baseline.state["revision"]
                        body["iocApprovalId"] = approval.approval_id
                        body["iocDelta"] = stored["iocUpdate"]
                    if previous:
                        body["previousIocUpdate"] = previous
                    body["approval"] = stored["approval"]
                    epoch = await advance_target(session, device_id, action.tool_name)
                    body["targetEpoch"] = epoch
                    body["claimBootId"] = getattr(manager.get_session(device_id), "boot_id", "")
                    if action.tool_name in ("ISOLATE_HOST", "RELEASE_HOST_ISOLATION"):
                        # 仅作网关复核依据，下面重新组帧时不会下发。
                        body["networkEpoch"] = epoch
                        body["claimBootId"] = getattr(manager.get_session(device_id), "boot_id", "")
                    row.probe_command_body = body
                    row.probe_claimed_at = datetime.now(UTC)
                    row.probe_dispatch_state = "in_flight"
                    if action.status == ActionStatus.APPROVED.value:
                        action.status = ActionStatus.EXECUTING.value
        if rejected:
            await self._notify(event_id, disposition_id, writeback_id, WritebackStatus.FAILED)
            return
        # 领取点是审批发包边界。进程中断或写失败保留该记录，等待迟到回执或超时。
        from app.core.probe_access import policy_version

        # 提交等待期间连接或授权变化时停止写入，已领取命令保留未知语义。
        if (
            not isinstance(freeze, dict)
            or manager.writable_connection(device_id) is not writer
            or policy_version() != freeze["revocation_version"]
            or int(datetime.now(UTC).timestamp() * 1000) > freeze["business_expires_at_ms"]
        ):
            return
        try:
            # 提交过程中同一连接也可能收到新心跳，放行前复验同一策略和能力。
            if contract != preflight(
                device_id, manager.get_session(device_id), body["operations"], body.get("iocUpdate")
            ):
                return
            _, frame = build_command_frame(
                command_id=command_id,
                operations=body["operations"],
                ioc_update=body.get("iocUpdate"),
                token=token,
                contract=contract,
            )
        except ProbeCommandValidationError:
            logger.warning("探针领取后能力变化，保留未决关联 command=%s", command_id)
            return
        try:
            writer.write(frame.encode())
            await asyncio.wait_for(writer.drain(), timeout=2)
        except (ConnectionError, OSError, RuntimeError, TimeoutError):
            logger.warning("探针命令发送结果未知 command=%s", command_id, exc_info=True)

    async def _timeout(self, outbox_id: str, cutoff: datetime) -> tuple[str, str, str] | None:
        async with self._factory() as session, session.begin():
            row = await self._locked_outbox(session, outbox_id)
            if (
                row is None
                or row.probe_dispatch_state != "in_flight"
                or row.probe_claimed_at is None
                or row.probe_claimed_at > cutoff
            ):
                return None
            action = await self._sync._lock_action_after_execution_job(session, row.action_id)
            if "iocUpdate" in (row.probe_command_body or {}):
                await ioc_state.mark_unknown(session, row)
            await self._project(
                session, row, action, WritebackStatus.UNKNOWN, "probe_receipt_timeout"
            )
            return row.event_id, row.disposition_id, row.writeback_id

    async def recover_catalog(self, ledger: ReceiptCatalog) -> None:
        """近期回执只顺序扫描一次。独立轮转旧目录缺档，不受启动时间和游标限制。"""
        if not self._repair_queue and time.monotonic() >= self._repair_after:
            self._repair_queue = list(dict.fromkeys(ledger.missing_reclaims()))
            self._repair_after = time.monotonic() + 60
        for _ in range(min(_MAX_BATCH, len(self._repair_queue))):
            device, command = self._repair_queue.pop()
            await self._recover_collection(ledger, device, command)
        if self._catalog_ready:
            return
        table = orm.ProbeUplinkReceipt
        recent = table.committed_at >= self._recovery_started - timedelta(
            milliseconds=EVIDENCE_RETENTION_MS
        )
        keys = (table.committed_at, table.device_id, table.delivery_id)
        query = select(table).where(
            recent,
            table.committed_at <= self._recovery_started,
            table.receipt["verified"].as_boolean().is_(True),
            table.receipt["orphan"].as_boolean().is_(False),
            table.receipt["results"].contains([{"op": "COLLECT_EVIDENCE"}]),
        )
        if self._recovery_cursor:
            query = query.where(tuple_(*keys) > self._recovery_cursor)
        async with self._factory() as db:
            rows = list(await db.scalars(query.order_by(*keys).limit(_MAX_BATCH)))
        for row in rows:
            await self._recover_collection(ledger, row.device_id, row.command_id)
            self._recovery_cursor = (row.committed_at, row.device_id, row.delivery_id)
        self._catalog_ready = len(rows) < _MAX_BATCH

    async def _recover_collection(
        self, ledger: ReceiptCatalog, device_id: str, command_id: str
    ) -> None:
        try:
            await self.register_collection(ledger, device_id, command_id)
        except EvidenceTransferError as exc:
            if str(exc) not in {"evidence_identity_conflict", "invalid_artifact_metadata"}:
                raise
            logger.warning("旧制品与可信档案不一致，保留待查项", exc_info=True)

    async def register_collection(
        self, ledger: ReceiptCatalog, device_id: str, command_id: str
    ) -> None:
        # 回执先提交。落盘失败不 ACK，原投递键重试也从首次可信记录恢复，禁止延长窗口。
        table = orm.ProbeUplinkReceipt
        async with self._factory() as db:
            record = await db.scalar(
                select(table)
                .where(
                    table.device_id == device_id,
                    table.command_id == command_id,
                    table.receipt["verified"].as_boolean().is_(True),
                    table.receipt["orphan"].as_boolean().is_(False),
                )
                .order_by(table.committed_at, table.delivery_id)
                .limit(1)
            )
            if record:
                group = await command_consensus(db, device_id, command_id)
                if not group or group.conflict:
                    return
                ledger.register_receipt(record.receipt, int(record.committed_at.timestamp() * 1000))

    async def receive(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        command_id, device_id = (
            str(msg.get("commandId") or "").strip(),
            str(msg.get("deviceId") or "").strip(),
        )
        delivery_id = msg.get("deliveryId")
        if not delivery_id:
            unsigned = {key: value for key, value in msg.items() if key not in ("mac", "deviceMac")}
            delivery_id = hashlib.sha256(
                ("legacy-probe-receipt\n" + canonical_json(unsigned)).encode()
            ).hexdigest()
        table = orm.DispositionOutbox
        status: WritebackStatus | None = None
        async with self._factory() as session, session.begin():
            outbox_id = await session.scalar(
                select(table.outbox_id).where(table.probe_command_id == command_id)
            )
            if outbox_id is None:
                return None
            row = await self._locked_outbox(session, outbox_id)
            if row is None or row.probe_device_id != device_id:
                return {"status": "ignored", "reason": "device_mismatch", "command_id": command_id}
            body = row.probe_command_body or {}
            claims_success = msg.get("allSucceeded") is True
            assessment, reason, results = assess_receipt(msg, body, command_id)
            verified = assessment is WritebackStatus.CONFIRMED
            if not row.probe_claimed_at:
                assessment, verified, reason = WritebackStatus.UNKNOWN, False, "command_not_claimed"
            timestamp = msg.get("timestampMs")
            record = CommandReceiptRecord(
                command_id=command_id,
                device_id=device_id,
                event_id=row.event_id,
                # 接收时间由 received_at 单独记录，不能伪造设备执行时钟。
                timestamp_ms=timestamp if type(timestamp) is int and timestamp > 0 else 0,
                all_succeeded=claims_success,
                results=results,
                verified=verified,
                verification_reason=reason,
                execution_status=assessment.value,
            )
            existing = await session.get(orm.ProbeUplinkReceipt, (device_id, delivery_id))
            if existing:
                if existing.command_id != command_id:
                    return {
                        "status": "ignored",
                        "reason": "delivery_identity_mismatch",
                        "command_id": command_id,
                    }
                variant = delivery_variant(existing.receipt, record.to_dict(), delivery_id)
                if not variant or await session.get(
                    orm.ProbeUplinkReceipt, (device_id, variant)
                ) is not None:
                    return {"status": "duplicate", "command_id": command_id}
                delivery_id = variant
            if (
                "iocUpdate" in body
                and row.probe_claimed_at
                and row.probe_dispatch_state in ("in_flight", "unknown")
            ):
                # 先用冻结目标预判，防止冲突终态短暂提升 IOC 基线。
                incoming = orm.ProbeUplinkReceipt(
                    device_id=device_id,
                    command_id=command_id,
                    delivery_id=delivery_id,
                    receipt=record.to_dict(),
                    committed_at=record.received_at,
                )
                preview = await command_consensus(
                    session, device_id, command_id, row.event_id, incoming=incoming
                )
                if not preview.conflict:
                    assessment, reason = await ioc_state.apply_receipt(
                        session, row, assessment, reason, results
                    )
                    verified = assessment is WritebackStatus.CONFIRMED
                    record.verified, record.verification_reason = verified, reason
                    record.execution_status = assessment.value
            if not await archive_probe_receipt(session, record, delivery_id):
                await session.rollback()
                return {"status": "duplicate", "command_id": command_id}
            group = await command_consensus(session, device_id, command_id, row.event_id)
            if group.conflict:
                verified, reason = False, CONFLICT
                if row.probe_claimed_at and await self.correct_conflict(session, row):
                    status = WritebackStatus.UNKNOWN
            elif row.probe_dispatch_state == "in_flight" or (
                row.probe_dispatch_state == "unknown" and assessment is not WritebackStatus.UNKNOWN
            ):
                action = await self._sync._lock_action_after_execution_job(session, row.action_id)
                status = assessment
                await self._project(session, row, action, status, reason, record)
            event_id, disposition_id = row.event_id, row.disposition_id
            writeback_id = row.writeback_id
        if status is not None:
            advance = status is WritebackStatus.CONFIRMED and all(
                step.get("op") not in _RECORD_ONLY for step in results
            )
            await self._notify(event_id, disposition_id, writeback_id, status, advance=advance)
        return {
            # accepted 只表示已归档，可以回入库 ACK。冲突不能变成执行失败。
            "status": "accepted" if reason == CONFLICT else "verified" if verified else "failed",
            "execution_status": "unknown" if reason == CONFLICT else assessment.value,
            "command_id": command_id,
            "event_id": event_id,
            "verified": verified,
            "reason": reason,
            "confirmed_ioc_version": (
                body["iocUpdate"]["version"]
                if status is WritebackStatus.CONFIRMED and "iocUpdate" in body
                else None
            ),
        }

    async def correct_conflict(
        self, session: AsyncSession, row: orm.DispositionOutbox, *, apply: bool = True
    ) -> bool:
        """调用方持有事件、命令行锁。自动裁决可撤信，人工结果只补调查依据。"""
        if row.last_error_code == CONFLICT:
            return False
        table = orm.DispositionReceipt
        previous = await session.scalar(
            select(table)
            .where(table.writeback_id == row.writeback_id)
            .order_by(table.sequence.desc())
            .limit(1)
        )
        if previous and (
            previous.provider_code == CONFLICT
            or previous.confirmation_evidence == ConfirmationEvidence.MANUAL_CONFIRMED.value
            or (not previous.provider_job_id and previous.status in ("confirmed", "failed"))
        ):
            return False
        if not apply:
            return True
        action = await self._sync._lock_action_after_execution_job(session, row.action_id)
        if "iocUpdate" in (row.probe_command_body or {}):
            await invalidate_ioc(session, row)
        await self._project(session, row, action, WritebackStatus.UNKNOWN, CONFLICT)
        return True

    async def _project(
        self,
        session: AsyncSession,
        row: orm.DispositionOutbox,
        action: orm.Action | None,
        status: WritebackStatus,
        reason: str,
        record: CommandReceiptRecord | None = None,
    ) -> None:
        from app.services.disposition_sync_service import _mirror_writeback_status_to_action

        now = datetime.now(UTC)
        receipt = DispositionReceipt(
            writeback_id=row.writeback_id,
            sequence=1,
            disposition_id=row.disposition_id,
            action_id=row.action_id,
            source_record_id=row.source_record_id,
            status=status,
            provider_record_id=row.probe_command_id,
            provider_job_id=row.probe_command_id,
            confirmation_evidence=ConfirmationEvidence.READBACK_VERIFIED
            if record and record.verified
            else None,
            provider_code=reason,
            provider_message=reason,
            observed_at=now,
            submitted_at=row.probe_claimed_at,
            confirmed_at=now if status is WritebackStatus.CONFIRMED else None,
            raw_result={"command_id": row.probe_command_id, "device_id": row.probe_device_id},
        )
        receipt = await self._sync._append_receipt(session, row, receipt=receipt)
        row.probe_dispatch_state = "unknown" if status is WritebackStatus.UNKNOWN else "settled"
        row.latest_writeback_status = status.value
        row.last_error_code = None if status is WritebackStatus.CONFIRMED else reason
        if reason == CONFLICT:
            # 投递已终止，执行结论未知。迟到报文只能增加证据，不能重启发送。
            row.probe_dispatch_state = "settled"
            row.delivery_status = "delivered"
            row.next_retry_at = None
            await retract_projection(session, row, action)
            await recheck_work(session, row, conflict=True, apply=True)
            if action and (action.auto_execute or action.action_category == "rollback"):
                from app.services.autonomy_work import receipt_work

                await receipt_work(session, row, action, None, CONFLICT)
            return
        if action is None or action.status not in (
            ActionStatus.EXECUTING.value,
            ActionStatus.UNKNOWN.value,
        ):
            return
        # 已人工裁决、替代或回滚的动作只追加设备证据，不重写人工状态。
        if action.superseded_by_revision is not None:
            return
        previous_executed_at = action.executed_at
        _mirror_writeback_status_to_action(action, status.value)
        await self._sync._apply_action_terminal_from_receipt(
            session,
            action,
            receipt,
            adapter_label="ohos_edr_probe",
            resolve_unknown=True,
        )
        if status is WritebackStatus.UNKNOWN:
            action.executed_at = previous_executed_at
        action.effect_verification_status = _RESULT_STATE[status]
        body = row.probe_command_body or {}
        if status is WritebackStatus.CONFIRMED and "iocUpdate" in body:
            # 只采信领取时从已确认基线提取的前像，不继承申请参数中的同名字段。
            params = dict(action.parameters or {})
            params.pop("previousIocUpdate", None)
            if body.get("previousIocUpdate"):
                params["previousIocUpdate"] = body["previousIocUpdate"]
            action.parameters = params
        if action.execution_job_id:
            job = await session.get(orm.ActionExecutionJob, action.execution_job_id)
            if job is not None and job.status in (
                ExecutionJobStatus.RUNNING.value,
                ExecutionJobStatus.UNKNOWN.value,
            ):
                await self._sync._persist_execution_job_from_receipt(
                    session,
                    action,
                    receipt,
                    command=DispositionCommand.model_validate(row.command_payload),
                    outbox=row,
                )

        if action.auto_execute or action.action_category == "rollback":
            from app.services.autonomy_work import receipt_work

            await receipt_work(session, row, action, record, reason)

    async def _notify(
        self, event_id: str, disposition_id: str, writeback_id: str, status: WritebackStatus,
        *, advance: bool = False
    ) -> None:
        # 入库事务已经提交。摘要/消息总线异常不阻碍端侧收到 ACK。
        async def publish() -> None:
            await self._sync._sync_writeback_summary(event_id)
            if advance:
                await self._sync._maybe_resume(event_id)
            if self._sync._bus is not None:
                await self._sync._bus.publish_event(
                    event_id,
                    "writeback_updated",
                    writeback_payload(disposition_id, writeback_id, status),
                )

        try:
            await asyncio.wait_for(publish(), timeout=1)
        except Exception:
            logger.warning("探针回执摘要刷新失败 event=%s", event_id, exc_info=True)
