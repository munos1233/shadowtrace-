"""SourceAdapter and DispositionAdapter for OpenHarmony EDR Probe (`ohos_probe` / `ohos_edr_probe`)."""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select

from app.adapters.disposition.base import (
    BaseDispositionAdapter,
    DispositionAdapterCapabilities,
)
from app.adapters.ohos_probe.command import (
    ALL_PROBE_TOOL_NAMES,
    ALLOWED_PROBE_OPERATIONS,
    ENDPOINT_RESPONSE_OPERATIONS,
    HOST_ISOLATION_OPERATIONS,
    IOC_UPDATE_OPERATION,
    ProbeCommandValidationError,
    action_ioc_document,
    validate_and_normalize_ioc_update,
    validate_and_normalize_operation,
)
from app.adapters.ohos_probe.coverage import collector_unavailable
from app.adapters.ohos_probe.operation_catalog import OPERATIONS, operation_catalog
from app.adapters.ohos_probe.server import (
    DeviceSessionRecord,
    OhosProbeSessionManager,
    get_ohos_probe_session_manager,
)
from app.adapters.ohos_probe.translator import build_source_alert
from app.adapters.source.base import BaseSourceAdapter, SourceEvidencePage, SourcePage
from app.db import models as orm
from app.db.session import get_session_factory
from app.models.disposition import (
    DispositionCommand,
    DispositionReceipt,
    SourceObjectLocator,
)
from app.models.enums import (
    CapabilityState,
    ConfirmationEvidence,
    ConnectorCapability,
    ConnectorStatus,
    DispositionIntentKind,
    DispositionPolicy,
    SourceObjectKind,
    WritebackStatus,
)
from app.models.source import SourceAlert, SourceConnector


def _flatten_action_params(parameters: dict[str, Any], canonical_target: str) -> dict[str, Any]:
    nested = parameters.get("parameters")
    flat = dict(nested) if isinstance(nested, dict) else dict(parameters)
    flat.pop("target_type", None)
    flat.pop("target", None)
    flat.pop("human_confirmed_watch_dir", None)
    if "bundleName" not in flat and "appId" not in flat and "appIds" not in flat and ":" in canonical_target:
        from app.adapters.ohos_probe.action_params import looks_like_bundle_name

        _, _, target = canonical_target.partition(":")
        if looks_like_bundle_name(target):
            flat.setdefault("bundleName", target)
    return flat


def _command_body(
    op_name: str,
    parameters: dict[str, Any],
    canonical_target: str,
    *,
    generated_version: str | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    if op_name in {"UNINSTALL_BUNDLE", "GRANT_PERMISSION", "DISCONNECT_WIFI", "DISABLE_BLUETOOTH", "SET_CLIPBOARD_POLICY", "SET_DISALLOWED_RUNNING_BUNDLES", "IOC_BLOCK"}:
        raise ProbeCommandValidationError(f"probe cannot execute {op_name}")
    if op_name in HOST_ISOLATION_OPERATIONS or op_name in ENDPOINT_RESPONSE_OPERATIONS:
        return [validate_and_normalize_operation(op_name, _flatten_action_params(parameters, ""))], None
    flat = _flatten_action_params(parameters, canonical_target)
    from app.adapters.ohos_probe.action_params import USER_SCOPED_PROBE_OPERATIONS

    if op_name in USER_SCOPED_PROBE_OPERATIONS:
        user = flat.get("userId", flat.get("user_id"))
        if type(user) is not int or not 0 <= user < 2**31:
            raise ProbeCommandValidationError(f"{op_name} requires explicit userId")
    if op_name == IOC_UPDATE_OPERATION:
        ioc_update = action_ioc_document(parameters)
        if ioc_update is None:
            target_kind, _, target_val = canonical_target.partition(":")
            target_val = (target_val or canonical_target).strip()
            synthesized: dict[str, Any] = {
                "version": generated_version or f"ioc-{int(datetime.now(UTC).timestamp())}",
                # P0-04：单指标自动入口默认增量 add，保留已确认旧项；
                # 显式 replace 须由调用方自带 op，不得以默认 replace 覆盖旧 IOC。
                "op": "add",
            }
            if target_kind == "ip" and target_val:
                synthesized["ipBlacklist"] = {target_val: "IOC-IP-AUTO"}
            elif target_kind == "domain" and target_val:
                synthesized["domainBlacklist"] = [{"domain": target_val, "ruleId": "IOC-DOM-AUTO"}]
            elif target_kind == "file" and target_val:
                if len(target_val) == 64 and all(c in "0123456789abcdefABCDEF" for c in target_val):
                    synthesized["sha256Blacklist"] = {target_val.lower(): "IOC-SHA256-AUTO"}
                else:
                    synthesized["pathBlacklist"] = [{"path": target_val, "ruleId": "IOC-PATH-AUTO"}]
            else:
                raise ProbeCommandValidationError("UPDATE_IOC_RULES requires an iocUpdate object")
            ioc_update = synthesized
        if generated_version and not str(ioc_update.get("version") or "").strip():
            ioc_update = {**ioc_update, "version": generated_version}
        return [], validate_and_normalize_ioc_update(ioc_update)
    if op_name not in ALLOWED_PROBE_OPERATIONS:
        raise ProbeCommandValidationError(f"unsupported probe operation: {op_name}")
    return [{"op": op_name, "params": flat}], None


def _connector_status(device: DeviceSessionRecord) -> ConnectorStatus:
    if not device.connected:
        return ConnectorStatus.OFFLINE
    if collector_unavailable(device.collection_coverage):
        return ConnectorStatus.DEGRADED
    return ConnectorStatus.ONLINE


def _adapter_health(manager: OhosProbeSessionManager) -> ConnectorStatus:
    status = ConnectorStatus.OFFLINE
    for device in manager.list_sessions():
        if device.connected:
            status = _connector_status(device)
            if status == ConnectorStatus.DEGRADED:
                break
    return status


class OhosProbeSourceAdapter(BaseSourceAdapter):
    """Read-only SourceAdapter exposing connected OpenHarmony probe devices and ingested alerts."""

    name: str = "ohos_edr_probe"
    checkpoint_scope: str = "ohos_edr_probe"

    def __init__(
        self,
        session_manager: OhosProbeSessionManager | None = None,
        *,
        server: Any | None = None,
    ) -> None:
        if session_manager is not None:
            self._sessions = session_manager
        elif server is not None and hasattr(server, "session_manager"):
            self._sessions = server.session_manager
        else:
            self._sessions = get_ohos_probe_session_manager()

    def capabilities(self) -> dict[ConnectorCapability, CapabilityState]:
        return {
            ConnectorCapability.LOG_INGESTION: CapabilityState.SUPPORTED,
            ConnectorCapability.QUERY: CapabilityState.UNSUPPORTED,
            ConnectorCapability.EVENT_DISPOSITION: CapabilityState.UNSUPPORTED,
            ConnectorCapability.ENTITY_RESPONSE: CapabilityState.UNKNOWN,
        }

    async def list_objects(
        self,
        object_types: Sequence[SourceObjectKind | str],
        *,
        connector_id: str | None = None,
        cursor: str | None = None,
        updated_after: datetime | None = None,
        limit: int = 100,
    ) -> SourcePage:
        kinds = [
            k if isinstance(k, SourceObjectKind) else SourceObjectKind(str(k))
            for k in object_types
        ]
        if len(kinds) != 1:
            raise ValueError("list_objects requires exactly one SourceObjectKind")
        kind = kinds[0]
        now = datetime.now(UTC)

        if kind is SourceObjectKind.CONNECTOR:
            connectors = await self.list_connectors()
            return SourcePage(
                items=connectors[:limit],
                object_kind=SourceObjectKind.CONNECTOR,
                connector_id=connector_id,
                has_more=False,
                server_time=now,
                schema_version="1.0",
            )

        if kind is SourceObjectKind.ALERT:
            ingested = self._sessions.get_ingested_events(device_id=connector_id)
            alerts: list[SourceAlert] = []
            for item in ingested:
                if item.event is None or item.source_reference is None:
                    continue
                if updated_after is not None and item.event.occurred_at and item.event.occurred_at < updated_after:
                    continue
                alerts.append(build_source_alert(item))
            return SourcePage(
                items=alerts[:limit],
                object_kind=SourceObjectKind.ALERT,
                connector_id=connector_id,
                has_more=False,
                server_time=now,
                schema_version="1.0",
            )

        return SourcePage(
            items=[],
            object_kind=kind,
            connector_id=connector_id,
            has_more=False,
            server_time=now,
            schema_version="1.0",
        )

    async def list_connectors(self) -> list[SourceConnector]:
        items: list[SourceConnector] = []
        for sess in self._sessions.list_sessions():
            items.append(
                SourceConnector(
                    connector_id=sess.device_id,
                    source_product="ohos_edr_probe",
                    display_name=f"OpenHarmony Probe ({sess.device_id})",
                    device_type="openharmony_standard_l2",
                    status=_connector_status(sess),
                    capabilities={
                        ConnectorCapability.LOG_INGESTION: CapabilityState.SUPPORTED,
                        ConnectorCapability.QUERY: CapabilityState.UNSUPPORTED,
                        ConnectorCapability.EVENT_DISPOSITION: CapabilityState.UNSUPPORTED,
                        ConnectorCapability.ENTITY_RESPONSE: (
                            CapabilityState.SUPPORTED
                            if any(reason is None for reason in operation_catalog(sess)["operations"].values())
                            else CapabilityState.UNKNOWN
                        ),
                    },
                    disposition_policy_default=DispositionPolicy.REQUIRED,
                    last_sync_at=sess.last_seen_at,
                )
            )
        return items

    async def health_check(self) -> ConnectorStatus:
        return _adapter_health(self._sessions)

    async def list_evidence_records(
        self,
        *,
        updated_after: datetime | None = None,
    ) -> SourceEvidencePage | None:
        return None


class OhosProbeDispositionAdapter(BaseDispositionAdapter):
    """DispositionAdapter backed by OpenHarmony EDR Probe NDJSON COMMAND & COMMAND_RECEIPT."""

    name: str = "ohos_edr_probe"
    supported_source_products: tuple[str, ...] = ("ohos_edr_probe", "ohos_probe")

    def __init__(
        self,
        session_manager: OhosProbeSessionManager | None = None,
        *,
        server: Any | None = None,
    ) -> None:
        if session_manager is not None:
            self._sessions = session_manager
        elif server is not None and hasattr(server, "session_manager"):
            self._sessions = server.session_manager
        else:
            self._sessions = get_ohos_probe_session_manager()

    @staticmethod
    def capabilities() -> DispositionAdapterCapabilities:
        ops = dict.fromkeys(OPERATIONS, CapabilityState.UNKNOWN)
        ops["submit_entity_action"] = CapabilityState.SUPPORTED
        ops["record_execution_result"] = CapabilityState.UNSUPPORTED
        ops["record_compensation"] = CapabilityState.UNSUPPORTED
        return DispositionAdapterCapabilities(
            intents={
                DispositionIntentKind.ENTITY_ACTION_SUBMIT: CapabilityState.SUPPORTED,
                DispositionIntentKind.EXECUTION_RESULT_RECORD: CapabilityState.UNSUPPORTED,
                DispositionIntentKind.COMPENSATION_RECORD: CapabilityState.UNSUPPORTED,
                DispositionIntentKind.EVENT_STATUS_UPDATE: CapabilityState.UNSUPPORTED,
            },
            operations=ops,
            supports_idempotency=True,
            supports_status_query=True,
            supports_concurrency_token=False,
            supports_lookup_by_idempotency=True,
            supports_readback_confirmation=False,
            supports_entity_effect_readback=False,
            close_strategy="local_verified_close",
        )

    def supports_outbox_staging(self) -> bool:
        return True

    def validate_command(self, command: DispositionCommand) -> None:
        if command.intent_kind is DispositionIntentKind.EVENT_STATUS_UPDATE:
            raise ValueError("ohos_edr_probe does not support vendor EVENT_STATUS_UPDATE writeback")

    async def submit(self, command: DispositionCommand) -> DispositionReceipt:
        """从持久关联查询状态。设备下发只能由网关领取已审批的 outbox。"""
        self.validate_command(command)
        receipt = await self.lookup_submission(command.idempotency_key, command.source_locator)
        return receipt or self._failed_receipt(
            command, datetime.now(UTC), "probe submission requires an approved disposition outbox"
        )

    def allows_safe_retry(self) -> bool:
        # 传输超时无法证明探针未执行。人工复核结果不能直接把原命令重新入队。
        return False

    def stage_outbox(
        self, outbox: orm.DispositionOutbox, command: DispositionCommand, action_params: dict[str, Any]
    ) -> DispositionReceipt:
        self.validate_command(command)
        now = datetime.now(UTC)
        if command.intent_kind is not DispositionIntentKind.ENTITY_ACTION_SUBMIT:
            return self._failed_receipt(command, now, "only entity actions are sent to the probe")
        params = command.operation_params
        op_name = str(getattr(params, "entity_action_code", "") or "")
        device_id = command.source_locator.connector_id
        canonical_target = str(getattr(params, "canonical_target", "") or "")
        command_id = "cmd-" + hashlib.sha256(outbox.idempotency_key.encode()).hexdigest()[:32]
        try:
            operations, ioc_update = _command_body(
                op_name, action_params, canonical_target, generated_version=command_id,
            )
            if not device_id.strip():
                raise ProbeCommandValidationError("probe device ID is empty")
        except (ProbeCommandValidationError, ValueError) as exc:
            return self._failed_receipt(command, now, str(exc))
        outbox.probe_command_id = command_id
        outbox.probe_device_id = device_id
        outbox.probe_dispatch_state = "queued"
        approval = (outbox.probe_command_body or {}).get("approval")
        outbox.probe_command_body = {"operations": operations, "approval": approval}
        if ioc_update is not None:
            outbox.probe_command_body["iocUpdate"] = ioc_update
        return DispositionReceipt(
            writeback_id=f"wb-{command.disposition_id}",
            sequence=1,
            disposition_id=command.disposition_id,
            action_id=command.action_id,
            source_record_id=command.source_locator.source_object_id,
            status=WritebackStatus.ACCEPTED,
            confirmation_evidence=ConfirmationEvidence.ADAPTER_ACKNOWLEDGED,
            provider_record_id=command_id,
            provider_job_id=command_id,
            provider_code="probe_queued",
            provider_message="已记录下发请求，等待设备网关领取",
            observed_at=now,
            submitted_at=now,
            confirmed_at=None,
            raw_result={"command_id": command_id, "device_id": device_id},
            simulated=False,
        )

    def _failed_receipt(self, command: DispositionCommand, now: datetime, message: str) -> DispositionReceipt:
        return DispositionReceipt(
            writeback_id=f"wb-{command.disposition_id}",
            sequence=1,
            disposition_id=command.disposition_id,
            action_id=command.action_id,
            source_record_id=command.source_locator.source_object_id,
            status=WritebackStatus.FAILED,
            provider_code="failed",
            provider_message=message,
            observed_at=now,
            submitted_at=now,
            raw_result={},
            simulated=False,
        )

    async def confirm_readback(self, command: DispositionCommand) -> DispositionReceipt | None:
        # 已归档的执行证明不等同于发起一次实时复核。
        return None

    async def lookup_submission(
        self,
        idempotency_key: str,
        source_locator: SourceObjectLocator,
    ) -> DispositionReceipt | None:
        return await self._latest_receipt(
            orm.DispositionOutbox.idempotency_key == idempotency_key,
            orm.DispositionOutbox.probe_device_id == source_locator.connector_id,
        )

    async def get_status(self, provider_job_id: str) -> DispositionReceipt | None:
        return await self._latest_receipt(orm.DispositionOutbox.probe_command_id == provider_job_id)

    @staticmethod
    async def _latest_receipt(*filters: Any) -> DispositionReceipt | None:
        async with get_session_factory()() as session:
            row = await session.scalar(
                select(orm.DispositionReceipt)
                .join(orm.DispositionOutbox, orm.DispositionOutbox.writeback_id == orm.DispositionReceipt.writeback_id)
                .where(orm.DispositionOutbox.probe_command_id.is_not(None), *filters)
                .order_by(orm.DispositionReceipt.sequence.desc()).limit(1)
            )
            return DispositionReceipt.model_validate(row, from_attributes=True) if row else None

    async def health_check(self) -> ConnectorStatus:
        return _adapter_health(self._sessions)


__all__ = [
    "ALL_PROBE_TOOL_NAMES",
    "ALLOWED_PROBE_OPERATIONS",
    "IOC_UPDATE_OPERATION",
    "OhosProbeDispositionAdapter",
    "OhosProbeSourceAdapter",
]



def probe_capability_manifest() -> Any:
    """仅声明适配器协议能力，具体目标另按当前设备实证复核。"""
    from app.adapters.ohos_probe.command import CATEGORY_ALLOWED_OPERATIONS
    from app.models.disposition import allowed_entity_target_types
    from app.models.enums import SourceObjectKind
    from app.models.tool_meta import CapabilityBindingEntry, CapabilityManifest, ExecutionChannel

    caps = OhosProbeDispositionAdapter.capabilities()
    submit = DispositionIntentKind.ENTITY_ACTION_SUBMIT
    status = caps.intents[submit]
    # 人工端点操作永不加入模型工具集，未开放的安装及撤权操作也不宣称支持。
    operations = set().union(*CATEGORY_ALLOWED_OPERATIONS.values()) & OPERATIONS
    operations -= {"ADD_APP_INSTALL_CONTROL_RULE", "DELETE_APP_INSTALL_CONTROL_RULE", "REVOKE_PERMISSION"}
    if status != CapabilityState.SUPPORTED:
        operations.clear()
    return CapabilityManifest(
        provider_name="ohos_probe",
        online=True,
        source_read=CapabilityState.SUPPORTED,
        entity_response=status,
        event_disposition=caps.intents[DispositionIntentKind.EVENT_STATUS_UPDATE],
        allowed_intents=[k for k, v in caps.intents.items() if v == CapabilityState.SUPPORTED],
        allowed_operations=sorted(operations),
        allowed_target_types=sorted({t for op in operations for t in allowed_entity_target_types(op)}),
        allowed_source_kinds=[SourceObjectKind.ALERT, SourceObjectKind.INCIDENT],
        supports_status_query=caps.supports_status_query,
        supports_lookup_by_idempotency=caps.supports_lookup_by_idempotency,
        supports_idempotency=caps.supports_idempotency,
        supports_concurrency_control=caps.supports_concurrency_token,
        close_strategy=caps.close_strategy,
        allowed_execution_channels=[ExecutionChannel.DISPOSITION_ADAPTER],
        bindings=[CapabilityBindingEntry(intent_kind=submit, operation_code=op,
                                          state=caps.operations[op]) for op in sorted(operations)],
    )
