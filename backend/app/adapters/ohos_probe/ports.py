"""Concrete OpenHarmony EDR Probe implementations of neutral adapter ports.

Every method resolves underlying functions dynamically through module attributes
at call time so existing unit tests using ``monkeypatch.setattr`` on
``app.adapters.ohos_probe.*`` continue to take effect immediately.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, cast

from app.adapters.contracts import (
    AdapterPortRegistry,
    CloseStrategy,
)
from app.models.enums import EventType


class OhosEndpointDispositionPort:
    """``EndpointDispositionPort`` backed by ``app.adapters.ohos_probe``."""

    def close_strategy(self) -> CloseStrategy:
        from app.adapters.ohos_probe import adapter as ohos_adapter

        return ohos_adapter.OhosProbeDispositionAdapter.capabilities().close_strategy

    def supported_source_products(self) -> tuple[str, ...]:
        from app.adapters.ohos_probe import adapter as ohos_adapter

        return ohos_adapter.OhosProbeDispositionAdapter.supported_source_products

    async def publish_outbox_wakeup(
        self,
        redis_client: Any,
        *,
        device_id: str,
        command_id: str,
        outbox_id: str,
    ) -> None:
        from app.adapters.ohos_probe import gateway_bus

        await gateway_bus.publish_probe_outbox_wakeup(
            redis_client,
            device_id=device_id,
            command_id=command_id,
            outbox_id=outbox_id,
        )

    async def latest_approval(self, session: Any, action: Any) -> Any:
        from app.adapters.ohos_probe import approval_scope

        return await cast(Any, approval_scope).latest_approval(session, action)

    async def reviewed_scope(
        self,
        session: Any,
        device_id: str,
        operation_code: str,
        parameters: dict[str, Any],
        device: Any = None,
    ) -> dict[str, Any]:
        from app.adapters.ohos_probe import approval_scope

        mod = cast(Any, approval_scope)
        if device is None:
            result = await mod.reviewed_scope(session, device_id, operation_code, parameters)
        else:
            result = await mod.reviewed_scope(
                session, device_id, operation_code, parameters, device
            )
        return cast(dict[str, Any], dict(result))

    def pin_approval(self, record: Any) -> dict[str, Any] | None:
        from app.adapters.ohos_probe import approval_scope

        return cast(dict[str, Any] | None, cast(Any, approval_scope).pin(record))

    def approval_freeze(
        self,
        *,
        approved_at_ms: int,
        target_state_version: str = "",
        revocation_version: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]:
        from app.adapters.ohos_probe import dispatch_timing

        return dispatch_timing.approval_freeze(
            approved_at_ms=approved_at_ms,
            target_state_version=target_state_version,
            revocation_version=revocation_version,
            **kwargs,
        )

    async def freeze_ioc_baseline(self, session: Any, device_id: str) -> Any:
        from app.adapters.ohos_probe import ioc_state

        return await ioc_state.freeze_baseline(session, device_id)

    def dispatch_rejection(self, *args: Any, **kwargs: Any) -> Any:
        from app.adapters.ohos_probe import dispatch_policy

        return dispatch_policy.probe_dispatch_rejection(*args, **kwargs)

    def review_request(self, result: dict[str, Any]) -> str | None:
        from app.adapters.ohos_probe.agent_review import bounded_request

        return bounded_request(result)

    async def recovery_current(self, db: Any, device: Any, box: Any, op: str) -> bool:
        from app.adapters.ohos_probe import approval_scope, receipt_consensus

        data = box.probe_command_body or {}
        consensus = await cast(Any, receipt_consensus).command_consensus(
            db, box.probe_device_id, box.probe_command_id, box.event_id
        )
        family = cast(Any, approval_scope)._family(op)
        if (
            not family
            or not consensus
            or consensus.conflict
            or not consensus.receipt.get("verified")
        ):
            return False
        epochs = await cast(Any, approval_scope)._epochs(db, device.device_id)
        return bool(
            data.get("claimBootId") == device.boot_id
            and data.get("targetEpoch") is not None
            and data["targetEpoch"] == epochs.state.get(family)
        )

    def get_session_manager(self) -> Any:
        from app.adapters.ohos_probe import server

        return server.get_ohos_probe_session_manager()

    def watch_readback_target(self, operation: dict[str, Any]) -> Any:
        from app.adapters.ohos_probe import watch_readback

        return watch_readback.target(operation)


class OhosOperationCatalogPort:
    """``OperationCatalogPort`` backed by ``app.adapters.ohos_probe``."""

    def operations(self) -> frozenset[str]:
        from app.adapters.ohos_probe import operation_catalog as oc

        return oc.OPERATIONS

    def allowed_operations(self) -> frozenset[str]:
        from app.adapters.ohos_probe import command

        return command.ALLOWED_PROBE_OPERATIONS

    def host_isolation_operations(self) -> frozenset[str]:
        from app.adapters.ohos_probe import command

        return command.HOST_ISOLATION_OPERATIONS

    def endpoint_response_operations(self) -> frozenset[str]:
        from app.adapters.ohos_probe import command

        return command.ENDPOINT_RESPONSE_OPERATIONS

    def category_allowed_operations(self) -> Mapping[str, Any]:
        from app.adapters.ohos_probe import command

        return command.CATEGORY_ALLOWED_OPERATIONS

    def ioc_update_operation(self) -> str:
        from app.adapters.ohos_probe import command

        return command.IOC_UPDATE_OPERATION

    def kill_generation_fields(self) -> Any:
        from app.adapters.ohos_probe import command

        return command.KILL_GENERATION_FIELDS

    def event_categories(self) -> Any:
        from app.adapters.ohos_probe import translator

        return translator.PROBE_CATEGORIES

    def reversibility_map(self) -> Mapping[str, str]:
        from app.adapters.ohos_probe import operation_catalog as oc

        return oc.REVERSIBILITY

    def reversibility_labels(self) -> Mapping[str, str]:
        from app.adapters.ohos_probe import operation_catalog as oc

        return {
            "APPROVAL_RESTORE": oc.APPROVAL_RESTORE,
            "AUTO_ROLLBACK": oc.AUTO_ROLLBACK,
            "IRREVERSIBLE": oc.IRREVERSIBLE,
            "READONLY": oc.READONLY,
        }

    def encoded_command_rule(self) -> str:
        from app.adapters.ohos_probe import command_display

        return command_display.RULE

    def capability_manifest(self) -> Any:
        from app.adapters.ohos_probe import adapter as ohos_adapter

        return ohos_adapter.probe_capability_manifest()

    def operation_catalog(self, device: Any) -> dict[str, Any]:
        from app.adapters.ohos_probe import operation_catalog as oc

        return oc.operation_catalog(device)

    def target_capability_denial(
        self,
        catalog: dict[str, Any],
        op_name: str,
        parameters: Any,
    ) -> str | None:
        from app.adapters.ohos_probe import operation_catalog as oc

        return oc.target_capability_denial(catalog, op_name, parameters)

    def mapping(self, value: Any) -> dict[str, Any]:
        from app.adapters.ohos_probe import operation_catalog as oc

        return oc.mapping(value)

    def command_body(
        self,
        op_name: str,
        parameters: dict[str, Any],
        canonical_target: str,
        *,
        generated_version: str | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        from app.adapters.ohos_probe import adapter as ohos_adapter

        return ohos_adapter._command_body(
            op_name,
            parameters,
            canonical_target,
            generated_version=generated_version,
        )

    def validate_and_normalize_operation(
        self,
        op_name: str,
        params: dict[str, Any],
    ) -> dict[str, Any]:
        from app.adapters.ohos_probe import command

        return command.validate_and_normalize_operation(op_name, params)

    def filter_actions_for_category(self, *args: Any, **kwargs: Any) -> Any:
        from app.adapters.ohos_probe import command

        return command.filter_actions_for_category(*args, **kwargs)

    def strip_legacy_enterprise_actions(self, value: Any) -> Any:
        from app.adapters.ohos_probe import command

        return command.strip_legacy_enterprise_actions(value)

    def ground_proposal(self, *args: Any, **kwargs: Any) -> Any:
        from app.adapters.ohos_probe import action_params

        return action_params.ground_probe_proposal(*args, **kwargs)

    def looks_like_bundle_name(self, value: Any) -> bool:
        from app.adapters.ohos_probe import action_params

        return action_params.looks_like_bundle_name(value)

    def action_targets(self, *args: Any, **kwargs: Any) -> Any:
        from app.adapters.ohos_probe import action_params

        return action_params.probe_action_targets(*args, **kwargs)


class OhosParameterViewPort:
    """``ParameterViewPort`` delegating dynamically to ``app.services.parameter_view``."""

    @property
    def parameter_event_name(self) -> str:
        from app.services import parameter_view

        return parameter_view.PARAMETER

    @property
    def redacted_title(self) -> str:
        from app.services import parameter_view

        return parameter_view.TITLE

    @property
    def redacted_description(self) -> str:
        from app.services import parameter_view

        return parameter_view.DESCRIPTION

    def is_parameter(self, value: Any) -> bool:
        from app.services import parameter_view

        return bool(cast(Any, parameter_view).is_parameter(value))

    def parameter_fields(self, value: dict[str, Any]) -> dict[str, Any]:
        from app.services import parameter_view

        return parameter_view.parameter_fields(value)

    def safe_fields(self, value: Any) -> Any:
        from app.services import parameter_view

        return cast(Any, parameter_view).safe_fields(value)

    def safe_snapshot(self, value: Any) -> Any:
        from app.services import parameter_view

        return cast(Any, parameter_view).safe_snapshot(value)

    def safe_context(self, value: Any) -> Any:
        from app.services import parameter_view

        return cast(Any, parameter_view).safe_context(value)

    def safe_derived(self, value: Any, frozen: Any) -> Any:
        from app.services import parameter_view

        return cast(Any, parameter_view).safe_derived(value, frozen)


class OhosRecoveryCommandPort:
    """``RecoveryCommandPort`` backed by ``app.adapters.ohos_probe.command``."""

    def managed_tool_names(self) -> frozenset[str]:
        from app.adapters.ohos_probe import command

        return command.ALL_PROBE_TOOL_NAMES

    def is_managed_tool(self, tool_name: str) -> bool:
        return tool_name in self.managed_tool_names()

    def build_recovery_operation(
        self,
        tool_name: str,
        parameters: dict[str, Any],
        *,
        previous_ioc_snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None:
        from app.adapters.ohos_probe import command

        return command.build_recovery_operation(
            tool_name,
            parameters,
            previous_ioc_snapshot=previous_ioc_snapshot,
        )


class OhosTelemetryEvidencePort:
    """``EndpointTelemetryEvidencePort`` backed by ``app.adapters.ohos_probe``."""

    def projection_denial(self, normalized: Any) -> Any:
        from app.adapters.ohos_probe import execution_evidence

        return execution_evidence.projection_denial(normalized)

    def current_frame(self, normalized: Any) -> Any:
        from app.adapters.ohos_probe import exec_revision

        return cast(Any, exec_revision).current_frame(normalized)

    def withdrawn(self, frame: Any) -> bool:
        from app.adapters.ohos_probe import exec_revision

        return bool(cast(Any, exec_revision).withdrawn(frame))

    def logical_id(self, frame: Any) -> Any:
        from app.adapters.ohos_probe import exec_revision

        return cast(Any, exec_revision).logical_id(frame)

    def revision_update(self, stored: Any, incoming: Any) -> Any:
        from app.adapters.ohos_probe import exec_revision

        return cast(Any, exec_revision).revision_update(stored, incoming)

    def tmp_root(self) -> str:
        from app.adapters.ohos_probe import file_scope as fs

        return fs.TMP_ROOT

    def file_scope(self, path: str) -> str:
        from app.adapters.ohos_probe import file_scope as fs

        return fs.file_scope(path)

    def writer_candidates(self) -> tuple[str, ...]:
        from app.adapters.ohos_probe import file_writer

        return file_writer.CANDIDATES

    def normalized_boot_id(self, value: Any) -> Any:
        from app.adapters.ohos_probe import translator

        return translator.normalized_boot_id(value)

    def ransomware_path_scope(self, *args: Any, **kwargs: Any) -> Any:
        from app.adapters.ohos_probe import ransomware

        return cast(Any, ransomware)._scope(*args, **kwargs)

    def ransomware_referenced_path(self, anchor: Any, row: Any, asset: Any) -> bool:
        from app.adapters.ohos_probe import ransomware

        return bool(ransomware.referenced_path(anchor, row, asset))

    def ransomware_window(self, source: Any, ref: Any, boot: Any) -> Any:
        from app.adapters.ohos_probe import ransomware

        return cast(Any, ransomware)._window(source, ref, boot)

    async def inspect_ransomware_activity(self, *args: Any, **kwargs: Any) -> Any:
        from app.adapters.ohos_probe import ransomware

        return await cast(Any, ransomware).inspect_activity(*args, **kwargs)

    async def read_timeline(self, event_id: str, *, session_factory: Any = None) -> Any:
        from app.adapters.ohos_probe import timeline

        if session_factory is None:
            return await timeline.read_probe_timeline(event_id)
        return await timeline.read_probe_timeline(event_id, session_factory=session_factory)


def register_ohos_probe_ports(registry: AdapterPortRegistry) -> None:
    """Register all OpenHarmony EDR probe ports and event classifications."""
    disposition_port = OhosEndpointDispositionPort()
    registry.register_ports(
        endpoint_disposition=disposition_port,
        operation_catalog=OhosOperationCatalogPort(),
        parameter_view=OhosParameterViewPort(),
        recovery_command=OhosRecoveryCommandPort(),
        telemetry_evidence=OhosTelemetryEvidencePort(),
    )
    for product in disposition_port.supported_source_products():
        for event_type in EventType:
            registry.event_classification.register(
                source_product=product,
                native_code=event_type.value,
                event_type=event_type,
                canonical_category=event_type.canonical_category,
            )


__all__ = [
    "OhosEndpointDispositionPort",
    "OhosOperationCatalogPort",
    "OhosParameterViewPort",
    "OhosRecoveryCommandPort",
    "OhosTelemetryEvidencePort",
    "register_ohos_probe_ports",
]
