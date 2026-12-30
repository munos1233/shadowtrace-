"""Vendor-neutral adapter ports, close-strategy contracts, and registries.

Core layers (``app.core``, ``app.agents``, ``app.orchestration``, ``app.services``)
must depend only on this module instead of importing vendor-specific packages
such as ``app.adapters.ohos_probe``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Protocol, runtime_checkable

from app.models.enums import (
    DEFAULT_CLOSE_STRATEGY,
    CanonicalEventCategory,
    CloseStrategy,
    EventType,
)


class EndpointCommandValidationError(ValueError):
    """Neutral validation error raised by endpoint command/recovery ports."""


@runtime_checkable
class EndpointTimelineView(Protocol):
    """Read-only endpoint timeline snapshot contract."""

    entries: Sequence[Any]
    limited: bool


@runtime_checkable
class EndpointDispositionPort(Protocol):
    """Neutral port for endpoint disposition lifecycle and approval scoping."""

    def close_strategy(self) -> CloseStrategy: ...

    def supported_source_products(self) -> tuple[str, ...]: ...

    async def publish_outbox_wakeup(
        self,
        redis_client: Any,
        *,
        device_id: str,
        command_id: str,
        outbox_id: str,
    ) -> None: ...

    async def latest_approval(self, session: Any, action: Any) -> Any: ...

    async def reviewed_scope(
        self,
        session: Any,
        device_id: str,
        operation_code: str,
        parameters: dict[str, Any],
        device: Any = None,
    ) -> dict[str, Any]: ...

    def pin_approval(self, record: Any) -> dict[str, Any] | None: ...

    def approval_freeze(
        self,
        *,
        approved_at_ms: int,
        target_state_version: str = "",
        revocation_version: str = "",
        **kwargs: Any,
    ) -> dict[str, Any]: ...

    async def freeze_ioc_baseline(self, session: Any, device_id: str) -> Any: ...

    def dispatch_rejection(self, *args: Any, **kwargs: Any) -> Any: ...

    def review_request(self, result: dict[str, Any]) -> str | None: ...

    async def recovery_current(self, db: Any, device: Any, box: Any, op: str) -> bool: ...

    def get_session_manager(self) -> Any: ...

    def watch_readback_target(self, operation: dict[str, Any]) -> Any: ...


@runtime_checkable
class OperationCatalogPort(Protocol):
    """Neutral port for endpoint operation catalogs, grounding, and validation."""

    def operations(self) -> frozenset[str]: ...

    def allowed_operations(self) -> frozenset[str]: ...

    def host_isolation_operations(self) -> frozenset[str]: ...

    def endpoint_response_operations(self) -> frozenset[str]: ...

    def category_allowed_operations(self) -> Mapping[str, Any]: ...

    def ioc_update_operation(self) -> str: ...

    def kill_generation_fields(self) -> Any: ...

    def event_categories(self) -> Any: ...

    def reversibility_map(self) -> Mapping[str, str]: ...

    def reversibility_labels(self) -> Mapping[str, str]: ...

    def encoded_command_rule(self) -> str: ...

    def capability_manifest(self) -> Any: ...

    def operation_catalog(self, device: Any) -> dict[str, Any]: ...

    def target_capability_denial(
        self,
        catalog: dict[str, Any],
        op_name: str,
        parameters: Any,
    ) -> str | None: ...

    def mapping(self, value: Any) -> dict[str, Any]: ...

    def command_body(
        self,
        op_name: str,
        parameters: dict[str, Any],
        canonical_target: str,
        *,
        generated_version: str | None = None,
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]: ...

    def validate_and_normalize_operation(
        self,
        op_name: str,
        params: dict[str, Any],
    ) -> dict[str, Any]: ...

    def filter_actions_for_category(self, *args: Any, **kwargs: Any) -> Any: ...

    def strip_legacy_enterprise_actions(self, value: Any) -> Any: ...

    def ground_proposal(self, *args: Any, **kwargs: Any) -> Any: ...

    def looks_like_bundle_name(self, value: Any) -> bool: ...

    def action_targets(self, *args: Any, **kwargs: Any) -> Any: ...


@runtime_checkable
class ParameterViewPort(Protocol):
    """Neutral port for parameter-change redaction and read projections."""

    @property
    def parameter_event_name(self) -> str: ...

    @property
    def redacted_title(self) -> str: ...

    @property
    def redacted_description(self) -> str: ...

    def is_parameter(self, value: Any) -> bool: ...

    def parameter_fields(self, value: dict[str, Any]) -> dict[str, Any]: ...

    def safe_fields(self, value: Any) -> Any: ...

    def safe_snapshot(self, value: Any) -> Any: ...

    def safe_context(self, value: Any) -> Any: ...

    def safe_derived(self, value: Any, frozen: Any) -> Any: ...


@runtime_checkable
class RecoveryCommandPort(Protocol):
    """Neutral port for building endpoint recovery / rollback commands."""

    def managed_tool_names(self) -> frozenset[str]: ...

    def is_managed_tool(self, tool_name: str) -> bool: ...

    def build_recovery_operation(
        self,
        tool_name: str,
        parameters: dict[str, Any],
        *,
        previous_ioc_snapshot: dict[str, Any] | None = None,
    ) -> dict[str, Any] | None: ...


@runtime_checkable
class EndpointTelemetryEvidencePort(Protocol):
    """Neutral port for endpoint execution revisions, evidence scope, and timelines."""

    def projection_denial(self, normalized: Any) -> Any: ...

    def current_frame(self, normalized: Any) -> Any: ...

    def withdrawn(self, frame: Any) -> bool: ...

    def logical_id(self, frame: Any) -> Any: ...

    def revision_update(self, stored: Any, incoming: Any) -> Any: ...

    def tmp_root(self) -> str: ...

    def file_scope(self, path: str) -> str: ...

    def writer_candidates(self) -> tuple[str, ...]: ...

    def normalized_boot_id(self, value: Any) -> Any: ...

    def ransomware_path_scope(self, *args: Any, **kwargs: Any) -> Any: ...

    def ransomware_referenced_path(self, anchor: Any, row: Any, asset: Any) -> bool: ...

    def ransomware_window(self, source: Any, ref: Any, boot: Any) -> Any: ...

    async def inspect_ransomware_activity(self, *args: Any, **kwargs: Any) -> Any: ...

    async def read_timeline(self, event_id: str, *, session_factory: Any = None) -> Any: ...


class EventClassificationRegistry:
    """Maps adapter-native event codes to ``(EventType, CanonicalEventCategory)``."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str | None, str], tuple[EventType, CanonicalEventCategory]] = {}

    def register(
        self,
        *,
        source_product: str | None,
        native_code: str,
        event_type: EventType,
        canonical_category: CanonicalEventCategory | None = None,
    ) -> None:
        product_key = source_product.strip().lower() if isinstance(source_product, str) else None
        category = (
            canonical_category if canonical_category is not None else event_type.canonical_category
        )
        self._entries[(product_key, native_code)] = (event_type, category)

    def resolve(
        self,
        native_code: str,
        *,
        source_product: str | None = None,
    ) -> tuple[EventType, CanonicalEventCategory] | None:
        product_key = source_product.strip().lower() if isinstance(source_product, str) else None
        if product_key is not None and (product_key, native_code) in self._entries:
            return self._entries[(product_key, native_code)]
        return self._entries.get((None, native_code))

    def canonical_category_for(self, event_type: EventType | str) -> CanonicalEventCategory:
        if isinstance(event_type, EventType):
            return event_type.canonical_category
        try:
            return EventType(event_type).canonical_category
        except ValueError:
            return CanonicalEventCategory.OTHER

    def known_native_codes(self, source_product: str | None = None) -> frozenset[str]:
        if source_product is None:
            return frozenset(code for _product, code in self._entries)
        product_key = source_product.strip().lower()
        return frozenset(
            code for product, code in self._entries if product == product_key or product is None
        )


class AdapterPortRegistry:
    """Central registry of vendor-neutral endpoint ports and close strategies."""

    def __init__(self) -> None:
        self._endpoint_disposition: EndpointDispositionPort | None = None
        self._operation_catalog: OperationCatalogPort | None = None
        self._parameter_view: ParameterViewPort | None = None
        self._recovery_command: RecoveryCommandPort | None = None
        self._telemetry_evidence: EndpointTelemetryEvidencePort | None = None
        self._close_strategies: dict[str, CloseStrategy] = {}
        self.event_classification = EventClassificationRegistry()

    def register_ports(
        self,
        *,
        endpoint_disposition: EndpointDispositionPort | None = None,
        operation_catalog: OperationCatalogPort | None = None,
        parameter_view: ParameterViewPort | None = None,
        recovery_command: RecoveryCommandPort | None = None,
        telemetry_evidence: EndpointTelemetryEvidencePort | None = None,
    ) -> None:
        if endpoint_disposition is not None:
            self._endpoint_disposition = endpoint_disposition
            strategy = endpoint_disposition.close_strategy()
            for product in endpoint_disposition.supported_source_products():
                self.register_close_strategy(product, strategy)
        if operation_catalog is not None:
            self._operation_catalog = operation_catalog
        if parameter_view is not None:
            self._parameter_view = parameter_view
        if recovery_command is not None:
            self._recovery_command = recovery_command
        if telemetry_evidence is not None:
            self._telemetry_evidence = telemetry_evidence

    def register_close_strategy(self, source_product: str, strategy: CloseStrategy) -> None:
        key = source_product.strip().lower()
        if key:
            self._close_strategies[key] = strategy

    def resolve_close_strategy(self, source_product: str | None) -> CloseStrategy:
        if not source_product or not isinstance(source_product, str):
            return DEFAULT_CLOSE_STRATEGY
        key = source_product.strip().lower()
        if not key:
            return DEFAULT_CLOSE_STRATEGY
        if key not in self._close_strategies and self._endpoint_disposition is None:
            self._ensure_defaults()
        return self._close_strategies.get(key, DEFAULT_CLOSE_STRATEGY)

    def _ensure_defaults(self) -> None:
        # Lazy import avoids circular dependencies and keeps this module vendor-neutral.
        from app.adapters.factory import ensure_default_ports_registered

        ensure_default_ports_registered(self)

    def get_endpoint_disposition(self) -> EndpointDispositionPort:
        if self._endpoint_disposition is None:
            self._ensure_defaults()
        assert self._endpoint_disposition is not None
        return self._endpoint_disposition

    def get_operation_catalog(self) -> OperationCatalogPort:
        if self._operation_catalog is None:
            self._ensure_defaults()
        assert self._operation_catalog is not None
        return self._operation_catalog

    def get_parameter_view(self) -> ParameterViewPort:
        if self._parameter_view is None:
            self._ensure_defaults()
        assert self._parameter_view is not None
        return self._parameter_view

    def get_recovery_command(self) -> RecoveryCommandPort:
        if self._recovery_command is None:
            self._ensure_defaults()
        assert self._recovery_command is not None
        return self._recovery_command

    def get_telemetry_evidence(self) -> EndpointTelemetryEvidencePort:
        if self._telemetry_evidence is None:
            self._ensure_defaults()
        assert self._telemetry_evidence is not None
        return self._telemetry_evidence


_PORT_REGISTRY = AdapterPortRegistry()


def get_adapter_port_registry() -> AdapterPortRegistry:
    return _PORT_REGISTRY


def get_endpoint_disposition_port() -> EndpointDispositionPort:
    return _PORT_REGISTRY.get_endpoint_disposition()


def get_operation_catalog_port() -> OperationCatalogPort:
    return _PORT_REGISTRY.get_operation_catalog()


def get_parameter_view_port() -> ParameterViewPort:
    return _PORT_REGISTRY.get_parameter_view()


def get_recovery_command_port() -> RecoveryCommandPort:
    return _PORT_REGISTRY.get_recovery_command()


def get_telemetry_evidence_port() -> EndpointTelemetryEvidencePort:
    return _PORT_REGISTRY.get_telemetry_evidence()


def get_event_classification_registry() -> EventClassificationRegistry:
    if _PORT_REGISTRY._endpoint_disposition is None:
        _PORT_REGISTRY._ensure_defaults()
    return _PORT_REGISTRY.event_classification


def resolve_close_strategy_for_source(source_product: str | None) -> CloseStrategy:
    return _PORT_REGISTRY.resolve_close_strategy(source_product)


__all__ = [
    "DEFAULT_CLOSE_STRATEGY",
    "AdapterPortRegistry",
    "CloseStrategy",
    "EndpointCommandValidationError",
    "EndpointDispositionPort",
    "EndpointTelemetryEvidencePort",
    "EndpointTimelineView",
    "EventClassificationRegistry",
    "OperationCatalogPort",
    "ParameterViewPort",
    "RecoveryCommandPort",
    "get_adapter_port_registry",
    "get_endpoint_disposition_port",
    "get_event_classification_registry",
    "get_operation_catalog_port",
    "get_parameter_view_port",
    "get_recovery_command_port",
    "get_telemetry_evidence_port",
    "resolve_close_strategy_for_source",
]
