"""Single assembly point for OpenHarmony EDR Probe Source / Disposition adapters."""

from __future__ import annotations

import logging
from typing import Any

from app.adapters.contracts import AdapterPortRegistry, get_adapter_port_registry
from app.adapters.disposition.base import BaseDispositionAdapter
from app.adapters.ohos_probe import (
    OhosProbeDispositionAdapter,
    OhosProbeSourceAdapter,
    get_probe_server,
)
from app.adapters.ohos_probe.ports import register_ohos_probe_ports
from app.adapters.registry import DispositionAdapterRegistry
from app.adapters.source.base import BaseSourceAdapter
from app.core.config import Settings
from app.core.errors import ConfigurationError

logger = logging.getLogger(__name__)

KIND_OHOS_PROBE = "ohos_probe"
KIND_MOCK = "mock"
KIND_HTTP = "http"
SUPPORTED_DISPOSITION_KINDS = frozenset({KIND_OHOS_PROBE, KIND_MOCK, KIND_HTTP})
OHOS_PROBE_PROVIDER = "ohos_probe"
HTTP_PROVIDER = "generic_http_disposition"
MOCK_TOOL_PROVIDER = "mock_tool_provider"
_SUPPORTED_SOURCE_MODES = frozenset({OHOS_PROBE_PROVIDER, KIND_MOCK})


def _normalize(value: str) -> str:
    return (value or "").strip().lower()


def disposition_kind(settings: Settings) -> str:
    kind = _normalize(settings.disposition_adapter_kind)
    if not kind or kind == KIND_MOCK:
        return KIND_OHOS_PROBE
    return kind


def disposition_provider_name(settings: Settings) -> str:
    """Provider name for OpenHarmony probe disposition execution."""
    kind = disposition_kind(settings)
    if kind in {KIND_OHOS_PROBE, KIND_MOCK}:
        return OHOS_PROBE_PROVIDER
    if kind == KIND_HTTP:
        return HTTP_PROVIDER
    raise ConfigurationError(
        f"unknown DISPOSITION_ADAPTER_KIND={settings.disposition_adapter_kind!r}",
        error_code="configuration_error",
        details={"disposition_adapter_kind": settings.disposition_adapter_kind},
    )


def _build_http_disposition(settings: Settings) -> BaseDispositionAdapter:
    from app.adapters.disposition.http_adapter import HttpDispositionAdapter
    from app.tools.adapters.base import AdapterConfig

    endpoint = (settings.disposition_base_url or "").strip() or "http://127.0.0.1"
    credential_ref = (settings.disposition_credential_ref or "").strip()
    return HttpDispositionAdapter(
        AdapterConfig(
            endpoint=endpoint,
            auth_type="bearer" if credential_ref else "none",
            credential_ref=credential_ref,
            enabled=bool((settings.disposition_base_url or "").strip()),
        ),
        shared_credential_scope_verified=bool(settings.shared_credential_scope_verified),
        allow_side_effects=bool(settings.allow_xdr_writeback),
    )


async def observe_disposition_verification(
    tool_name: str,
    params: dict[str, Any],
) -> dict[str, Any] | None:
    """OpenHarmony probe verifies actions via COMMAND_RECEIPT readbackVerified."""
    return None


def ensure_default_ports_registered(
    registry: AdapterPortRegistry | None = None,
) -> AdapterPortRegistry:
    """Idempotently register default OHOS adapter ports on *registry*."""
    target = registry if registry is not None else get_adapter_port_registry()
    if target._endpoint_disposition is None:
        register_ohos_probe_ports(target)
    return target


def build_disposition_adapter_registry(settings: Settings) -> DispositionAdapterRegistry:
    """Register the OpenHarmony probe DispositionAdapter."""
    kind = disposition_kind(settings)
    if kind not in SUPPORTED_DISPOSITION_KINDS:
        raise ConfigurationError(
            f"unknown DISPOSITION_ADAPTER_KIND={settings.disposition_adapter_kind!r}",
            error_code="configuration_error",
            details={
                "disposition_adapter_kind": settings.disposition_adapter_kind,
                "supported": sorted(SUPPORTED_DISPOSITION_KINDS),
            },
        )
    port_registry = ensure_default_ports_registered()
    registry = DispositionAdapterRegistry()
    if kind == KIND_HTTP:
        http_adapter = _build_http_disposition(settings)
        registry.register(HTTP_PROVIDER, http_adapter)
        for product in http_adapter.supported_source_products:
            port_registry.register_close_strategy(product, http_adapter.close_strategy())
        return registry
    probe_adapter = OhosProbeDispositionAdapter(server=get_probe_server())
    registry.register(OHOS_PROBE_PROVIDER, probe_adapter)
    for product in probe_adapter.supported_source_products:
        port_registry.register_close_strategy(product, probe_adapter.close_strategy())
    return registry


def build_source_adapter(settings: Settings) -> BaseSourceAdapter:
    """Build the OpenHarmony probe SourceAdapter."""
    source_mode = _normalize(settings.source_mode)
    if source_mode and source_mode not in _SUPPORTED_SOURCE_MODES:
        raise ConfigurationError(
            f"unsupported SOURCE_MODE={settings.source_mode!r}",
            error_code="configuration_error",
            details={"source_mode": settings.source_mode},
        )
    ensure_default_ports_registered()
    return OhosProbeSourceAdapter(server=get_probe_server())


def source_mode_is_supported(settings: Settings) -> bool:
    return _normalize(settings.source_mode) in _SUPPORTED_SOURCE_MODES


def _capability_map(
    *,
    log_ingestion: str,
    query: str,
    event_disposition: str,
    entity_response: str,
) -> dict[str, str]:
    return {
        "LOG_INGESTION": log_ingestion,
        "QUERY": query,
        "EVENT_DISPOSITION": event_disposition,
        "ENTITY_RESPONSE": entity_response,
    }


def source_adapter_component(settings: Settings) -> dict[str, Any]:
    """Health component for the OpenHarmony Probe SourceAdapter."""
    mode = settings.source_mode
    if source_mode_is_supported(settings):
        return {
            "status": "ok",
            "mode": mode,
            "capability": _capability_map(
                log_ingestion="SUPPORTED",
                query="SUPPORTED",
                event_disposition="SUPPORTED",
                entity_response="SUPPORTED",
            ),
        }
    return {
        "status": "degraded",
        "mode": mode,
        "capability": _capability_map(
            log_ingestion="UNKNOWN",
            query="UNKNOWN",
            event_disposition="UNSUPPORTED",
            entity_response="UNSUPPORTED",
        ),
    }


def disposition_adapter_component(settings: Settings) -> dict[str, Any]:
    """Health component for the OpenHarmony Probe DispositionAdapter."""
    mode = settings.disposition_mode
    kind = disposition_kind(settings)
    if kind in {KIND_OHOS_PROBE, KIND_MOCK}:
        return {
            "status": "ok",
            "mode": mode,
            "capability": _capability_map(
                log_ingestion="UNSUPPORTED",
                query="UNKNOWN",
                event_disposition="SUPPORTED",
                entity_response="SUPPORTED",
            ),
        }
    return {
        "status": "degraded",
        "mode": mode,
        "capability": _capability_map(
            log_ingestion="UNSUPPORTED",
            query="UNKNOWN",
            event_disposition="UNKNOWN",
            entity_response="UNKNOWN",
        ),
    }


__all__ = [
    "HTTP_PROVIDER",
    "KIND_HTTP",
    "KIND_MOCK",
    "KIND_OHOS_PROBE",
    "MOCK_TOOL_PROVIDER",
    "OHOS_PROBE_PROVIDER",
    "SUPPORTED_DISPOSITION_KINDS",
    "build_disposition_adapter_registry",
    "build_source_adapter",
    "disposition_adapter_component",
    "disposition_kind",
    "disposition_provider_name",
    "ensure_default_ports_registered",
    "observe_disposition_verification",
    "source_adapter_component",
    "source_mode_is_supported",
]
