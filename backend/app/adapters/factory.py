"""统一装配来源与处置。外部扩展、模拟演示和未核准的 HTTP 配置分别判定。"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from app.adapters.bound_disposition import BoundDisposition
from app.adapters.catalog import AdapterView, external_view
from app.adapters.disposition.http_adapter import HttpDispositionAdapter
from app.adapters.extension import ScopedSource, installed
from app.adapters.registry import DispositionAdapterRegistry
from app.adapters.source.base import BaseSourceAdapter
from app.core.config import Settings, is_mock_disposition_mode, is_mock_source_mode
from app.core.errors import ConfigurationError
from app.models.tool_meta import CapabilityManifest

if TYPE_CHECKING:
    from app.adapters.mock_xdr import MockXDRDispositionAdapter

logger = logging.getLogger(__name__)

KIND_MOCK = "mock"
KIND_HTTP = "http"
KIND_DISABLED = "disabled"
KIND_ADAPTER = "adapter"
SUPPORTED_DISPOSITION_KINDS = frozenset({KIND_MOCK, KIND_HTTP, KIND_DISABLED, KIND_ADAPTER})
MOCK_XDR_PROVIDER = "mock_xdr"
HTTP_PROVIDER = "generic_http_disposition"
MOCK_TOOL_PROVIDER = "mock_tool_provider"
_SUPPORTED_SOURCE_MODES = frozenset({MOCK_XDR_PROVIDER, "mock", "adapter"})


def _normalize(value: str) -> str:
    return (value or "").strip().lower()


def disposition_kind(settings: Settings) -> str:
    kind = _normalize(settings.disposition_adapter_kind)
    mode = _normalize(settings.disposition_mode)
    if mode == "live_xdr" and (not kind or kind == KIND_MOCK):
        raise ConfigurationError(
            "DISPOSITION_MODE=live_xdr forbids DISPOSITION_ADAPTER_KIND=mock",
            error_code="configuration_error",
            details={
                "disposition_mode": settings.disposition_mode,
                "disposition_adapter_kind": settings.disposition_adapter_kind,
            },
        )
    return kind or KIND_MOCK


def disposition_provider_name(settings: Settings) -> str:
    """Job provider name for XDR-managed execution. Mock path stays mock_xdr."""
    kind = disposition_kind(settings)
    if kind == KIND_MOCK:
        return MOCK_XDR_PROVIDER
    if kind == KIND_DISABLED:
        return KIND_DISABLED
    if kind == KIND_ADAPTER:
        return installed(settings).scope.source_product
    if kind == KIND_HTTP:
        return HTTP_PROVIDER
    raise ConfigurationError(
        f"unknown DISPOSITION_ADAPTER_KIND={settings.disposition_adapter_kind!r}",
        error_code="configuration_error",
        details={"disposition_adapter_kind": settings.disposition_adapter_kind},
    )


def _reject_unregistered_disposition_mode(settings: Settings) -> None:
    mode = _normalize(settings.disposition_mode)
    if mode == "live":
        raise ConfigurationError(
            "DISPOSITION_MODE=live is unregistered; use live_xdr",
            error_code="configuration_error",
            details={"disposition_mode": settings.disposition_mode},
        )


def _build_mock_disposition(settings: Settings) -> MockXDRDispositionAdapter:
    from app.adapters.mock_xdr import MockXDRDispositionAdapter
    from app.mock_xdr.state import MOCK_XDR_DEFAULT_READ_TOKEN, MOCK_XDR_DEFAULT_WRITE_TOKEN

    base_url = (settings.disposition_base_url or "http://mock-xdr").strip()
    return MockXDRDispositionAdapter(
        base_url=base_url,
        read_token=MOCK_XDR_DEFAULT_READ_TOKEN,
        write_token=MOCK_XDR_DEFAULT_WRITE_TOKEN,
    )


def _build_http_disposition(settings: Settings) -> HttpDispositionAdapter:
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
    from app.core.config import get_settings

    settings = get_settings()
    if disposition_kind(settings) == KIND_ADAPTER:
        return await BoundDisposition(installed(settings), settings).observe_verification(
            tool_name, params
        )
    return None


def build_disposition_adapter_registry(settings: Settings) -> DispositionAdapterRegistry:
    """Register exactly one KIND. Production API and Celery must share this."""
    _reject_unregistered_disposition_mode(settings)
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
    registry = DispositionAdapterRegistry()
    if kind == KIND_DISABLED:
        return registry
    if kind == KIND_ADAPTER:
        plugin = installed(settings)
        scope = plugin.scope
        registry.register(
            scope.source_product,
            BoundDisposition(plugin, settings),
            scope=(scope.source_tenant_id, scope.connector_id),
        )
        return registry
    if kind == KIND_MOCK:
        registry.register(MOCK_XDR_PROVIDER, _build_mock_disposition(settings))
        return registry
    registry.register(HTTP_PROVIDER, _build_http_disposition(settings))
    return registry


def build_source_adapter(settings: Settings) -> BaseSourceAdapter:
    """Build the ingest SourceAdapter for SOURCE_MODE."""
    source_mode = _normalize(settings.source_mode)
    if source_mode == KIND_ADAPTER:
        return ScopedSource(installed(settings))
    if source_mode == "file":
        from app.adapters.file_source import FileSourceAdapter

        return FileSourceAdapter()
    if is_mock_source_mode(source_mode):
        from app.adapters.mock_xdr import MockXDRSourceAdapter
        from app.mock_xdr.state import MOCK_XDR_DEFAULT_READ_TOKEN, MOCK_XDR_DEFAULT_WRITE_TOKEN

        base_url = (settings.disposition_base_url or "http://mock-xdr:8100").strip()
        return MockXDRSourceAdapter(
            base_url=base_url,
            read_token=MOCK_XDR_DEFAULT_READ_TOKEN,
            write_token=MOCK_XDR_DEFAULT_WRITE_TOKEN,
            max_retries=0,
        )
    raise ConfigurationError(
        f"unsupported SOURCE_MODE={settings.source_mode!r}",
        error_code="configuration_error",
        details={"source_mode": settings.source_mode},
    )


def source_mode_is_supported(settings: Settings) -> bool:
    mode = _normalize(settings.source_mode)
    return mode in _SUPPORTED_SOURCE_MODES or is_mock_source_mode(mode)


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


def mock_response_enabled(settings: Settings) -> bool:
    return (
        not settings.is_production()
        and settings.simulation_enabled
        and is_mock_source_mode(settings.source_mode)
        and is_mock_disposition_mode(settings.disposition_mode)
        and disposition_kind(settings) == KIND_MOCK
        and _normalize(settings.tool_mode) == "mock"
        and not settings.block_live_action_execution
    )


def adapter_view(settings: Settings, source_ref: Any = None) -> AdapterView:
    mode = _normalize(settings.source_mode)
    if mode == KIND_ADAPTER:
        return external_view(settings, source_ref)
    provider = disposition_provider_name(settings)
    product = (
        source_ref.get("source_product")
        if isinstance(source_ref, dict)
        else getattr(source_ref, "source_product", None)
    )
    simulated = (
        is_mock_source_mode(mode) and not settings.is_production() and settings.simulation_enabled
    )
    enabled = mock_response_enabled(settings) and (
        source_ref is None or product == MOCK_XDR_PROVIDER
    )
    if enabled:
        from app.agents.response_agent import build_mock_capability_manifest

        manifest = build_mock_capability_manifest()
    else:
        manifest = CapabilityManifest(provider_name=provider)
    read = "UNKNOWN"
    configured = False
    state = "disabled"
    if mode == "trusted_audit":
        import os

        configured = bool(os.getenv("SOC_TRUSTED_AUDIT_FILE", "").strip())
        state = "configured" if configured else "disabled"
        read = "UNKNOWN" if configured else "UNSUPPORTED"
    elif simulated:
        configured = True
        state = "simulated"
        read = "SUPPORTED"
    elif mode == "file":
        configured = True
        state = "configured"
        read = "SUPPORTED"
    kind = disposition_kind(settings)
    write_state = "disabled"
    support = "UNSUPPORTED"
    if enabled:
        write_state = "simulated"
        support = "SUPPORTED"
    elif kind == KIND_HTTP:
        write_state = (
            "configured" if _build_http_disposition(settings).validate_config() else "degraded"
        )
        support = "UNKNOWN"
    return AdapterView(
        provider,
        configured,
        False,
        simulated,
        state,
        write_state,
        _capability_map(
            log_ingestion=read,
            query="SUPPORTED" if simulated else "UNSUPPORTED",
            event_disposition=support,
            entity_response=support,
        ),
        manifest,
    )


def response_manifest(settings: Settings, source_ref: Any = None) -> CapabilityManifest:
    return adapter_view(settings, source_ref).manifest


def supports_response(
    settings: Settings, source_ref: Any, operation_code: str, target_type: str
) -> bool:
    return source_ref is not None and any(
        row["operation_code"] == operation_code and row["target_type"] == target_type
        for row in adapter_view(settings, source_ref).operations()
    )


def adapter_binding(settings: Settings, source_ref: Any) -> str:
    if source_ref is None:
        return ""
    return adapter_view(settings, source_ref).binding(settings, source_ref)


def source_adapter_component(settings: Settings, view: AdapterView | None = None) -> dict[str, Any]:
    view = view or adapter_view(settings)
    return {
        "status": view.source_status,
        "mode": settings.source_mode,
        "capability": {
            **view.capabilities,
            "EVENT_DISPOSITION": "UNSUPPORTED",
            "ENTITY_RESPONSE": "UNSUPPORTED",
        },
    }


def disposition_adapter_component(
    settings: Settings, view: AdapterView | None = None
) -> dict[str, Any]:
    view = view or adapter_view(settings)
    return {
        "status": view.disposition_status,
        "mode": settings.disposition_mode,
        "capability": {**view.capabilities, "LOG_INGESTION": "UNSUPPORTED", "QUERY": "UNSUPPORTED"},
    }


def reserved_reference(settings: Settings, ref: Any) -> bool:
    from app.audit_export.identity import ADAPTER_OBSERVATION

    if ref.connector_id.startswith("ta-") or ref.source_object_type in {
        "trusted-audit-v1",
        ADAPTER_OBSERVATION,
    }:
        return True
    return _normalize(settings.source_mode) == "adapter" and (
        ref.source_product == settings.adapter_name
        or ref.connector_id == settings.adapter_connector
    )
