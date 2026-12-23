"""Single assembly point for Source / Disposition adapters.

KIND=mock stays Canonical Mock. HTTP disposition remains available.
Agents must not import this module for vendor paths.
"""

from __future__ import annotations

import logging
from typing import Any

from app.adapters.disposition.base import BaseDispositionAdapter
from app.adapters.mock_xdr import MockXDRDispositionAdapter, MockXDRSourceAdapter
from app.adapters.registry import DispositionAdapterRegistry
from app.adapters.source.base import BaseSourceAdapter
from app.core.config import Settings, is_mock_disposition_mode, is_mock_source_mode
from app.core.errors import ConfigurationError
from app.mock_xdr.state import MOCK_XDR_DEFAULT_READ_TOKEN, MOCK_XDR_DEFAULT_WRITE_TOKEN

logger = logging.getLogger(__name__)

KIND_MOCK = "mock"
KIND_HTTP = "http"
SUPPORTED_DISPOSITION_KINDS = frozenset({KIND_MOCK, KIND_HTTP})
MOCK_XDR_PROVIDER = "mock_xdr"
HTTP_PROVIDER = "generic_http_disposition"
MOCK_TOOL_PROVIDER = "mock_tool_provider"
_SUPPORTED_SOURCE_MODES = frozenset({MOCK_XDR_PROVIDER, "mock"})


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
    base_url = (settings.disposition_base_url or "http://mock-xdr").strip()
    return MockXDRDispositionAdapter(
        base_url=base_url,
        read_token=MOCK_XDR_DEFAULT_READ_TOKEN,
        write_token=MOCK_XDR_DEFAULT_WRITE_TOKEN,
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
    """Mock and HTTP disposition do not expose a separate vendor observation hook."""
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
    if kind == KIND_MOCK:
        registry.register(MOCK_XDR_PROVIDER, _build_mock_disposition(settings))
        return registry
    registry.register(HTTP_PROVIDER, _build_http_disposition(settings))
    return registry


def build_source_adapter(settings: Settings) -> BaseSourceAdapter:
    """Build the ingest SourceAdapter for SOURCE_MODE."""
    source_mode = _normalize(settings.source_mode)
    if is_mock_source_mode(source_mode) or source_mode in {MOCK_XDR_PROVIDER, "mock", ""}:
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


def source_adapter_component(settings: Settings) -> dict[str, Any]:
    """Health component for the SourceAdapter."""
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
    """Health component for the DispositionAdapter."""
    mode = settings.disposition_mode
    kind = disposition_kind(settings)
    mock_ready = kind == KIND_MOCK and (
        is_mock_disposition_mode(mode) or _normalize(mode) in {"mock", "mock_xdr"}
    )
    if mock_ready or kind == KIND_HTTP:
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
    "MOCK_TOOL_PROVIDER",
    "MOCK_XDR_PROVIDER",
    "SUPPORTED_DISPOSITION_KINDS",
    "build_disposition_adapter_registry",
    "build_source_adapter",
    "disposition_adapter_component",
    "disposition_kind",
    "disposition_provider_name",
    "observe_disposition_verification",
    "source_adapter_component",
    "source_mode_is_supported",
]
