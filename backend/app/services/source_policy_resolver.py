"""SourcePolicyResolver — disposition_policy from connector / source type (ISSUE-015)."""

from __future__ import annotations

from typing import Any

from app.models.enums import DispositionPolicy, SourceObjectKind

# Source types that never require external writeback by business policy.
_FILE_MANUAL_TYPES: frozenset[str] = frozenset({"file", "manual"})
# Legacy vendor products are retired and never treated as an active live source.
_RETIRED_VENDOR_PRODUCTS: frozenset[str] = frozenset({"sangfor_xdr"})
_LIVE_SOURCE_MODES: frozenset[str] = frozenset({"live", "live_xdr"})
_LIVE_SOURCE_PRODUCTS: frozenset[str] = frozenset()
_MOCK_PRODUCTS: frozenset[str] = frozenset({"mock_xdr"})
_MOCK_MODES: frozenset[str] = frozenset({"mock_xdr"})
_OHOS_PROBE_PRODUCTS: frozenset[str] = frozenset({"ohos_edr_probe", "ohos_probe"})
_OHOS_PROBE_MODES: frozenset[str] = frozenset({"ohos_probe", "ohos_edr_probe"})


def is_live_ingest_source(
    *,
    source_type: str | None = None,
    source_product: str | None = None,
    source_mode: str | None = None,
) -> bool:
    """True when ingest is a live/vendor path that must not invent policy."""
    normalized_type = (source_type or "").strip().lower()
    if normalized_type in _FILE_MANUAL_TYPES:
        return False
    product = (source_product or "").strip().lower()
    mode = (source_mode or "").strip().lower()
    if product in _RETIRED_VENDOR_PRODUCTS or mode in _RETIRED_VENDOR_PRODUCTS:
        return False
    if product in _MOCK_PRODUCTS or mode in _MOCK_MODES:
        return False
    if product in _OHOS_PROBE_PRODUCTS or mode in _OHOS_PROBE_MODES:
        return True
    if normalized_type == "live":
        return True
    return product in _LIVE_SOURCE_PRODUCTS or mode in _LIVE_SOURCE_MODES


class SourcePolicyResolver:
    """Decide ``disposition_policy`` from connector config and source provenance.

    Rules (ISSUE-015):
    - ``file`` / ``manual`` → ``not_required``
    - ``mock_xdr`` → default ``required`` (connector override honored when present)
    - OpenHarmony EDR Probe (``ohos_edr_probe`` / ``ohos_probe``) is a live source
      and defaults to ``required`` when the connector has no explicit policy
    - other live connectors → must use the connector's explicit
      ``disposition_policy_default`` (never silently invent required/not_required)
    """

    def resolve(
        self,
        *,
        source_type: str | None = None,
        source_kind: SourceObjectKind | str | None = None,
        source_product: str | None = None,
        connector_policy_default: DispositionPolicy | str | None = None,
        source_mode: str | None = None,
        live_configured: bool = False,
    ) -> DispositionPolicy:
        """Return the business disposition policy for a new / promoted event."""
        normalized_type = (source_type or "").strip().lower()
        if normalized_type in _FILE_MANUAL_TYPES:
            return DispositionPolicy.NOT_REQUIRED

        # Reserved for future kind-specific policy; provenance currently wins.
        _ = source_kind

        product = (source_product or "").strip().lower()
        mode = (source_mode or "").strip().lower()
        is_mock = product in _MOCK_PRODUCTS or mode in _MOCK_MODES
        is_ohos = product in _OHOS_PROBE_PRODUCTS or mode in _OHOS_PROBE_MODES

        if connector_policy_default is not None:
            return _as_policy(connector_policy_default)

        if is_mock or is_ohos:
            return DispositionPolicy.REQUIRED

        live = live_configured or is_live_ingest_source(
            source_type=source_type,
            source_product=source_product,
            source_mode=source_mode,
        )
        if live:
            # Live without an explicit connector default must not invent policy.
            raise ValueError(
                "live connectors require explicit disposition_policy_default on the connector"
            )

        # Safe default for unknown / unconfigured ingest paths.
        return DispositionPolicy.NOT_REQUIRED

    def readiness_when_required_but_blocked(
        self,
        *,
        has_writable_locator: bool,
        capability_state: str | None,
    ) -> str | None:
        """Return a writeback_readiness block reason, or None when unblocked.

        Does **not** downgrade ``disposition_policy``; callers keep ``required``
        and surface the readiness block to humans / PolicyFilter.
        """
        if not has_writable_locator:
            return "source_unresolved"
        cap = (capability_state or "").strip().upper()
        if cap in {"UNKNOWN", ""}:
            return "capability_unknown"
        if cap == "UNSUPPORTED":
            return "capability_unsupported"
        return None


def _as_policy(value: DispositionPolicy | str) -> DispositionPolicy:
    if isinstance(value, DispositionPolicy):
        return value
    return DispositionPolicy(value)


def connector_policy_from_row(connector: Any | None) -> DispositionPolicy | None:
    """Extract ``disposition_policy_default`` from an ORM/pydantic connector."""
    if connector is None:
        return None
    raw = getattr(connector, "disposition_policy_default", None)
    if raw is None:
        return None
    return _as_policy(raw)
