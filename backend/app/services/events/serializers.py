"""Event serialization, source identity, DTOs, and normalization helpers."""

from __future__ import annotations

import hashlib
import logging
import sys
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol, cast

from pydantic import BaseModel, ConfigDict, Field
from pydantic import ValidationError as PydanticValidationError

from app.adapters.contracts import get_parameter_view_port
from app.core.errors import (
    ValidationError,
)
from app.db import models as orm
from app.models.detection_promotion import (
    SourceIngestCorrelationOutcome,
    SourceIngestLinkDisposition,
    TypedIngestResult,
)
from app.models.disposition import SourceObjectLocator
from app.models.entities import EntitySet
from app.models.enums import (
    DispositionPolicy,
    EventStatus,
    EventType,
    FinalVerdict,
    Severity,
    SourceObjectKind,
)
from app.models.ids import canonical_source_identity
from app.models.security_event import SecurityEvent
from app.models.source import SourceReference
from app.models.workflow import TransitionContext
from app.services.classification_source import (
    CLASSIFICATION_LOCKED_STATUSES,
    derive_classification_source,
)
from app.services.context_service import (
    event_summary_from_security_event,
)
from app.services.entity_validator import validate_entity_set
from app.services.source_entity_enricher import enrich_entities_from_source

logger = logging.getLogger(__name__)


def _facade_attr(name: str, default: Any) -> Any:
    """Honor runtime monkeypatches targeting ``app.services.event_service``."""
    facade = sys.modules.get("app.services.event_service")
    if facade is not None and hasattr(facade, name):
        return getattr(facade, name)
    return default


FILE_DEDUP_WINDOW = timedelta(hours=1)
LINK_ROLE_PRIMARY = "primary"
LINK_ROLE_RELATED = "related"
LINK_ROLE_PROVISIONAL = "provisional"
PROMOTION_NONE = "none"
PROMOTION_PROMOTED = "promoted"

# ISSUE-209/211: classification PATCH locked; machine ORM rewrite skips same set.
_CLASSIFICATION_LOCKED_STATUSES = CLASSIFICATION_LOCKED_STATUSES

_SOCKET_VERDICT: dict[FinalVerdict, str] = {
    FinalVerdict.NONE: "inconclusive",
    FinalVerdict.POSSIBLE_FALSE_POSITIVE: "uncertain",
    FinalVerdict.FALSE_POSITIVE: "false_positive",
    FinalVerdict.CONFIRMED_THREAT: "true_positive",
}


def should_apply_source_update(
    *,
    stored_updated_at: datetime | None,
    stored_token: str | None,
    incoming_updated_at: datetime | None,
    incoming_token: str | None,
) -> bool:
    """Accept only demonstrably newer mutable source state."""
    if stored_updated_at is not None and incoming_updated_at is not None:
        stored = (
            stored_updated_at.astimezone(UTC)
            if stored_updated_at.tzinfo is not None
            else stored_updated_at.replace(tzinfo=UTC)
        )
        incoming = (
            incoming_updated_at.astimezone(UTC)
            if incoming_updated_at.tzinfo is not None
            else incoming_updated_at.replace(tzinfo=UTC)
        )
        if incoming != stored:
            return incoming > stored
        return stored_token is None and incoming_token is not None
    if stored_updated_at is not None:
        return False
    if incoming_updated_at is not None:
        return True
    return stored_token is None and incoming_token is not None


class StateMachinePort(Protocol):
    """ISSUE-037 surface used by EventService (injected when available)."""

    async def transition(
        self,
        event_id: str,
        target: EventStatus,
        *,
        context: TransitionContext | None = None,
        operator: str | None = None,
        reason: str | None = None,
    ) -> SecurityEvent: ...


class IngestableSource(BaseModel):
    """Normalized ingest envelope for one external source object."""

    model_config = ConfigDict(extra="forbid")

    reference: SourceReference
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    normalized: dict[str, Any] = Field(default_factory=dict)
    title: str | None = None
    description: str = ""
    event_type: EventType | None = None
    severity: Severity | None = None
    occurred_at: datetime | None = None
    # Explicit Adapter-verified associations only (never inferred).
    incident_ref: SourceReference | None = None
    related_alert_refs: list[SourceReference] = Field(default_factory=list)
    source_type: str | None = None  # mock_xdr / file / manual / …


@dataclass(frozen=True, slots=True)
class IngestResult:
    source_record_id: str
    event_id: str | None
    accepted: bool = True
    created: bool = False
    promoted: bool = False
    related_only: bool = False
    idempotent: bool = False
    source_object_id: str | None = None
    source_revision: int | None = None
    correlation_outcome: SourceIngestCorrelationOutcome | None = None
    event_revision: int | None = None
    link_disposition: SourceIngestLinkDisposition | None = None
    error_code: str | None = None
    error_message: str | None = None

    @property
    def duplicate(self) -> bool:
        return self.idempotent


def ingest_result_to_typed(result: IngestResult) -> TypedIngestResult:
    return TypedIngestResult(
        source_record_id=result.source_record_id,
        event_id=result.event_id,
        accepted=result.accepted,
        created=result.created,
        promoted=result.promoted,
        related_only=result.related_only,
        idempotent=result.idempotent,
        duplicate=result.duplicate,
        source_object_id=result.source_object_id,
        source_revision=result.source_revision,
        correlation_outcome=result.correlation_outcome,
        event_revision=result.event_revision,
        link_disposition=result.link_disposition,
        error_code=result.error_code,
        error_message=result.error_message,
    )


def _link_role_to_disposition(link_role: str | None) -> SourceIngestLinkDisposition | None:
    if link_role == LINK_ROLE_PROVISIONAL:
        return SourceIngestLinkDisposition.PROVISIONAL
    if link_role == LINK_ROLE_PRIMARY:
        return SourceIngestLinkDisposition.PRIMARY
    if link_role == LINK_ROLE_RELATED:
        return SourceIngestLinkDisposition.RELATED
    return None


def _bundle_correlation_outcome(bundle: _CreateBundle) -> SourceIngestCorrelationOutcome:
    if bundle.idempotent:
        return SourceIngestCorrelationOutcome.IDEMPOTENT
    if bundle.promoted:
        return SourceIngestCorrelationOutcome.PROMOTED
    if bundle.related_only:
        return SourceIngestCorrelationOutcome.RELATED_ONLY
    if bundle.created:
        return SourceIngestCorrelationOutcome.CREATED
    if bundle.link_role == LINK_ROLE_RELATED:
        return SourceIngestCorrelationOutcome.MERGED
    return SourceIngestCorrelationOutcome.DUPLICATE


def _source_record_id_for(source: IngestableSource) -> str:
    ref = source.reference
    identity = canonical_source_identity(
        source_product=ref.source_product,
        source_tenant_id=ref.source_tenant_id,
        connector_id=ref.connector_id,
        source_kind=ref.source_kind.value,
        source_object_id=ref.source_object_id,
    )
    return stable_source_record_id(identity=identity)


def _failed_ingest_result(exc: ValidationError, source: IngestableSource) -> IngestResult:
    return IngestResult(
        source_record_id=_source_record_id_for(source),
        event_id=None,
        accepted=False,
        error_code=exc.error_code,
        error_message=exc.message,
    )


def _ingest_result_from_bundle(bundle: _CreateBundle) -> IngestResult:
    return IngestResult(
        source_record_id=bundle.source_record_id,
        event_id=None if bundle.event is None else bundle.event.event_id,
        accepted=True,
        created=bundle.created,
        promoted=bundle.promoted,
        related_only=bundle.related_only,
        idempotent=bundle.idempotent,
        source_object_id=bundle.source_object_id,
        source_revision=bundle.source_revision,
        correlation_outcome=_bundle_correlation_outcome(bundle),
        event_revision=None if bundle.event is None else int(bundle.event.row_version or 1),
        link_disposition=_link_role_to_disposition(bundle.link_role),
    )


@dataclass(frozen=True, slots=True)
class EventListResult:
    items: list[SecurityEvent]
    total: int
    page: int
    page_size: int


@dataclass
class _CreateBundle:
    event: orm.SecurityEvent | None
    source_record_id: str
    created: bool
    promoted: bool = False
    related_only: bool = False
    idempotent: bool = False
    merged_event_ids: tuple[str, ...] = ()
    intent_ids: tuple[str, ...] = ()
    affected: tuple[_CreateBundle, ...] = ()
    source_object_id: str | None = None
    source_revision: int | None = None
    link_role: str | None = None


def stable_source_record_id(*, identity: str) -> str:
    digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12]
    return f"src-{digest}"


def locator_from_reference(ref: SourceReference) -> SourceObjectLocator:
    return SourceObjectLocator(
        source_product=ref.source_product,
        source_tenant_id=ref.source_tenant_id,
        connector_id=ref.connector_id,
        source_kind=ref.source_kind,
        source_object_type=ref.source_object_type,
        source_object_id=ref.source_object_id,
    )


def _ref_dump(ref: SourceReference) -> dict[str, Any]:
    return ref.model_dump(mode="json")


def _ref_from_source_object(obj: orm.SourceObject) -> SourceReference:
    """Reconstruct the identity ``SourceReference`` for a persisted SourceObject row."""
    return SourceReference(
        source_kind=SourceObjectKind(obj.source_kind),
        source_product=obj.source_product,
        source_tenant_id=obj.source_tenant_id,
        connector_id=obj.connector_id,
        source_object_id=obj.source_object_id,
        source_object_type=obj.source_object_type,
        parent_source_object_id=obj.parent_source_object_id,
    )


def _entities_from_source_ref(
    ref: SourceReference,
    normalized: dict[str, Any],
) -> dict[str, Any]:
    """Project validated structured source fields into SecurityEvent.entities JSON."""
    if not normalized:
        return {}
    enrichment = enrich_entities_from_source(
        [(ref, get_parameter_view_port().safe_fields(normalized))]
    )
    validated = validate_entity_set(enrichment.entity_set, provenance="source")
    if validated.entity_set == EntitySet():
        return {}
    return validated.entity_set.model_dump(mode="json")


_OHOS_USER_SESSION_FIELDS = (
    "user_id", "previous_user_id", "user_context_source", "account_operation",
    "account_operation_code", "previous_state", "new_state",
)
_OHOS_EXEC_EVIDENCE_FIELDS = (
    "command_line_signal", "hap_signature", "executable_integrity", "signature_source_event_id",
    "signature_evidence",
)


def _normalized_baseline_from_dict(
    normalized: dict[str, Any] | None,
    *,
    event_type: str | None = None,
) -> dict[str, Any] | None:
    """Project immutable source baseline fields for ISSUE-102 risk floor."""
    baseline: dict[str, Any] = {}
    pv = get_parameter_view_port()
    normalized = pv.safe_fields(normalized)
    if isinstance(normalized, dict):
        if get_parameter_view_port().is_parameter(normalized):
            baseline.update(normalized)
        raw_score = normalized.get("risk_score")
        if raw_score is not None:
            try:
                baseline["risk_score"] = max(0, min(100, int(raw_score)))
            except (TypeError, ValueError):
                pass
        for key in (
            "event_type",
            "alert_type",
            "scenario",
            "probe_severity",
            "chain_rule_id",
            "ioc_rule_id",
            "source_event_name",
            "window_agg_count",
            "ransomware_batch",
            "command_candidate",
            "command_generation",
            "boot_id",
            "process_observer_id",
            "process_start_ticks",
            "process_exec_generation",
            "reported_probe_severity",
            "agg_key",
            "ioc_matched",
            "rule_matched",
            "rule_id",
            "match_kind",
            "priority_delivery",
            "stage_reason",
            "stage_outcome",
            "reported_probe_severity",
            "auto_investigate",
            "explicit_alert",
            "probe_policy_evidence",
            "sensor",
            "watch_directory",
            "staged_object",
            "audit_only",
            "pid",
            "cmdline",
            "bundle_name",
            "process_name",
            "device_id",
            "uid",
            *_OHOS_EXEC_EVIDENCE_FIELDS,
        ):
            value = normalized.get(key)
            if value is not None and value != "":
                baseline[key] = value
        if normalized.get("user_context_source"):
            baseline.update(
                {key: normalized[key] for key in _OHOS_USER_SESSION_FIELDS if key in normalized}
            )
    if event_type and "event_type" not in baseline:
        baseline["event_type"] = event_type
    return baseline or None


def _snapshot_has_risk_baseline(snapshot: dict[str, Any] | None) -> bool:
    """True when frozen snapshot carries a usable ``normalized.risk_score``."""
    if not isinstance(snapshot, dict):
        return False
    normalized = snapshot.get("normalized")
    if not isinstance(normalized, dict):
        return False
    raw_score = normalized.get("risk_score")
    if raw_score is None:
        return False
    try:
        int(raw_score)
    except (TypeError, ValueError):
        return False
    return True


def _source_snapshot_from_row(row: orm.SecurityEvent) -> dict[str, Any]:
    """Return immutable source evidence only; never include mutable current_* state."""
    snapshot: dict[str, Any] = {
        "creation_source_ref": dict(row.creation_source_ref),
        "source_reference_snapshots": [
            dict(item) for item in (row.source_reference_snapshots or [])
        ],
        "raw_alert_snapshot": (
            dict(row.raw_alert_snapshot) if row.raw_alert_snapshot is not None else None
        ),
    }
    if row.event_type:
        snapshot["alert_type"] = row.event_type
    if row.title:
        snapshot["title"] = row.title
    if row.description:
        snapshot["description"] = row.description
    if row.severity:
        snapshot["severity"] = row.severity
    raw_alert = row.raw_alert_snapshot
    if isinstance(raw_alert, dict):
        nested = raw_alert.get("normalized")
        if isinstance(nested, dict) and nested:
            snapshot["normalized"] = dict(nested)
    if "normalized" not in snapshot:
        fallback = _normalized_baseline_from_dict(None, event_type=row.event_type)
        if fallback:
            snapshot["normalized"] = fallback
    return cast(dict[str, Any], get_parameter_view_port().safe_snapshot(snapshot))


def _attributes_from_event_row(row: orm.SecurityEvent, creation: SourceReference) -> dict[str, Any]:
    """Project device identity from the frozen snapshot. No attributes column on event table."""
    attributes: dict[str, Any] = {}
    pv = get_parameter_view_port()
    raw_any = (
        pv.safe_snapshot(row.raw_alert_snapshot)
        if isinstance(row.raw_alert_snapshot, dict)
        else {}
    )
    raw: dict[str, Any] = raw_any if isinstance(raw_any, dict) else {}
    norm_any = raw.get("normalized")
    normalized: dict[str, Any] = norm_any if isinstance(norm_any, dict) else {}
    nested_any = normalized.get("attributes")
    nested: dict[str, Any] = nested_any if isinstance(nested_any, dict) else {}
    device_id = ""
    for candidate in (normalized.get("device_id"), nested.get("device_id"), creation.connector_id):
        if isinstance(candidate, str) and candidate.strip():
            device_id = candidate.strip()
            break
    if device_id and creation.source_product in {"ohos_edr_probe", "ohos_probe"}:
        attributes["device_id"] = device_id
    elif isinstance(normalized.get("device_id"), str) and str(normalized.get("device_id")).strip():
        attributes["device_id"] = str(normalized.get("device_id")).strip()
    for key in ("uid", "pid", "bundle_name", "cmdline", "comm", "exe_path"):
        value = normalized.get(key)
        if value in (None, ""):
            value = nested.get(key)
        if value not in (None, ""):
            attributes[key] = value
    if creation.source_product in {"ohos_edr_probe", "ohos_probe"}:
        if normalized.get("user_context_source"):
            attributes.update(
                {key: normalized[key] for key in _OHOS_USER_SESSION_FIELDS if key in normalized}
            )
        attributes.update(
            {key: normalized[key] for key in _OHOS_EXEC_EVIDENCE_FIELDS if key in normalized}
        )
    return attributes


def _security_event_from_row(row: orm.SecurityEvent) -> SecurityEvent:
    try:
        creation = SourceReference.model_validate(row.creation_source_ref)
        snapshots = [
            SourceReference.model_validate(s) for s in (row.source_reference_snapshots or [])
        ]
        disposition = None
        if row.disposition_source_ref:
            disposition = SourceObjectLocator.model_validate(row.disposition_source_ref)
    except PydanticValidationError as exc:
        raise ValidationError(
            "security event source reference is not valid",
            details={"event_id": row.event_id, "error_count": len(exc.errors())},
        ) from exc
    pv = get_parameter_view_port()
    parameter = pv.is_parameter(row.raw_alert_snapshot)
    entities_raw = row.entities or {}
    if parameter:
        # 保留已授权的主机维度，禁止把历史通知中的服务进程重新拼为操作主体。
        device = creation.connector_id
        entities_raw = {"hosts": [{"entity_id": f"host:{device}", "hostname": device}]}
    try:
        entities = EntitySet.model_validate(entities_raw)
    except Exception:  # noqa: BLE001 — tolerate sparse ORM JSON
        entities = EntitySet()
    return SecurityEvent(
        event_id=row.event_id,
        event_type=EventType(row.event_type),
        title=pv.redacted_title if parameter else row.title,
        description=pv.redacted_description if parameter else row.description or "",
        status=EventStatus(row.status),
        severity=Severity(row.severity),
        risk_score=int(row.risk_score or 0),
        confidence=float(row.confidence or 0.0),
        final_verdict=FinalVerdict(row.final_verdict),
        entities=entities,
        creation_source_ref=creation,
        source_reference_snapshots=snapshots,
        current_primary_source_record_id=row.current_primary_source_record_id,
        disposition_source_ref=disposition,
        disposition_policy=DispositionPolicy(row.disposition_policy),
        raw_alert_ids=list(row.raw_alert_ids or []),
        raw_alert_snapshot=pv.safe_snapshot(row.raw_alert_snapshot),
        source_type=row.source_type,
        occurred_at=row.occurred_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
        closed_at=row.closed_at,
        replan_count=int(row.replan_count or 0),
        degraded_flags=[str(f) for f in (row.degraded_flags or [])],
        escalated=bool(row.escalated),
        external_unsynced=bool(row.external_unsynced),
        event_context_snapshot=pv.safe_context(row.event_context_snapshot),
        attributes=_attributes_from_event_row(row, creation),
        row_version=int(row.row_version or 1),
        classification_source=derive_classification_source(
            degraded_flags=[str(f) for f in (row.degraded_flags or [])],
            event_context_snapshot=(
                dict(row.event_context_snapshot)
                if isinstance(row.event_context_snapshot, dict)
                else None
            ),
        ),
    )


__all__ = [
    "EventListResult",
    "FILE_DEDUP_WINDOW",
    "IngestResult",
    "IngestableSource",
    "LINK_ROLE_PRIMARY",
    "LINK_ROLE_PROVISIONAL",
    "LINK_ROLE_RELATED",
    "PROMOTION_NONE",
    "PROMOTION_PROMOTED",
    "StateMachinePort",
    "_CLASSIFICATION_LOCKED_STATUSES",
    "_CreateBundle",
    "_OHOS_EXEC_EVIDENCE_FIELDS",
    "_OHOS_USER_SESSION_FIELDS",
    "_SOCKET_VERDICT",
    "_attributes_from_event_row",
    "_bundle_correlation_outcome",
    "_entities_from_source_ref",
    "_facade_attr",
    "_failed_ingest_result",
    "_ingest_result_from_bundle",
    "_link_role_to_disposition",
    "_normalized_baseline_from_dict",
    "_ref_dump",
    "_ref_from_source_object",
    "_security_event_from_row",
    "_snapshot_has_risk_baseline",
    "_source_record_id_for",
    "_source_snapshot_from_row",
    "canonical_source_identity",
    "event_summary_from_security_event",
    "ingest_result_to_typed",
    "locator_from_reference",
    "should_apply_source_update",
    "stable_source_record_id",
]
