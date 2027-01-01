"""Auto-investigate eligibility policy (ISSUE-108 / #612)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.adapters.contracts import get_parameter_view_port, get_telemetry_evidence_port
from app.core.config import Settings, get_settings, is_mock_source_mode
from app.db import models as orm
from app.models.enums import EventStatus, Severity, SourceObjectKind
from app.services.analysis_admission import price_binding, signal_issue
from app.services.event_evidence import ACTIVE_DISPOSITIONS, matches_publication, primary_reference

_PROVISIONAL_LINK_ROLE = "provisional"
_PRIMARY_LINK_ROLE = "primary"
_SCOPE = ("source_product", "source_tenant_id", "connector_id")
_IDENTITY = (*_SCOPE, "source_kind", "source_object_id")
_ADMITTED_KINDS = frozenset({SourceObjectKind.ALERT.value, SourceObjectKind.INCIDENT.value})

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}


@dataclass(frozen=True)
class AutoInvestigateDecision:
    eligible: bool
    reason: str
    fingerprint: str | None = None


class AutoInvestigatePolicyService:
    """Evaluate whether a NEW event may receive a durable auto-investigate intent."""

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    @property
    def enabled(self) -> bool:
        return bool(self._settings.auto_investigate_enabled)

    def min_severity(self) -> Severity:
        raw = (self._settings.auto_investigate_min_severity or "medium").strip().lower()
        try:
            return Severity(raw)
        except ValueError:
            return Severity.MEDIUM

    def event_type_allowlist(self) -> frozenset[str]:
        raw = (self._settings.auto_investigate_event_types or "").strip()
        if not raw:
            return frozenset()
        return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())

    def evaluate(
        self,
        event: orm.SecurityEvent,
        *,
        link_role: str,
        source_product: str | None = None,
        allow_expired_provisional: bool = False,
    ) -> AutoInvestigateDecision:
        if getattr(event, "primary_conflict", False):
            return AutoInvestigateDecision(False, "primary_conflict")
        if signal_issue(getattr(event, "raw_alert_snapshot", None) or {}) == "source_closed":
            return AutoInvestigateDecision(False, "source_closed")
        if is_ohos_probe_event(event, source_product=source_product):
            return self._evaluate_probe(event)
        if not self.enabled:
            return AutoInvestigateDecision(False, "disabled")
        from app.services.budget_service import paid_models_priced

        if not paid_models_priced(self._settings):
            return AutoInvestigateDecision(False, "price_unknown")
        if not is_mock_source_mode(self._settings.source_mode):
            return AutoInvestigateDecision(False, "source_mode_not_mock_xdr")
        if link_role == _PROVISIONAL_LINK_ROLE and not allow_expired_provisional:
            return AutoInvestigateDecision(False, "provisional_hold")
        if event.status != EventStatus.NEW.value:
            return AutoInvestigateDecision(False, "status_not_new")
        if not _trusted_mock_provenance(event, source_product=source_product):
            return AutoInvestigateDecision(False, "untrusted_provenance")
        try:
            severity = Severity(str(event.severity).lower())
        except ValueError:
            return AutoInvestigateDecision(False, "invalid_severity")
        if _SEVERITY_RANK[severity] < _SEVERITY_RANK[self.min_severity()]:
            return AutoInvestigateDecision(False, "below_min_severity")
        allowlist = self.event_type_allowlist()
        if allowlist and str(event.event_type).lower() not in allowlist:
            return AutoInvestigateDecision(False, "event_type_not_allowed")
        return AutoInvestigateDecision(True, "auto_investigate:policy_match")

    async def expired_provisional(
        self,
        session: AsyncSession,
        event: orm.SecurityEvent,
        cutoff: datetime | None = None,
    ) -> bool:
        # 在线和升级预检使用同一服务端窗口，不使用来源自报时间。
        if cutoff is None:
            cutoff = datetime.now(UTC) - timedelta(
                seconds=int(self._settings.auto_investigate_provisional_window_s)
            )
        if not event.created_at or event.created_at > cutoff:
            return False
        link = orm.SourceEventLink
        return (
            await session.scalar(
                select(link.id).where(
                    link.event_id == event.event_id,
                    link.source_record_id == event.current_primary_source_record_id,
                    link.role == _PROVISIONAL_LINK_ROLE,
                    link.promotion_status == "none",
                    link.created_at <= cutoff,
                )
            )
        ) is not None

    async def evaluate_current(
        self,
        session: AsyncSession,
        event: orm.SecurityEvent,
        *,
        link_role: str | None = None,
        source_product: str | None = None,
        allow_expired_provisional: bool = False,
    ) -> AutoInvestigateDecision:
        if getattr(event, "primary_conflict", False):
            return AutoInvestigateDecision(False, "primary_conflict")
        primary_id = event.current_primary_source_record_id
        if not primary_id:
            return AutoInvestigateDecision(False, "untrusted_provenance")
        row = (
            await session.execute(
                select(orm.SourceEventLink.role, orm.SourceObject)
                .join(
                    orm.SourceObject,
                    orm.SourceObject.source_record_id == orm.SourceEventLink.source_record_id,
                )
                .options(defer(orm.SourceObject.raw_payload))
                .where(
                    orm.SourceEventLink.event_id == event.event_id,
                    orm.SourceEventLink.source_record_id == primary_id,
                )
                .limit(1)
            )
        ).first()
        if row is None:
            return AutoInvestigateDecision(False, "evidence_unavailable")
        resolved_role, source = str(row[0]), row[1]
        role = link_role or resolved_role
        if role not in (_PRIMARY_LINK_ROLE, _PROVISIONAL_LINK_ROLE):
            return AutoInvestigateDecision(False, "untrusted_provenance")
        if source.source_kind not in _ADMITTED_KINDS:
            return AutoInvestigateDecision(False, "telemetry_only")
        active_ref = primary_reference(event)
        snapshots = event.source_reference_snapshots
        if (
            not active_ref
            or any(active_ref.get(k) != getattr(source, k) for k in _IDENTITY)
            or not isinstance(snapshots, list)
            or not any(
                isinstance(item, dict) and all(item.get(k) == getattr(source, k) for k in _IDENTITY)
                for item in snapshots
            )
        ):
            return AutoInvestigateDecision(False, "untrusted_provenance")
        decision = self.evaluate(
            event,
            link_role=role,
            source_product=source_product or source.source_product,
            allow_expired_provisional=allow_expired_provisional,
        )
        if not decision.eligible:
            return decision
        if source.current_source_disposition not in ACTIVE_DISPOSITIONS:
            return AutoInvestigateDecision(False, "source_closed")
        if issue := signal_issue(source.normalized):
            if not (
                issue == "telemetry_only"
                and is_ohos_probe_event(event, source_product=source.source_product)
            ):
                return AutoInvestigateDecision(False, issue)
        if not matches_publication(event, source):
            return AutoInvestigateDecision(False, "source_changed")
        cfg = self._settings
        material = [
            event.event_id,
            event.event_type,
            event.severity,
            event.title,
            event.description,
            role,
            source.source_record_id,
            event.evidence_digest or source.current_state_version,
            None if event.evidence_digest else source.current_concurrency_token,
            source.current_source_disposition,
            source.normalized,
            source.raw_payload_hash,
            event.entities,
            event.raw_alert_snapshot,
            event.raw_alert_ids,
            cfg.orchestration_mode,
            cfg.llm_mode,
            cfg.llm_primary_model,
            cfg.llm_fallback_models,
            price_binding(cfg),
        ]
        fingerprint = hashlib.sha256(
            json.dumps(material, sort_keys=True, default=str).encode("utf-8")
        ).hexdigest()
        return AutoInvestigateDecision(True, decision.reason, fingerprint=fingerprint)

    def _evaluate_probe(self, event: orm.SecurityEvent) -> AutoInvestigateDecision:
        if not self.enabled:
            return AutoInvestigateDecision(False, "disabled")
        from app.services.budget_service import paid_models_priced

        if not paid_models_priced(self._settings):
            return AutoInvestigateDecision(False, "price_unknown")
        if event.status != EventStatus.NEW.value:
            return AutoInvestigateDecision(False, "status_not_new")
        normalized = _normalized_snapshot(event)
        if normalized.get("audit_only") is True:
            return AutoInvestigateDecision(False, "audit_only")
        try:
            severity = Severity(str(event.severity).lower())
        except ValueError:
            return AutoInvestigateDecision(False, "invalid_severity")
        minimum = self.min_severity()
        if _SEVERITY_RANK[severity] < _SEVERITY_RANK[minimum]:
            return AutoInvestigateDecision(False, "below_min_severity")
        allowlist = self.event_type_allowlist()
        if allowlist and str(event.event_type).lower() not in allowlist:
            return AutoInvestigateDecision(False, "event_type_not_allowed")
        if normalized.get("source_event_name") == "COLLECTOR_GAP":
            return AutoInvestigateDecision(False, "collector_gap")
        if normalized.get("source_event_name") == "PROC_EXEC":
            if denial := get_telemetry_evidence_port().projection_denial(normalized):
                return AutoInvestigateDecision(False, denial)
        evidence = normalized.get("probe_policy_evidence")
        if not isinstance(evidence, dict):
            return AutoInvestigateDecision(False, "evidence_unavailable")
        reason = evidence.get("reason")
        if evidence.get("complete") is True and reason in {
            "direct_kernel_observation",
            "executable_hash_match",
            "canary_observed",
        }:
            return AutoInvestigateDecision(True, f"auto_investigate:ohos_{reason}")
        if reason in {
            "weak_attribution",
            "encoded_argument_only",
            "package_lifecycle_only",
            "aggregate_without_attribution",
            "ioc_without_verified_identity",
            "rule_without_verified_identity",
        }:
            return AutoInvestigateDecision(False, reason)
        return AutoInvestigateDecision(False, "insufficient_evidence")


def _normalized_snapshot(event: orm.SecurityEvent) -> dict:
    snapshot = get_parameter_view_port().safe_snapshot(getattr(event, "raw_alert_snapshot", None))
    if not isinstance(snapshot, dict):
        return {}
    normalized = snapshot.get("normalized")
    return normalized if isinstance(normalized, dict) else {}


def is_ohos_probe_event(event: orm.SecurityEvent, *, source_product: str | None) -> bool:
    names: list[str] = []
    if source_product:
        names.append(source_product.strip().lower())
    creation = event.creation_source_ref or {}
    if isinstance(creation, dict):
        product = creation.get("source_product")
        if isinstance(product, str) and product.strip():
            names.append(product.strip().lower())
    if event.source_type:
        names.append(str(event.source_type).strip().lower())
    return any(name in {"ohos_edr_probe", "ohos_probe"} for name in names)


def _trusted_mock_provenance(
    event: orm.SecurityEvent,
    *,
    source_product: str | None,
) -> bool:
    products: list[str] = []
    if source_product:
        products.append(source_product.strip().lower())
    creation = event.creation_source_ref or {}
    product = creation.get("source_product")
    if isinstance(product, str) and product.strip():
        products.append(product.strip().lower())
    if event.source_type:
        products.append(str(event.source_type).strip().lower())
    if not products:
        return False
    return any(is_mock_source_mode(product) for product in products)


__all__ = ["AutoInvestigateDecision", "AutoInvestigatePolicyService"]
