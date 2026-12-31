"""事件自动调查准入。入库、派发与 worker 复用同一套规则。"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import defer

from app.core.config import Settings, get_settings, is_mock_source_mode
from app.core.errors import ConfigurationError
from app.db import models as orm
from app.models.enums import EventStatus, Severity, SourceObjectKind
from app.models.investigation_intent import PRIMARY_LINK_ROLE, PROVISIONAL_LINK_ROLE
from app.services.analysis_admission import (
    model_issue,
    pipeline_issue,
    price_binding,
)
from app.services.analysis_admission import signal_issue as _signal_issue
from app.services.event_evidence import ACTIVE_DISPOSITIONS, matches_publication, primary_reference

_SEVERITY_RANK = {Severity.LOW: 0, Severity.MEDIUM: 1, Severity.HIGH: 2, Severity.CRITICAL: 3}
_SCOPE = ("source_product", "source_tenant_id", "connector_id")
_IDENTITY = (*_SCOPE, "source_kind", "source_object_id", "source_object_type")
_KINDS = (SourceObjectKind.ALERT.value, SourceObjectKind.INCIDENT.value)


@dataclass(frozen=True)
class AutoInvestigateDecision:
    eligible: bool
    reason: str
    fingerprint: str | None = None


def trusted_mock_provenance(event: orm.SecurityEvent, *, source_product: str | None) -> bool:
    ref = event.creation_source_ref
    if not isinstance(ref, dict):
        return False
    products = [ref.get("source_product"), event.source_type]
    if source_product is not None:
        products.append(source_product)
    return all(isinstance(item, str) and is_mock_source_mode(item) for item in products)


class AutoInvestigatePolicyService:
    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings or get_settings()

    @property
    def enabled(self) -> bool:
        return bool(self._settings.auto_investigate_enabled)

    def min_severity(self) -> Severity:
        return Severity(self._settings.auto_investigate_min_severity.strip().lower())

    def event_type_allowlist(self) -> frozenset[str]:
        raw = self._settings.auto_investigate_event_types
        return frozenset(item.strip().lower() for item in raw.split(",") if item.strip())

    def evaluate(
        self,
        event: orm.SecurityEvent,
        *,
        link_role: str,
        source_product: str | None = None,
        resume: bool = False,
        allow_expired_provisional: bool = False,
    ) -> AutoInvestigateDecision:
        """只做第一层判断。没有核对数据库的结果不带指纹，不能派发。"""
        cfg = self._settings
        if not self.enabled:
            return AutoInvestigateDecision(False, "disabled")
        if link_role == PROVISIONAL_LINK_ROLE:
            if not allow_expired_provisional:
                return AutoInvestigateDecision(False, "provisional_hold")
        elif link_role != PRIMARY_LINK_ROLE:
            return AutoInvestigateDecision(False, "link_role_not_primary")
        if event.closed_at or (event.status != EventStatus.NEW.value and not resume):
            return AutoInvestigateDecision(False, "status_not_new")
        try:
            minimum = self.min_severity()
        except ValueError:
            return AutoInvestigateDecision(False, "invalid_min_severity")
        try:
            severity = Severity(str(event.severity).lower())
        except ValueError:
            return AutoInvestigateDecision(False, "invalid_severity")
        if _SEVERITY_RANK[severity] < _SEVERITY_RANK[minimum]:
            return AutoInvestigateDecision(False, "below_min_severity")
        allowlist = self.event_type_allowlist()
        if (
            cfg.auto_investigate_event_types.strip()
            and str(event.event_type).lower() not in allowlist
        ):
            return AutoInvestigateDecision(False, "event_type_not_allowed")
        ref = (
            primary_reference(event)
            if event.current_primary_source_record_id
            else event.creation_source_ref
        )
        if not isinstance(ref, dict):
            return AutoInvestigateDecision(False, "untrusted_provenance")
        if cfg.source_mode.strip().lower() == "adapter":
            from app.adapters.extension import installed, matches
            from app.adapters.factory import adapter_view

            if ref.get("source_kind") not in _KINDS:
                return AutoInvestigateDecision(False, "telemetry_only")
            try:
                if (
                    not matches(installed(cfg).scope, ref)
                    or event.source_type != cfg.adapter_name
                    or source_product != cfg.adapter_name
                ):
                    return AutoInvestigateDecision(False, "untrusted_provenance")
                if adapter_view(cfg, ref).capabilities.get("LOG_INGESTION") != "SUPPORTED":
                    return AutoInvestigateDecision(False, "adapter_unavailable")
            except ConfigurationError:
                return AutoInvestigateDecision(False, "adapter_unavailable")
        elif is_mock_source_mode(cfg.source_mode):
            if (
                cfg.is_production()
                or not cfg.simulation_enabled
                or not trusted_mock_provenance(event, source_product=source_product)
            ):
                return AutoInvestigateDecision(False, "untrusted_provenance")
        else:
            return AutoInvestigateDecision(False, "source_not_registered")
        issue = (
            model_issue(cfg) or pipeline_issue(cfg) or _signal_issue(event.raw_alert_snapshot or {})
        )
        return AutoInvestigateDecision(not issue, issue or "auto_investigate:policy_match")

    async def expired_provisional(
        self, session: AsyncSession, event: orm.SecurityEvent, cutoff: datetime | None = None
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
                    link.role == PROVISIONAL_LINK_ROLE,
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
        resume: bool = False,
        allow_expired_provisional: bool = False,
    ) -> AutoInvestigateDecision:
        # 主引用在临时告警提升后会切换。原始创建引用不得跨产品、租户或连接器。
        if not self.enabled:
            return AutoInvestigateDecision(False, "disabled")
        link, obj, connector = orm.SourceEventLink, orm.SourceObject, orm.SourceConnector
        primary = (
            await session.execute(
                select(link.role, obj, connector.source_product, connector.connector_metadata)
                .select_from(link)
                .join(obj, obj.source_record_id == link.source_record_id)
                .join(connector, connector.connector_id == obj.connector_id)
                .options(defer(obj.raw_payload))
                .where(
                    link.event_id == event.event_id,
                    link.source_record_id == event.current_primary_source_record_id,
                )
                .execution_options(populate_existing=True)
            )
        ).one_or_none()
        if not primary:
            return AutoInvestigateDecision(False, "source_missing")
        role, source, product, metadata = primary
        ref = event.creation_source_ref
        if (
            not isinstance(ref, dict)
            or not isinstance(metadata, dict)
            or link_role is not None
            and link_role != role
            or source_product is not None
            and source_product != product
            or product != source.source_product
            or metadata.get("ingestion_adapter") != event.source_type
            or metadata.get("source_tenant_id") != source.source_tenant_id
            or any(not getattr(source, k) or ref.get(k) != getattr(source, k) for k in _SCOPE)
        ):
            return AutoInvestigateDecision(False, "untrusted_provenance")
        if source.source_kind not in _KINDS:
            return AutoInvestigateDecision(False, "telemetry_only")
        snapshots = event.source_reference_snapshots
        active_ref = primary_reference(event)
        if (
            not active_ref
            or any(active_ref.get(k) != getattr(source, k) for k in _IDENTITY)
            or not isinstance(snapshots, list)
            or ref not in snapshots
            or not any(
                isinstance(item, dict) and all(item.get(k) == getattr(source, k) for k in _IDENTITY)
                for item in snapshots
            )
        ):
            return AutoInvestigateDecision(False, "untrusted_provenance")
        decision = self.evaluate(
            event,
            link_role=role,
            source_product=product,
            resume=resume,
            allow_expired_provisional=allow_expired_provisional,
        )
        if not decision.eligible:
            return decision
        if source.current_source_disposition not in ACTIVE_DISPOSITIONS:
            return AutoInvestigateDecision(False, "source_closed")
        if issue := _signal_issue(source.normalized):
            return AutoInvestigateDecision(False, issue)
        # 修订后的来源需先形成新的可信事件快照，不能套用旧级别和分类。
        if not matches_publication(event, source):
            return AutoInvestigateDecision(False, "source_changed")
        cfg = self._settings
        # 摘要覆盖影响模型输入的来源版次与调查证据。运行状态、租约、游标不会改变它。
        basis = [
            "auto-v2",
            event.event_id,
            event.investigation_version,
            event.severity,
            event.event_type,
            event.creation_source_ref,
            event.source_reference_snapshots,
            event.entities,
            event.raw_alert_snapshot,
            event.title,
            event.description,
            role,
            source.source_record_id,
            # 已发布的证据以语义摘要为准，单独轮换并发令牌不能重复派发。
            event.evidence_digest or source.current_state_version,
            None if event.evidence_digest else source.current_concurrency_token,
            source.current_source_disposition,
            source.normalized,
            source.raw_payload_hash,
            cfg.source_mode,
            cfg.adapter_version,
            cfg.llm_mode,
            cfg.llm_api_base_url,
            price_binding(cfg),
            cfg.llm_primary_model,
            cfg.llm_fallback_models,
            cfg.orchestration_mode,
            cfg.tool_mode,
            cfg.auto_response_enabled,
        ]
        stamp = hashlib.sha256(
            json.dumps(basis, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return AutoInvestigateDecision(True, decision.reason, stamp)
