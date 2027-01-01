"""Verdict, risk, context snapshot merge, classification, and transition mixin."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import get_settings
from app.core.errors import (
    ClassificationConflictError,
    DependencyUnavailableError,
    EventNotFoundError,
    ValidationError,
)
from app.core.event_bus import EventBus
from app.db import models as orm
from app.models.agent_io import RiskAssessment
from app.models.enums import ClassificationSource, EventStatus, EventType, FinalVerdict, Severity
from app.models.security_event import EventSummary, SecurityEvent
from app.models.tool_meta import TERMINAL_DISPOSITION_TOOL
from app.models.workflow import TransitionContext, validate_verdict_status
from app.services.classification import (
    CLASSIFICATION_OVERRIDE_KEY,
    TRIAGE_RESULT_KEY,
    apply_event_type_to_triage_payload,
    build_human_classification_override,
)
from app.services.classification_source import (
    EVENT_TYPE_ORM_REWRITE_FAILED_FLAG,
    EVENT_TYPE_ORM_REWRITE_SKIPPED_FLAG,
    ORM_REWRITE_SKIP_HINT,
    ORM_REWRITE_SKIP_HUMAN_HINT,
    OrmEventTypeRewriteOutcome,
    should_skip_orm_event_type_rewrite,
    snapshot_has_human_classification_override,
)
from app.services.context_service import EventContextStore, event_summary_from_security_event
from app.services.degraded_flag_service import DegradedFlagService
from app.services.events.serializers import (
    _CLASSIFICATION_LOCKED_STATUSES,
    _SOCKET_VERDICT,
    StateMachinePort,
    _facade_attr,
    _security_event_from_row,
)

logger = logging.getLogger(__name__)


class EventClassificationOpsMixin:
    """Mutation and classification methods mixed into ``EventService``."""

    _session_factory: async_sessionmaker[AsyncSession]
    _store: EventContextStore
    _bus: EventBus | None
    _state_machine: StateMachinePort | None
    _degraded: DegradedFlagService
    _investigation_intent: Any

    if TYPE_CHECKING:
        async def _admit_publication(
            self, session: AsyncSession, event: orm.SecurityEvent
        ) -> tuple[str, ...]: ...

    async def set_final_verdict(
        self,
        event_id: str,
        verdict: FinalVerdict,
        *,
        operator: str | None = None,
        context: TransitionContext | None = None,
        publication: Any | None = None,
    ) -> SecurityEvent:
        """Sole path for writing ``final_verdict`` + publishing ``final_verdict_updated``."""
        from app.services.agent_publication_service import assert_guard_approved_publication

        assert_guard_approved_publication(operator=operator, publication=publication)
        # ``context`` remains in the public signature for compatibility, but trusted
        # gate projections are always rebuilt below from PostgreSQL.
        _ = context
        async with self._session_factory() as session:
            async with session.begin():
                changed, result, summary = await self.apply_final_verdict_in_session(
                    session,
                    event_id,
                    verdict,
                    operator=operator,
                )

        if changed:
            await self.publish_final_verdict_mutation(
                event_id,
                verdict,
                result=result,
                summary=summary,
            )
        return result


    async def apply_final_verdict_in_session(
        self,
        session: AsyncSession,
        event_id: str,
        verdict: FinalVerdict,
        *,
        operator: str | None = None,
    ) -> tuple[bool, SecurityEvent, EventSummary]:
        """Apply a verdict inside the caller's transaction.

        WorkflowRuntimeService uses this API so the verdict, confidence floor,
        and trusted disposition-only intent commit atomically. After the caller
        commits, you must still invoke one of:

        - ``publish_final_verdict_mutation`` when ``changed`` is True
        - ``sync_event_summary_mutation`` when only non-verdict fields changed
        """
        row = await session.get(
            orm.SecurityEvent,
            event_id,
            with_for_update=True,
        )
        if row is None:
            raise KeyError(f"security_event not found: {event_id}")

        ctx = await self._authoritative_verdict_context(session, event_id)
        validate_verdict_status(verdict, EventStatus(row.status), ctx)

        previous = row.final_verdict
        changed = previous != verdict.value
        if changed:
            row.final_verdict = verdict.value
            if verdict is FinalVerdict.FALSE_POSITIVE:
                from app.services.autonomy_work import reversal

                await reversal(session, event_id, "false_positive")
            row.row_version = int(row.row_version or 1) + 1
            session.add(
                orm.EventAuditLog(
                    event_id=event_id,
                    from_status=row.status,
                    to_status=row.status,
                    operator=operator or "EventService",
                    reason=f"final_verdict:{previous}->{verdict.value}",
                )
            )
            await session.flush()
            await session.refresh(row)

        return (
            changed,
            _facade_attr("_security_event_from_row", _security_event_from_row)(row),
            _facade_attr(
                "event_summary_from_security_event", event_summary_from_security_event
            )(row),
        )


    async def publish_risk_assessment(
        self,
        event_id: str,
        *,
        assessment: RiskAssessment,
        verdict: FinalVerdict,
        operator: str,
        publication: Any,
    ) -> tuple[bool, SecurityEvent, EventSummary]:
        """Atomically persist guard-approved risk fields + final verdict (ISSUE-270)."""
        from app.services.agent_publication_service import assert_guard_approved_publication

        assert_guard_approved_publication(operator=operator, publication=publication)

        score = max(0, min(100, int(assessment.risk_score)))
        conf = max(0.0, min(1.0, float(assessment.confidence)))
        severity = assessment.severity
        factor_names = [f.factor_name for f in assessment.risk_factors]
        risk_payload = assessment.model_dump(mode="json")
        previous_score = 0

        async with self._session_factory() as session:
            async with session.begin():
                previous_score, result, summary = await self._apply_risk_fields_in_session(
                    session,
                    event_id,
                    risk_score=score,
                    severity=severity,
                    confidence=conf,
                    operator=operator,
                    factor_names=factor_names,
                    risk_assessment=risk_payload,
                )
                verdict_changed, result, summary = await self.apply_final_verdict_in_session(
                    session,
                    event_id,
                    verdict,
                    operator=operator,
                )

        await self._sync_event_summary_after_mutation(
            event_id,
            committed_version=result.row_version,
            summary=summary,
        )
        if self._bus is not None:
            payload: dict[str, Any] = {"risk_score": score}
            if previous_score != score:
                payload["previous_score"] = previous_score
            if factor_names:
                payload["factors"] = list(factor_names)
            await self._bus.publish_event(event_id, "risk_updated", payload)

        return verdict_changed, result, summary


    async def _apply_risk_fields_in_session(
        self,
        session: AsyncSession,
        event_id: str,
        *,
        risk_score: int,
        severity: Severity,
        confidence: float,
        operator: str | None = None,
        factor_names: list[str] | None = None,
        risk_assessment: dict[str, Any] | None = None,
    ) -> tuple[int, SecurityEvent, EventSummary]:
        from app.services.risk_verdict_projection import merge_risk_assessment_into_snapshot

        row = await session.get(
            orm.SecurityEvent,
            event_id,
            with_for_update=True,
        )
        if row is None:
            raise KeyError(f"security_event not found: {event_id}")

        previous_score = int(row.risk_score or 0)
        next_severity = severity.value if isinstance(severity, Severity) else str(severity)
        current_snapshot = (
            dict(row.event_context_snapshot)
            if isinstance(row.event_context_snapshot, dict)
            else None
        )
        next_snapshot = current_snapshot
        if isinstance(risk_assessment, dict) and risk_assessment:
            next_snapshot = merge_risk_assessment_into_snapshot(
                current_snapshot, risk_assessment
            )
        # 同一份风险结论是幂等刷新。它不能推进事件证据版本，否则会把调查状态
        # 重置为新版本并掩盖未完成的处置义务。
        unchanged = (
            row.risk_score == risk_score
            and str(row.severity or "") == next_severity
            and row.confidence == confidence
            and row.event_context_snapshot == next_snapshot
        )
        if unchanged:
            return (
                previous_score,
                _facade_attr("_security_event_from_row", _security_event_from_row)(row),
                _facade_attr(
                    "event_summary_from_security_event", event_summary_from_security_event
                )(row),
            )
        row.risk_score = risk_score
        row.severity = next_severity
        row.confidence = confidence
        row.event_context_snapshot = next_snapshot
        if get_settings().probe_autonomy_enabled:
            from app.services.auto_investigate_policy import is_ohos_probe_event
            from app.services.autonomy_work import plan

            if is_ohos_probe_event(row, source_product=None) and not row.closed_at:
                await plan(session, row, {"engine": "risk"})
        row.row_version = int(row.row_version or 1) + 1
        reason_codes = []
        if isinstance(risk_assessment, dict):
            raw_codes = risk_assessment.get("verdict_reason_codes")
            if isinstance(raw_codes, list):
                reason_codes = [str(c) for c in raw_codes[:5] if c is not None]
        audit_reason = (
            f"risk_fields:score={risk_score},severity={row.severity},confidence={confidence:.4f}"
        )
        if risk_assessment and risk_assessment.get("evidence_limited"):
            audit_reason = f"{audit_reason},evidence_limited=true"
        if reason_codes:
            audit_reason = f"{audit_reason},verdict_reason_codes={','.join(reason_codes)}"
        session.add(
            orm.EventAuditLog(
                event_id=event_id,
                from_status=row.status,
                to_status=row.status,
                operator=operator or "RiskAgent",
                reason=audit_reason,
            )
        )
        await session.flush()
        await session.refresh(row)
        return (
            previous_score,
            _facade_attr("_security_event_from_row", _security_event_from_row)(row),
            _facade_attr(
                "event_summary_from_security_event", event_summary_from_security_event
            )(row),
        )


    async def publish_final_verdict_mutation(
        self,
        event_id: str,
        verdict: FinalVerdict,
        *,
        result: SecurityEvent,
        summary: EventSummary,
    ) -> None:
        """Publish mirrors for a verdict mutation after its transaction commits."""
        await self.sync_event_summary_mutation(
            event_id,
            result=result,
            summary=summary,
        )
        if self._bus is not None:
            await self._bus.publish_event(
                event_id,
                "final_verdict_updated",
                {"verdict": _SOCKET_VERDICT[verdict]},
            )


    async def sync_event_summary_mutation(
        self,
        event_id: str,
        *,
        result: SecurityEvent,
        summary: EventSummary,
    ) -> None:
        """Synchronize EventContext after a committed event-row mutation."""
        await self._sync_event_summary_after_mutation(
            event_id,
            committed_version=result.row_version,
            summary=summary,
        )


    async def update_risk_fields(
        self,
        event_id: str,
        *,
        risk_score: int,
        severity: Severity,
        confidence: float,
        operator: str | None = None,
        factor_names: list[str] | None = None,
        risk_assessment: dict[str, Any] | None = None,
        publication: Any | None = None,
    ) -> SecurityEvent:
        """Persist RiskAgent score fields onto ``security_event`` (ISSUE-035).

        Does **not** write ``final_verdict`` — that remains ``set_final_verdict`` only.
        Publishes ``risk_updated`` (locked Socket payload: ``RiskUpdatedPayload``).

        When ``risk_assessment`` is provided, merge it into
        ``event_context_snapshot.risk_assessment`` so list/detail can project
        ``evidence_limited`` / ``scoring_mode`` / ``verdict_reason_codes`` (ISSUE-241).
        """
        from app.services.agent_publication_service import assert_guard_approved_publication

        assert_guard_approved_publication(operator=operator, publication=publication)

        score = max(0, min(100, int(risk_score)))
        conf = max(0.0, min(1.0, float(confidence)))
        previous_score = 0
        async with self._session_factory() as session:
            async with session.begin():
                previous_score, result, summary = await self._apply_risk_fields_in_session(
                    session,
                    event_id,
                    risk_score=score,
                    severity=severity,
                    confidence=conf,
                    operator=operator,
                    factor_names=factor_names,
                    risk_assessment=risk_assessment,
                )

        await self._sync_event_summary_after_mutation(
            event_id,
            committed_version=result.row_version,
            summary=summary,
        )
        if self._bus is not None:
            payload: dict[str, Any] = {"risk_score": score}
            if previous_score != score:
                payload["previous_score"] = previous_score
            if factor_names:
                payload["factors"] = list(factor_names)
            await self._bus.publish_event(event_id, "risk_updated", payload)
        return result


    async def _mark_snapshot_merge_degraded(self, event_id: str, *, reason: str) -> None:
        """Surface durable snapshot merge failures (ISSUE-254 observability)."""
        try:
            await self._degraded.set_flag(
                event_id,
                "event_context_snapshot_merge_failed",
                reason[:240],
                writer="EventService",
            )
        except Exception:
            logger.debug(
                "failed to set snapshot merge degraded flag event_id=%s",
                event_id,
                exc_info=True,
            )


    async def merge_evidence_context_snapshot(
        self,
        event_id: str,
        evidence_output: Any,
    ) -> None:
        """Merge bounded evidence summary into ``event_context_snapshot`` (ISSUE-254)."""
        from app.services.event_context_snapshot_projection import (
            merge_evidence_summary_into_snapshot,
        )

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    row = await session.get(
                        orm.SecurityEvent,
                        event_id,
                        with_for_update=True,
                    )
                    if row is None:
                        return
                    payload = (
                        evidence_output.model_dump(mode="json")
                        if hasattr(evidence_output, "model_dump")
                        else evidence_output
                    )
                    if not isinstance(payload, dict):
                        return
                    row.event_context_snapshot = merge_evidence_summary_into_snapshot(
                        (
                            dict(row.event_context_snapshot)
                            if isinstance(row.event_context_snapshot, dict)
                            else None
                        ),
                        payload,
                    )
                    await session.flush()
        except Exception as exc:
            logger.warning(
                "merge_evidence_context_snapshot failed event_id=%s",
                event_id,
                exc_info=True,
            )
            await self._mark_snapshot_merge_degraded(
                event_id, reason=f"evidence:{type(exc).__name__}"
            )


    async def merge_storyline_context_snapshot(
        self,
        event_id: str,
        storyline: Any,
    ) -> None:
        """Merge bounded storyline summary into ``event_context_snapshot`` (ISSUE-254)."""
        from app.services.event_context_snapshot_projection import (
            merge_storyline_summary_into_snapshot,
        )

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    row = await session.get(
                        orm.SecurityEvent,
                        event_id,
                        with_for_update=True,
                    )
                    if row is None:
                        return
                    payload = (
                        storyline.model_dump(mode="json")
                        if hasattr(storyline, "model_dump")
                        else storyline
                    )
                    if not isinstance(payload, dict):
                        return
                    row.event_context_snapshot = merge_storyline_summary_into_snapshot(
                        (
                            dict(row.event_context_snapshot)
                            if isinstance(row.event_context_snapshot, dict)
                            else None
                        ),
                        payload,
                    )
                    await session.flush()
        except Exception as exc:
            logger.warning(
                "merge_storyline_context_snapshot failed event_id=%s",
                event_id,
                exc_info=True,
            )
            await self._mark_snapshot_merge_degraded(
                event_id, reason=f"storyline:{type(exc).__name__}"
            )


    async def merge_report_generated_context_snapshot(
        self,
        event_id: str,
        generated: bool,
    ) -> None:
        """Persist ``report_generated`` onto the durable snapshot (ISSUE-254)."""
        from app.services.event_context_snapshot_projection import (
            merge_report_generated_into_snapshot,
        )

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    row = await session.get(
                        orm.SecurityEvent,
                        event_id,
                        with_for_update=True,
                    )
                    if row is None:
                        return
                    row.event_context_snapshot = merge_report_generated_into_snapshot(
                        (
                            dict(row.event_context_snapshot)
                            if isinstance(row.event_context_snapshot, dict)
                            else None
                        ),
                        generated,
                    )
                    await session.flush()
        except Exception as exc:
            logger.warning(
                "merge_report_generated_context_snapshot failed event_id=%s",
                event_id,
                exc_info=True,
            )
            await self._mark_snapshot_merge_degraded(
                event_id, reason=f"report_generated:{type(exc).__name__}"
            )


    async def merge_report_quality_context_snapshot(
        self,
        event_id: str,
        report_quality: str,
    ) -> None:
        """Persist ``report_quality`` onto the durable snapshot (ISSUE-348)."""
        from app.services.event_context_snapshot_projection import (
            merge_report_quality_into_snapshot,
        )

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    row = await session.get(
                        orm.SecurityEvent,
                        event_id,
                        with_for_update=True,
                    )
                    if row is None:
                        return
                    row.event_context_snapshot = merge_report_quality_into_snapshot(
                        (
                            dict(row.event_context_snapshot)
                            if isinstance(row.event_context_snapshot, dict)
                            else None
                        ),
                        report_quality,
                    )
                    await session.flush()
        except Exception as exc:
            logger.warning(
                "merge_report_quality_context_snapshot failed event_id=%s",
                event_id,
                exc_info=True,
            )
            await self._mark_snapshot_merge_degraded(
                event_id, reason=f"report_quality:{type(exc).__name__}"
            )


    async def merge_analysis_only_complete_context_snapshot(
        self,
        event_id: str,
        complete: bool,
    ) -> None:
        """Persist ``analysis_only_complete`` onto the durable snapshot (ISSUE-266)."""
        from app.services.event_context_snapshot_projection import (
            merge_analysis_only_complete_into_snapshot,
        )

        try:
            async with self._session_factory() as session:
                async with session.begin():
                    row = await session.get(
                        orm.SecurityEvent,
                        event_id,
                        with_for_update=True,
                    )
                    if row is None:
                        return
                    row.event_context_snapshot = merge_analysis_only_complete_into_snapshot(
                        (
                            dict(row.event_context_snapshot)
                            if isinstance(row.event_context_snapshot, dict)
                            else None
                        ),
                        complete,
                    )
                    await session.flush()
        except Exception as exc:
            logger.warning(
                "merge_analysis_only_complete_context_snapshot failed event_id=%s",
                event_id,
                exc_info=True,
            )
            await self._mark_snapshot_merge_degraded(
                event_id, reason=f"analysis_only_complete:{type(exc).__name__}"
            )


    async def update_classification(
        self,
        event_id: str,
        *,
        event_type: EventType,
        reason: str,
        operator: str,
        reinvestigate: bool = False,
    ) -> SecurityEvent:
        """Persist analyst event_type override with audit + human marker (ISSUE-209).

        Writes:
        - ``security_event.event_type``
        - ``EventAuditLog`` (same status, classification reason)
        - durable ``classification_override`` in context store + snapshot mirror
        """
        cleaned_reason = (reason or "").strip()
        if not cleaned_reason:
            raise ValidationError(
                "classification reason is required",
                error_code="validation_error",
                details={"field": "reason"},
            )
        if not isinstance(event_type, EventType):
            try:
                event_type = EventType(str(event_type))
            except ValueError as exc:
                raise ValidationError(
                    f"illegal event_type: {event_type!r}",
                    error_code="validation_error",
                    details={"field": "event_type"},
                ) from exc

        now = datetime.now(UTC)
        async with self._session_factory() as session:
            async with session.begin():
                row = await session.get(
                    orm.SecurityEvent,
                    event_id,
                    with_for_update=True,
                )
                if row is None:
                    raise EventNotFoundError(
                        f"event {event_id} not found",
                        details={"event_id": event_id},
                    )
                current_status = EventStatus(row.status)
                if current_status in _CLASSIFICATION_LOCKED_STATUSES:
                    raise ClassificationConflictError(
                        "classification cannot change while response execution "
                        "or verification is active; wait for the stage to finish "
                        "or abort/complete the current disposition first",
                        details={
                            "event_id": event_id,
                            "status": current_status.value,
                            "locked_statuses": sorted(
                                s.value for s in _CLASSIFICATION_LOCKED_STATUSES
                            ),
                        },
                    )

                previous_type = str(row.event_type)
                new_type = event_type.value
                override = build_human_classification_override(
                    event_type=new_type,
                    reason=cleaned_reason,
                    operator=operator,
                    previous_event_type=previous_type,
                    updated_at=now.isoformat(),
                    reinvestigate=reinvestigate,
                )
                row.event_type = new_type
                row.row_version = int(row.row_version or 1) + 1
                snapshot = (
                    dict(row.event_context_snapshot)
                    if isinstance(row.event_context_snapshot, dict)
                    else {}
                )
                snapshot[CLASSIFICATION_OVERRIDE_KEY] = override
                triage_synced = False
                snap_triage, triage_changed = apply_event_type_to_triage_payload(
                    snapshot.get(TRIAGE_RESULT_KEY),
                    new_type,
                )
                if triage_changed and isinstance(snap_triage, dict):
                    snapshot[TRIAGE_RESULT_KEY] = snap_triage
                    triage_synced = True
                row.event_context_snapshot = snapshot
                audit_reason = (
                    f"classification_override:{previous_type}->{new_type}: {cleaned_reason}"
                )
                if triage_synced:
                    audit_reason = f"{audit_reason}; triage_result_event_type_synced"
                session.add(
                    orm.EventAuditLog(
                        event_id=event_id,
                        from_status=row.status,
                        to_status=row.status,
                        operator=operator,
                        reason=audit_reason,
                    )
                )
                await session.flush()
                await session.refresh(row)
                if previous_type != new_type:
                    from app.services.approval_engine import expire_pending_reviews

                    await expire_pending_reviews(session, event_id)
                intent_ids = (
                    await self._admit_publication(session, row)
                    if previous_type != new_type and not reinvestigate
                    else ()
                )
                result = _security_event_from_row(row)
                summary = event_summary_from_security_event(row)

        if intent_ids and self._investigation_intent is not None:
            self._investigation_intent.schedule_dispatch(
                event_id=event_id, intent_id=intent_ids[0], trigger="ingest"
            )
        await self._sync_event_summary_after_mutation(
            event_id,
            committed_version=result.row_version,
            summary=summary,
        )
        # Persist human marker as a first-class EventContext field.
        try:
            await self._store.set(event_id, "classification_override", override)
        except Exception:
            logger.warning(
                "classification_override context write failed event_id=%s",
                event_id,
                exc_info=True,
            )
        # Keep ResponseAgent rule selection aligned when reinvestigate is skipped.
        try:
            triage = await self._store.get(event_id, TRIAGE_RESULT_KEY)
            updated_triage, triage_changed = apply_event_type_to_triage_payload(
                triage,
                new_type,
            )
            if triage_changed and updated_triage is not None:
                await self._store.set(event_id, TRIAGE_RESULT_KEY, updated_triage)
        except Exception:
            logger.warning(
                "triage_result event_type sync failed event_id=%s",
                event_id,
                exc_info=True,
            )
        if self._bus is not None:
            await self._bus.publish_event(
                event_id,
                "classification_updated",
                {
                    "event_type": new_type,
                    "previous_event_type": previous_type,
                    "classification_source": ClassificationSource.HUMAN.value,
                    "reinvestigate": bool(reinvestigate),
                },
            )
        return result


    async def rewrite_event_type_from_triage(
        self,
        event_id: str,
        *,
        event_type: EventType | str,
        operator: str = "TriageAgent",
    ) -> OrmEventTypeRewriteOutcome:
        """Rewrite ORM ``event_type`` to match triage_result (ISSUE-211).

        Called after triage successfully persists ``triage_result``. Never raises
        to the investigation main path: lock / gate / missing / I/O failures
        return an outcome and record audit + degraded when appropriate.
        """
        settings = get_settings()
        if not bool(settings.triage_rewrite_event_type):
            return OrmEventTypeRewriteOutcome.SKIPPED_GATE

        if isinstance(event_type, EventType):
            new_type = event_type.value
        else:
            try:
                new_type = EventType(str(event_type)).value
            except ValueError:
                logger.warning(
                    "triage ORM rewrite skipped: illegal event_type=%r event_id=%s",
                    event_type,
                    event_id,
                )
                return OrmEventTypeRewriteOutcome.FAILED

        try:
            previous_type: str | None = None
            current_status: EventStatus | None = None
            result: SecurityEvent | None = None
            summary: EventSummary | None = None
            applied = False
            skipped_human = False

            async with self._session_factory() as session:
                async with session.begin():
                    row = await session.get(
                        orm.SecurityEvent,
                        event_id,
                        with_for_update=True,
                    )
                    if row is None:
                        return OrmEventTypeRewriteOutcome.SKIPPED_MISSING

                    current_status = EventStatus(row.status)
                    previous_type = str(row.event_type)
                    snapshot = (
                        dict(row.event_context_snapshot)
                        if isinstance(row.event_context_snapshot, dict)
                        else None
                    )

                    if should_skip_orm_event_type_rewrite(current_status):
                        session.add(
                            orm.EventAuditLog(
                                event_id=event_id,
                                from_status=row.status,
                                to_status=row.status,
                                operator=operator,
                                reason=(
                                    f"event_type_orm_rewrite_skipped:"
                                    f"{previous_type}->{new_type}: {ORM_REWRITE_SKIP_HINT}"
                                ),
                            )
                        )
                        await session.flush()
                    elif (
                        snapshot_has_human_classification_override(snapshot)
                        and previous_type != new_type
                    ):
                        # Never clobber ISSUE-209 human PATCH on the list column.
                        skipped_human = True
                        session.add(
                            orm.EventAuditLog(
                                event_id=event_id,
                                from_status=row.status,
                                to_status=row.status,
                                operator=operator,
                                reason=(
                                    f"event_type_orm_rewrite_skipped_human:"
                                    f"{previous_type}->{new_type}: "
                                    f"{ORM_REWRITE_SKIP_HUMAN_HINT}"
                                ),
                            )
                        )
                        await session.flush()
                    elif previous_type == new_type:
                        return OrmEventTypeRewriteOutcome.NOOP
                    else:
                        row.event_type = new_type
                        row.row_version = int(row.row_version or 1) + 1
                        session.add(
                            orm.EventAuditLog(
                                event_id=event_id,
                                from_status=row.status,
                                to_status=row.status,
                                operator=operator,
                                reason=(f"event_type_orm_rewrite:{previous_type}->{new_type}"),
                            )
                        )
                        await session.flush()
                        await session.refresh(row)
                        result = _security_event_from_row(row)
                        summary = event_summary_from_security_event(row)
                        applied = True

            if current_status is not None and should_skip_orm_event_type_rewrite(current_status):
                try:
                    await self._degraded.set_flag(
                        event_id,
                        EVENT_TYPE_ORM_REWRITE_SKIPPED_FLAG,
                        ORM_REWRITE_SKIP_HINT,
                        writer="EventService",
                    )
                except Exception:
                    logger.warning(
                        "failed to set %s for event_id=%s",
                        EVENT_TYPE_ORM_REWRITE_SKIPPED_FLAG,
                        event_id,
                        exc_info=True,
                    )
                return OrmEventTypeRewriteOutcome.SKIPPED_LOCKED

            if skipped_human:
                return OrmEventTypeRewriteOutcome.SKIPPED_HUMAN

            if applied and result is not None and summary is not None:
                await self._sync_event_summary_after_mutation(
                    event_id,
                    committed_version=result.row_version,
                    summary=summary,
                )
                if self._bus is not None:
                    await self._bus.publish_event(
                        event_id,
                        "event_type_rewritten",
                        {
                            "event_type": new_type,
                            "previous_event_type": previous_type,
                            "operator": operator,
                        },
                    )
                return OrmEventTypeRewriteOutcome.APPLIED

            return OrmEventTypeRewriteOutcome.NOOP
        except Exception:
            logger.warning(
                "triage ORM event_type rewrite failed event_id=%s",
                event_id,
                exc_info=True,
            )
            try:
                async with self._session_factory() as session:
                    async with session.begin():
                        session.add(
                            orm.EventAuditLog(
                                event_id=event_id,
                                from_status=None,
                                to_status=None,
                                operator=operator,
                                reason=f"event_type_orm_rewrite_failed:{new_type}",
                            )
                        )
            except Exception:
                logger.warning(
                    "audit write for ORM rewrite failure also failed event_id=%s",
                    event_id,
                    exc_info=True,
                )
            try:
                await self._degraded.set_flag(
                    event_id,
                    EVENT_TYPE_ORM_REWRITE_FAILED_FLAG,
                    True,
                    writer="EventService",
                )
            except Exception:
                logger.warning(
                    "failed to set %s for event_id=%s",
                    EVENT_TYPE_ORM_REWRITE_FAILED_FLAG,
                    event_id,
                    exc_info=True,
                )
            return OrmEventTypeRewriteOutcome.FAILED


    async def transition_status(
        self,
        event_id: str,
        target: EventStatus,
        *,
        context: TransitionContext | None = None,
        operator: str | None = None,
        reason: str | None = None,
    ) -> SecurityEvent:
        """Delegate status change to StateMachineService (ISSUE-037).

        EventService never writes ``security_event.status`` itself.  All
        validation — including the CLOSED writeback gate — happens inside
        ``StateMachineService.transition()`` under ``SELECT … FOR UPDATE``.
        No pre-validation is done here; the single authoritative path avoids
        TOCTOU windows, duplicate DB queries, and stale context projections.
        """
        if self._state_machine is None:
            raise DependencyUnavailableError(
                "StateMachineService is required for status transitions",
                details={"event_id": event_id, "target": target.value},
            )
        return await self._state_machine.transition(
            event_id,
            target,
            context=context,
            operator=operator,
            reason=reason,
        )


    async def _sync_event_summary_after_mutation(
        self,
        event_id: str,
        *,
        committed_version: int,
        summary: EventSummary,
    ) -> None:
        """Sync Context, then reconcile if a newer event commit won the race."""
        context_result = await self._store.set(event_id, "event", summary)
        redis_ok = context_result.redis_ok

        # Another transaction may commit after this caller releases its row lock
        # but before this Context write. Re-read PG and make the newest row win.
        async with self._session_factory() as session:
            latest = await session.get(orm.SecurityEvent, event_id)
        if latest is not None and int(latest.row_version or 1) != committed_version:
            latest_result = await self._store.set(
                event_id,
                "event",
                event_summary_from_security_event(latest),
            )
            redis_ok = redis_ok and latest_result.redis_ok

        if not redis_ok:
            logger.warning(
                "Redis context event sync failed for event_id=%s; marking degraded",
                event_id,
            )
            await self._degraded.set_flag(
                event_id,
                "redis_context_unavailable",
                True,
                writer="EventService",
            )


    async def _authoritative_verdict_context(
        self, session: AsyncSession, event_id: str
    ) -> TransitionContext:
        """Build trusted verdict gates from PostgreSQL, never caller input."""
        journal_value = await session.scalar(
            select(orm.EventContextJournal.value)
            .where(
                orm.EventContextJournal.event_id == event_id,
                orm.EventContextJournal.field_name == "disposition_only_intent",
            )
            .order_by(orm.EventContextJournal.version.desc())
            .limit(1)
        )
        if isinstance(journal_value, dict) and set(journal_value) == {"_scalar"}:
            journal_value = journal_value["_scalar"]
        disposition_only_intent = journal_value is True

        current_revision = await session.scalar(
            select(func.max(orm.Action.plan_revision)).where(orm.Action.event_id == event_id)
        )
        response_actions: list[orm.Action] = []
        if current_revision is not None:
            response_actions = list(
                (
                    await session.scalars(
                        select(orm.Action).where(
                            orm.Action.event_id == event_id,
                            orm.Action.plan_revision == current_revision,
                            orm.Action.action_category == "response",
                            orm.Action.superseded_by_revision.is_(None),
                        )
                    )
                ).all()
            )

        response_actions_are_disposition_only: bool | None = None
        has_entity_side_effect_actions = False
        if response_actions:
            response_actions_are_disposition_only = all(
                action.tool_name == TERMINAL_DISPOSITION_TOOL for action in response_actions
            )
            has_entity_side_effect_actions = any(
                action.tool_name != TERMINAL_DISPOSITION_TOOL for action in response_actions
            )

        return TransitionContext(
            disposition_only_intent=disposition_only_intent,
            response_actions_are_disposition_only=response_actions_are_disposition_only,
            has_entity_side_effect_actions=has_entity_side_effect_actions,
        )

