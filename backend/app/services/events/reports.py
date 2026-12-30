"""Investigation report and response-plan action persistence mixin."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.contracts import get_parameter_view_port
from app.core.errors import ValidationError
from app.core.event_bus import EventBus
from app.db import models as orm
from app.models.action import Action
from app.models.agent_io import ResponsePlan
from app.models.enums import FinalVerdict, Severity
from app.models.ids import new_action_id
from app.models.report import (
    InvestigationReport,
    observability_from_sections,
    stamp_report_observability_in_sections,
)
from app.services.context_service import EventContextStore, append_context_journal_in_session


class EventReportMixin:
    """Report and action sync methods mixed into ``EventService``."""

    _session_factory: async_sessionmaker[AsyncSession]
    _store: EventContextStore
    _bus: EventBus | None

    async def upsert_report(
        self,
        report: InvestigationReport,
    ) -> InvestigationReport:
        """Idempotent upsert of InvestigationReport by stable ``report_id`` (ISSUE-036).

        ISSUE-212: persists ``report_quality`` as stamped by the caller. Complete→
        degraded refusal (HTTP 409) is enforced only on ``POST /report``, not here,
        so ReportAgent / graph regeneration can honestly rewrite quality grades.
        """
        async with self._session_factory() as session:
            async with session.begin():
                return await self._upsert_report_in_session(session, report)


    async def publish_investigation_report(
        self,
        report: InvestigationReport,
        *,
        plan_revision: int = 1,
        operator: str,
        publication: Any,
    ) -> InvestigationReport:
        """Atomically persist guard-approved report + generate_report action (ISSUE-270)."""
        from app.services.agent_publication_service import (
            assert_guard_approved_publication,
            generate_report_action_fingerprint,
        )

        assert_guard_approved_publication(operator=operator, publication=publication)

        now = datetime.now(UTC)
        fingerprint = generate_report_action_fingerprint(report.event_id, plan_revision)
        async with self._session_factory() as session:
            async with session.begin():
                persisted = await self._upsert_report_in_session(session, report)
                existing = await session.scalar(
                    select(orm.Action).where(orm.Action.action_fingerprint == fingerprint)
                )
                if existing is not None:
                    existing.status = "success"
                    existing.executed_at = now
                    existing.updated_at = now
                    existing.reason = "报告自动生成"
                    await session.flush()
                else:
                    session.add(
                        orm.Action(
                            action_id=new_action_id(),
                            event_id=report.event_id,
                            plan_revision=int(plan_revision),
                            action_fingerprint=fingerprint,
                            action_category="system",
                            action_name="generate_report",
                            tool_name="generate_report",
                            action_level="l0",
                            target_type="system",
                            target="system",
                            parameters={},
                            status="success",
                            auto_execute=True,
                            reason="报告自动生成",
                            impact_assessment=None,
                            execution_owner=None,
                            writeback_required=False,
                            writeback_applicable=False,
                            writeback_readiness="not_required",
                            writeback_status=None,
                            executed_at=now,
                            source_action_id=None,
                        )
                    )
                    await session.flush()
        return persisted


    async def _upsert_report_in_session(
        self,
        session: AsyncSession,
        report: InvestigationReport,
    ) -> InvestigationReport:
        from app.services.report_quality import report_quality_from_row

        now = datetime.now(UTC)
        stamped_sections = stamp_report_observability_in_sections(
            report.sections,
            warnings=list(report.warnings),
            error_detail=report.error_detail,
        )
        sections_payload = [section.model_dump(mode="json") for section in stamped_sections]
        quality_value = (
            report.report_quality.value
            if hasattr(report.report_quality, "value")
            else str(report.report_quality or "complete")
        )
        row = await session.get(
            orm.Report,
            report.report_id,
            with_for_update=True,
        )
        if row is None:
            row = orm.Report(
                report_id=report.report_id,
                event_id=report.event_id,
                title=report.title,
                summary=report.summary,
                sections=sections_payload,
                final_verdict=report.final_verdict.value,
                risk_score=int(report.risk_score),
                severity=report.severity.value,
                version=1,
                generated_by=report.generated_by,
                report_quality=quality_value,
                generated_at=report.generated_at or now,
                updated_at=now,
            )
            session.add(row)
        else:
            if row.event_id != report.event_id:
                raise ValidationError(
                    "report_id already bound to a different event_id",
                    details={
                        "report_id": report.report_id,
                        "existing_event_id": row.event_id,
                        "incoming_event_id": report.event_id,
                    },
                )
            row.title = report.title
            row.summary = report.summary
            row.sections = sections_payload
            row.final_verdict = report.final_verdict.value
            row.risk_score = int(report.risk_score)
            row.severity = report.severity.value
            row.version = int(row.version or 1) + 1
            row.generated_by = report.generated_by
            row.report_quality = quality_value
            if report.generated_at is not None:
                row.generated_at = report.generated_at
            row.updated_at = now
        await session.flush()
        await session.refresh(row)
        return InvestigationReport(
            report_id=row.report_id,
            event_id=row.event_id,
            title=row.title,
            summary=row.summary,
            sections=stamped_sections,
            final_verdict=FinalVerdict(row.final_verdict),
            risk_score=int(row.risk_score),
            severity=Severity(row.severity),
            version=int(row.version),
            generated_by=row.generated_by,
            generated_at=row.generated_at,
            updated_at=row.updated_at,
            warnings=list(report.warnings),
            error_detail=report.error_detail,
            report_quality=report_quality_from_row(getattr(row, "report_quality", None)),
        )


    async def get_report(
        self,
        *,
        report_id: str | None = None,
        event_id: str | None = None,
    ) -> InvestigationReport | None:
        """Load a persisted report by ``report_id`` or ``event_id``."""
        if report_id is None and event_id is None:
            raise ValidationError("get_report requires report_id or event_id")
        async with self._session_factory() as session:
            row: orm.Report | None = None
            if report_id is not None:
                row = await session.get(orm.Report, report_id)
            elif event_id is not None:
                row = await session.scalar(
                    select(orm.Report)
                    .where(orm.Report.event_id == event_id)
                    .order_by(orm.Report.updated_at.desc())
                    .limit(1)
                )
            if row is None:
                return None
            from app.models.report import ReportSection
            from app.services.report_quality import report_quality_from_row

            frozen = await session.scalar(
                select(orm.SecurityEvent.raw_alert_snapshot).where(
                    orm.SecurityEvent.event_id == row.event_id
                )
            )
            sections = [ReportSection.model_validate(item) for item in (row.sections or [])]
            title, summary = row.title, row.summary
            pv = get_parameter_view_port()
            if pv.is_parameter(frozen):
                title = pv.safe_derived(title, frozen)
                summary = pv.safe_derived(summary, frozen)
                for section in sections:
                    section.title = pv.safe_derived(section.title, frozen)
                    section.content = pv.safe_derived(section.content, frozen)
                    section.data = pv.safe_derived(section.data, frozen)
            warnings, error_detail = observability_from_sections(sections)
            return InvestigationReport(
                report_id=row.report_id,
                event_id=row.event_id,
                title=title,
                summary=summary,
                sections=sections,
                final_verdict=FinalVerdict(row.final_verdict),
                risk_score=int(row.risk_score),
                severity=Severity(row.severity),
                version=int(row.version),
                generated_by=row.generated_by,
                generated_at=row.generated_at,
                updated_at=row.updated_at,
                warnings=warnings,
                error_detail=error_detail,
                report_quality=report_quality_from_row(getattr(row, "report_quality", None)),
            )


    async def upsert_generate_report_action(
        self,
        event_id: str,
        *,
        plan_revision: int = 1,
    ) -> str:
        """Idempotent system Action for local report generation (ISSUE-036)."""
        now = datetime.now(UTC)
        material = f"{event_id}|{int(plan_revision)}|generate_report|system|system||immediate|"
        fingerprint = hashlib.sha256(material.encode("utf-8")).hexdigest()
        async with self._session_factory() as session:
            async with session.begin():
                existing = await session.scalar(
                    select(orm.Action).where(orm.Action.action_fingerprint == fingerprint)
                )
                if existing is not None:
                    existing.status = "success"
                    existing.executed_at = now
                    existing.updated_at = now
                    existing.reason = "报告自动生成"
                    await session.flush()
                    return existing.action_id

                action_id = new_action_id()
                session.add(
                    orm.Action(
                        action_id=action_id,
                        event_id=event_id,
                        plan_revision=int(plan_revision),
                        action_fingerprint=fingerprint,
                        action_category="system",
                        action_name="generate_report",
                        tool_name="generate_report",
                        action_level="l0",
                        target_type="system",
                        target="system",
                        parameters={},
                        status="success",
                        auto_execute=True,
                        reason="报告自动生成",
                        impact_assessment=None,
                        execution_owner=None,
                        writeback_required=False,
                        writeback_applicable=False,
                        writeback_readiness="not_required",
                        writeback_status=None,
                        executed_at=now,
                        source_action_id=None,
                    )
                )
                await session.flush()
                return action_id


    async def upsert_response_plan_actions(
        self,
        event_id: str,
        *,
        plan_revision: int,
        actions: list[Action],
        response_plan: ResponsePlan | None = None,
    ) -> list[Action]:
        """Idempotent upsert of ResponsePlan actions by ``action_fingerprint`` (ISSUE-057)."""
        from app.agents.response_agent import _upsert_action_row

        persisted: list[Action] = []
        async with self._session_factory() as session:
            async with session.begin():
                for action in actions:
                    if action.event_id != event_id:
                        raise ValidationError(
                            "action.event_id mismatch",
                            details={"expected": event_id, "actual": action.event_id},
                        )
                    action_id = await _upsert_action_row(session, action)
                    persisted.append(action.model_copy(update={"action_id": action_id}))
                if response_plan is not None:
                    await append_context_journal_in_session(
                        session,
                        event_id,
                        "response_plan",
                        response_plan.model_dump(mode="json"),
                    )
        return persisted


    async def supersede_undeployed_deferred(
        self,
        event_id: str,
        *,
        old_revision: int,
        new_revision: int,
    ) -> int:
        """Mark undeployed deferred actions SUPERSEDED when replanning (ISSUE-057)."""
        from app.agents.response_agent import _supersede_undeployed_deferred

        async with self._session_factory() as session:
            async with session.begin():
                return await _supersede_undeployed_deferred(
                    session,
                    event_id=event_id,
                    old_revision=int(old_revision),
                    new_revision=int(new_revision),
                )

