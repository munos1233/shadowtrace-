"""ReportAgent: 15-section investigation report (ISSUE-036).

Maps to the locked ``InvestigationReport`` model (ISSUE-002):
markdown is derived from section contents; JSON is the structured sections
payload; ``content_sha256`` is published on EventBus and stored in
``appendix_index.data`` (not a first-class model field).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from celery.exceptions import SoftTimeLimitExceeded
from jinja2 import Environment, FileSystemLoader, select_autoescape

from app.agents.base import BaseAgent
from app.agents.prompts.report_prompt import (
    ReportGenerateLLMResponse,
    _drop_schema_echo,
    build_report_messages,
)
from app.agents.report_llm_failure import llm_failure_metadata
from app.agents.report_section_builder import (
    ACTIONS_STATUS_SUMMARY_LABEL,
    DECISION_BRIEF_LABEL,
    EVIDENCE_LIMITED_REASON_LABEL,
    EVIDENCE_SUMMARY_LABEL,
    INVESTIGATION_LIMITATION_HEADER,
    SECTION_KEYS,
    SECTION_SPECS,
    SECTION_TITLES,
    SOURCE_SUMMARY_LABEL,
    ReportSectionBuilder,
)
from app.agents.triage_risk_consistency import (
    INCONSISTENCY_DISCLOSURE_HEADER,
    should_flag_triage_risk_inconsistency,
)
from app.core.errors import LLMError
from app.core.llm.scenario_context import resolve_llm_scenario_id
from app.models.agent_io import ReportAgentInput, ReportPhaseStatus, TriageResult
from app.models.detection_context_snapshot import DetectionContextSnapshot
from app.models.enums import (
    ActionCategory,
    ActionLevel,
    ActionStatus,
    FinalVerdict,
    WritebackReadiness,
)
from app.models.ids import new_action_id, report_id_for_event
from app.models.report import InvestigationReport, ReportSection

if TYPE_CHECKING:
    from app.services.agent_publication_service import AgentPublicationService

logger = logging.getLogger(__name__)

GENERATED_BY_LLM = "llm"
GENERATED_BY_TEMPLATE = "template"
LLM_TIMEOUT_SECONDS = 30.0
# 15-chapter reports with max_tokens=8192 routinely exceed the global LLM
# default (30s / overlay 120s). Floor only applies when DI omits timeout.
MIN_REPORT_LLM_TIMEOUT_SECONDS = 180.0
# ISSUE-358: partial LLM sections may merge. This trio only stamps
# ``generated_by=llm``; it does not replace ISSUE-212 chapter-content checks.
CORE_LLM_SECTION_KEYS: tuple[str, ...] = (
    "overview",
    "executed_actions",
    "verification_results",
)
LLM_FALLBACK_PARTIAL_SECTIONS = "partial_sections"

# Template lines that LLM merge must preserve (ISSUE-104 investigation limits).
_OVERVIEW_MERGE_PREFIXES = (
    f"{DECISION_BRIEF_LABEL}:",
    f"{EVIDENCE_SUMMARY_LABEL}:",
    f"{EVIDENCE_LIMITED_REASON_LABEL}:",
    f"{ACTIONS_STATUS_SUMMARY_LABEL}:",
    "decision_summary:",
    "fp_",
    "human_escalation:",
    "triage_degraded:",
    "triage_degradation_reason:",
    "triage_risk_inconsistency:",
    "entity_rejection_",
    "- title=",
    "- alert_type=",
    "- description=",
    "- severity=",
    "- normalized.",
)
_OVERVIEW_MERGE_CONTAINS = (
    INVESTIGATION_LIMITATION_HEADER,
    INCONSISTENCY_DISCLOSURE_HEADER,
    SOURCE_SUMMARY_LABEL,
    "evidence_gaps:",
    "gap:",
    "evidence_limited:",
)
_EVIDENCE_LIMITED_MERGE_PREFIXES = (
    f"{EVIDENCE_SUMMARY_LABEL}:",
    f"{EVIDENCE_LIMITED_REASON_LABEL}:",
    "调查限制",
    SOURCE_SUMMARY_LABEL,
    "evidence_gaps:",
    "gap:",
    "attack_storyline_limitation",
    "- title=",
    "- alert_type=",
    "- description=",
    "- severity=",
    "- normalized.",
)
_ACTIONS_MERGE_PREFIXES = (f"{ACTIONS_STATUS_SUMMARY_LABEL}:",)
_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
_CITATION_TOKEN_RE = re.compile(r"\bcit-[A-Za-z0-9_-]+\b")


def _known_citation_ids(rag: dict[str, Any] | None) -> set[str]:
    if not isinstance(rag, dict):
        return set()
    return {
        str(item.get("citation_id"))
        for item in (rag.get("citations") or [])
        if isinstance(item, dict) and item.get("citation_id")
    }


def drop_unknown_citation_tokens(text: str, known: set[str]) -> str:
    """Remove invented ``cit-`` tokens so OutputGuard citation_present can pass."""

    def _keep(match: re.Match[str]) -> str:
        token = match.group(0)
        return token if token in known else ""

    return _CITATION_TOKEN_RE.sub(_keep, text)


def _is_llm_timeout_failure(exc: BaseException) -> bool:
    """True when the LLM call was cut off — not a candidate for template success."""
    if isinstance(exc, TimeoutError):
        return True
    return str(llm_failure_metadata(exc).get("error_code") or "") == "llm_timeout"


class ReportAgent(BaseAgent[ReportAgentInput, InvestigationReport]):
    """Generate, persist, and publish a 15-section investigation report."""

    agent_name = "report_agent"

    def __init__(
        self,
        *,
        llm_client: Any | None = None,
        tool_executor: Any | None = None,
        working_memory: Any | None = None,
        budget_service: Any | None = None,
        output_guard: Any | None = None,
        trace_service: Any | None = None,
        audit_service: Any | None = None,
        event_bus: Any | None = None,
        event_service: Any | None = None,
        publication_service: AgentPublicationService | None = None,
        detection_context_service: Any | None = None,
        section_builder: ReportSectionBuilder | None = None,
        scenario_id: str | None = None,
        llm_timeout_seconds: float | None = None,
    ) -> None:
        # Durable publish without a guard is forbidden (ISSUE-270). When callers
        # wire event_service / publication_service but omit output_guard, install
        # a default ENFORCE guard so ``_apply_guardrails`` cannot no-op.
        if output_guard is None and (publication_service is not None or event_service is not None):
            from app.core.guardrails import OutputGuard

            output_guard = OutputGuard()
        super().__init__(
            llm_client=llm_client,
            tool_executor=tool_executor,
            working_memory=working_memory,
            budget_service=budget_service,
            output_guard=output_guard,
            trace_service=trace_service,
            audit_service=audit_service,
            event_bus=event_bus,
        )
        self.event_service = event_service
        self.publication_service = publication_service
        self.detection_context_service = detection_context_service
        self.section_builder = section_builder or ReportSectionBuilder()
        self.scenario_id = scenario_id
        if llm_timeout_seconds is None:
            try:
                from app.core.config import get_settings

                configured = float(get_settings().llm_timeout_seconds)
            except Exception:
                configured = LLM_TIMEOUT_SECONDS
            llm_timeout_seconds = max(configured, MIN_REPORT_LLM_TIMEOUT_SECONDS)
        self.llm_timeout_seconds = float(llm_timeout_seconds)
        self.last_content_sha256: str | None = None
        self.last_report_markdown: str | None = None
        self._trace_fallback_detail: str | None = None
        self._jinja = Environment(
            loader=FileSystemLoader(str(_TEMPLATE_DIR)),
            autoescape=select_autoescape(enabled_extensions=()),
            trim_blocks=True,
            lstrip_blocks=True,
        )

    async def _record_trace(
        self,
        *,
        input: ReportAgentInput,
        output: InvestigationReport | None,
        status: str,
        started_at: datetime,
        completed_at: datetime | None,
        error_detail: str | None = None,
    ) -> None:
        """Include template-fallback detail in agent_trace when LLM failed but report succeeded."""
        merged_detail = error_detail or self._trace_fallback_detail
        await super()._record_trace(
            input=input,
            output=output,
            status=status,
            started_at=started_at,
            completed_at=completed_at,
            error_detail=merged_detail,
        )
        self._trace_fallback_detail = None

    async def _run(self, input: ReportAgentInput) -> InvestigationReport:
        triage = await self._load_triage(input.event_id)
        rag = await self._read_optional(input.event_id, "rag_output")
        if not isinstance(rag, dict):
            rag = None
        fp_match = await self._read_optional(input.event_id, "false_positive_match")
        if not isinstance(fp_match, dict):
            fp_match = None
        fp_adjudication = await self._read_optional(input.event_id, "fp_adjudication")
        if not isinstance(fp_adjudication, dict):
            fp_adjudication = None
        final_verdict = await self._resolve_final_verdict(input.event_id)

        impact_assessments = await self._read_optional(input.event_id, "impact_assessments")
        if not isinstance(impact_assessments, list):
            impact_assessments = None

        source_snapshot = await self._read_optional(input.event_id, "source_snapshot")
        if not isinstance(source_snapshot, dict):
            source_snapshot = None
        triage_degraded = await self._read_optional(input.event_id, "triage_degraded")
        if not isinstance(triage_degraded, dict):
            triage_degraded = None

        detection_context_snapshot = await self._load_detection_context_snapshot(input.event_id)

        draft_sections = self.section_builder.build(
            event_id=input.event_id,
            evidence_output=input.evidence_output,
            risk_assessment=input.risk_assessment,
            triage_result=triage,
            response_plan=input.response_plan,
            verification_result=input.verification_result,
            response_phase_status=input.response_phase_status,
            verification_phase_status=input.verification_phase_status,
            rag_output=rag,
            final_verdict=final_verdict,
            false_positive_match=fp_match,
            fp_adjudication=fp_adjudication,
            escalated=input.escalated,
            replan_count=input.replan_count,
            impact_assessments=impact_assessments,
            source_snapshot=source_snapshot,
            triage_degraded=triage_degraded,
            detection_context_snapshot=detection_context_snapshot,
        )
        title = self.section_builder.default_title(triage, input.event_id)
        response_actions = [
            action
            for action in (input.response_plan.actions if input.response_plan is not None else [])
            if action.action_category is ActionCategory.RESPONSE
        ]
        summary = self.section_builder.default_summary(
            risk_assessment=input.risk_assessment,
            final_verdict=final_verdict,
            triage_result=triage,
            evidence_output=input.evidence_output,
            response_actions=response_actions,
            response_phase_status=input.response_phase_status,
        )
        generated_by = GENERATED_BY_TEMPLATE
        llm_fallback: dict[str, Any] | None = None
        llm_partial_fallback = False

        if self.llm_client is not None:
            try:
                llm_title, llm_summary, llm_sections = await self._generate_with_llm(
                    input=input,
                    triage=triage,
                    draft_sections=draft_sections,
                    final_verdict=final_verdict,
                    rag=rag,
                    source_snapshot=source_snapshot,
                )
                title = llm_title or title
                summary = llm_summary or summary
                draft_sections = self._merge_sections(draft_sections, llm_sections)
                required_core = self._llm_core_section_keys(
                    input.response_phase_status,
                    input.verification_phase_status,
                )
                if self._llm_core_sections_substantive(llm_sections, required_core):
                    generated_by = GENERATED_BY_LLM
                else:
                    generated_by = GENERATED_BY_TEMPLATE
                    llm_partial_fallback = True
                    missing_core = [
                        key for key in required_core if not str(llm_sections.get(key) or "").strip()
                    ]
                    logger.warning(
                        "ReportAgent LLM core sections incomplete; merging partial "
                        "sections with template fallback event=%s missing_core=%s",
                        input.event_id,
                        missing_core,
                    )
            except SoftTimeLimitExceeded:
                # ISSUE-314: soft-limit must not fall back to template "success".
                raise
            except Exception as exc:
                if _is_llm_timeout_failure(exc):
                    # Same class as ISSUE-314: a cut-off generation is not a
                    # deliverable report. Callers persist report_generated=false.
                    logger.warning(
                        "ReportAgent LLM timed out; not using template fallback event=%s",
                        input.event_id,
                    )
                    raise
                llm_fallback = llm_failure_metadata(exc)
                error_code = str(llm_fallback["error_code"])
                error_message = str(llm_fallback["error_message"])
                self._trace_fallback_detail = f"{error_code}: {error_message}"
                safe_details = llm_fallback.get("details") or {}
                logger.warning(
                    "ReportAgent LLM path failed; using template fallback "
                    "event=%s error_code=%s http_status=%s detail=%s detail_keys=%s",
                    input.event_id,
                    error_code,
                    llm_fallback.get("http_status"),
                    error_message,
                    sorted(safe_details.keys()) if safe_details else [],
                )
                generated_by = GENERATED_BY_TEMPLATE

        known_cites = _known_citation_ids(rag if isinstance(rag, dict) else None)
        title = drop_unknown_citation_tokens(title, known_cites)
        summary = drop_unknown_citation_tokens(summary, known_cites)
        draft_sections = [
            section.model_copy(
                update={"content": drop_unknown_citation_tokens(section.content, known_cites)}
            )
            for section in draft_sections
        ]

        # Hash canonical body (pre-fingerprint); final markdown includes appendix sha line.
        body_markdown = self._render_markdown(
            title=title,
            summary=summary,
            sections=draft_sections,
            generated_by=generated_by,
        )
        content_sha256 = hashlib.sha256(body_markdown.encode("utf-8")).hexdigest()
        self.last_content_sha256 = content_sha256
        sections = self._stamp_sha(draft_sections, content_sha256)
        self.last_report_markdown = self._render_markdown(
            title=title,
            summary=summary,
            sections=sections,
            generated_by=generated_by,
        )

        now = datetime.now(UTC)
        warnings: list[str] = []
        error_detail: str | None = None
        if triage is not None and should_flag_triage_risk_inconsistency(
            triage=triage,
            risk_score=input.risk_assessment.risk_score,
            final_verdict=final_verdict,
        ):
            warnings.append("triage_risk_inconsistency")
        if llm_partial_fallback:
            warnings.append(f"report_llm_fallback:{LLM_FALLBACK_PARTIAL_SECTIONS}")
        if llm_fallback is not None:
            error_code = str(llm_fallback["error_code"])
            warnings.append(f"report_llm_fallback:{error_code}")
            error_detail = str(llm_fallback["error_message"])

        report = InvestigationReport(
            report_id=report_id_for_event(input.event_id),
            event_id=input.event_id,
            title=title,
            summary=summary,
            sections=sections,
            final_verdict=final_verdict,
            risk_score=input.risk_assessment.risk_score,
            severity=input.risk_assessment.severity,
            version=1,
            generated_by=generated_by,
            generated_at=now,
            updated_at=now,
            warnings=warnings,
            error_detail=error_detail,
        )
        from app.services.report_quality import with_assessed_quality

        report = with_assessed_quality(
            report,
            response_phase_status=input.response_phase_status,
            verification_phase_status=input.verification_phase_status,
        )
        return report

    async def _publish_approved_output(
        self,
        input: ReportAgentInput,
        output: InvestigationReport,
    ) -> InvestigationReport:
        if not input.persist_report:
            return output
        publisher = self._resolve_publication_service()
        if publisher is None:
            raise RuntimeError("ReportAgent.persist_report=True requires AgentPublicationService")
        if self.output_guard is None:
            raise RuntimeError(
                "ReportAgent publication requires OutputGuard (ISSUE-270 fail-closed)"
            )
        plan_revision = 1
        if input.response_plan is not None and input.response_plan.actions:
            plan_revision = max(a.plan_revision for a in input.response_plan.actions)
        from app.services.agent_publication_service import GuardApprovedPublication

        token = GuardApprovedPublication.issue(
            agent_name=self.agent_name,
            event_id=input.event_id,
            proposal_digest=GuardApprovedPublication.digest_model(output),
        )
        return await publisher.publish_report(
            event_id=input.event_id,
            report=output,
            working_memory=self.working_memory,
            publication=token,
            plan_revision=plan_revision,
            persist_report=True,
        )

    def _resolve_publication_service(self) -> AgentPublicationService | None:
        from app.services.agent_publication_service import AgentPublicationService

        if self.publication_service is not None:
            return self.publication_service
        if self.event_service is None:
            return None

        return AgentPublicationService(
            self.event_service,
            event_bus=self.event_bus,
        )

    async def _build_guard_context(self, input: ReportAgentInput | None) -> dict[str, Any]:
        context = await super()._build_guard_context(input)
        if input is None:
            return context
        context["evidence_output"] = input.evidence_output.model_dump(mode="json")
        triage = await self._load_triage(input.event_id)
        if triage is not None:
            context.setdefault("entities", triage.entities.model_dump(mode="json"))
        rag = await self._read_optional(input.event_id, "rag_output")
        if isinstance(rag, dict):
            context.setdefault("rag_output", rag)
        return context

    async def _generate_with_llm(
        self,
        *,
        input: ReportAgentInput,
        triage: TriageResult | None,
        draft_sections: list[ReportSection],
        final_verdict: FinalVerdict,
        rag: dict[str, Any] | None,
        source_snapshot: dict[str, Any] | None = None,
    ) -> tuple[str, str, dict[str, str]]:
        assert self.llm_client is not None
        context_summary = self._context_summary(
            input=input,
            triage=triage,
            final_verdict=final_verdict,
            rag=rag,
        )
        draft_map = {section.key: section.content for section in draft_sections}
        messages = build_report_messages(
            event_id=input.event_id,
            context_summary=context_summary,
            draft_sections=draft_map,
        )
        response = await self.llm_client.chat(
            self.context_compressor.prepare(messages, self.agent_name),
            event_id=input.event_id,
            agent_name=self.agent_name,
            prompt_key="report_generate",
            scenario_id=resolve_llm_scenario_id(
                override=self.scenario_id,
                source_snapshot=source_snapshot,
            ),
            json_mode=True,
            response_model=ReportGenerateLLMResponse,
            max_tokens=8192,
            timeout=self.llm_timeout_seconds,
        )
        payload = response.parsed
        if payload is not None and hasattr(payload, "model_dump"):
            data = payload.model_dump(mode="json")
        else:
            data = json.loads(response.content)
        if not isinstance(data, dict):
            raise LLMError("report_generate LLM response is not an object")

        title = _drop_schema_echo(str(data.get("title") or ""))
        summary = _drop_schema_echo(str(data.get("summary") or ""))
        sections_raw = data.get("sections") or {}
        if not isinstance(sections_raw, dict):
            raise LLMError("report_generate sections must be an object")

        parsed: dict[str, str] = {}
        for key in SECTION_KEYS:
            value = sections_raw.get(key)
            if value is None:
                continue
            text = _drop_schema_echo(str(value).strip())
            if text:
                parsed[key] = text
        return title, summary, parsed

    @staticmethod
    def _phase_executed(status: ReportPhaseStatus | str | None) -> bool:
        raw = getattr(status, "value", status)
        return str(raw or "") == ReportPhaseStatus.EXECUTED.value

    @classmethod
    def _llm_core_section_keys(
        cls,
        response_phase_status: ReportPhaseStatus | str | None,
        verification_phase_status: ReportPhaseStatus | str | None,
    ) -> tuple[str, ...]:
        """LLM success keys follow ISSUE-205 phase status, not a fixed trio.

        Unexecuted response/verify chapters are template-owned. Requiring the
        model to rewrite them demotes honest analysis-only reports to
        ``generated_by=template``. Executed phases still require those keys.
        """
        keys = ["overview"]
        if cls._phase_executed(response_phase_status):
            keys.append("executed_actions")
        if cls._phase_executed(verification_phase_status):
            keys.append("verification_results")
        return tuple(keys)

    @staticmethod
    def _llm_core_sections_substantive(
        llm_sections: dict[str, str],
        required_keys: tuple[str, ...] | None = None,
    ) -> bool:
        """True when LLM supplied non-empty required core sections.

        Uses LLM-returned keys only — template backfill after merge must not
        count as ``generated_by=llm``.
        """
        keys = required_keys if required_keys is not None else CORE_LLM_SECTION_KEYS
        return all(str(llm_sections.get(key) or "").strip() for key in keys)

    @staticmethod
    def _missing_required_lines(
        base_content: str,
        merged_content: str,
        *,
        prefixes: tuple[str, ...] = (),
        contains: tuple[str, ...] = (),
    ) -> list[str]:
        """Return template lines from *base_content* absent from *merged_content*."""
        required: list[str] = []
        for line in base_content.splitlines():
            if prefixes and any(line.startswith(p) for p in prefixes):
                required.append(line)
            elif contains and any(token in line for token in contains):
                required.append(line)
        merged_lines = merged_content.splitlines()
        return [line for line in required if line not in merged_lines]

    def _merge_sections(
        self,
        base: list[ReportSection],
        overrides: dict[str, str],
    ) -> list[ReportSection]:
        merged: list[ReportSection] = []
        for section in base:
            raw_override = overrides.get(section.key)
            usable = _drop_schema_echo(raw_override) if raw_override else ""
            content = usable or section.content
            if section.key == "overview" and usable:
                missing = self._missing_required_lines(
                    section.content,
                    content,
                    prefixes=_OVERVIEW_MERGE_PREFIXES,
                    contains=_OVERVIEW_MERGE_CONTAINS,
                )
                if missing:
                    content = "\n".join([content, *missing])
            elif section.key in {"evidence_chain", "attack_storyline"} and usable:
                missing = self._missing_required_lines(
                    section.content,
                    content,
                    prefixes=_EVIDENCE_LIMITED_MERGE_PREFIXES,
                    contains=(
                        INVESTIGATION_LIMITATION_HEADER,
                        SOURCE_SUMMARY_LABEL,
                        "gap:",
                        "attack_storyline_limitation",
                    ),
                )
                if missing:
                    content = "\n".join([content, *missing])
            elif section.key == "executed_actions" and usable:
                missing = self._missing_required_lines(
                    section.content,
                    content,
                    prefixes=_ACTIONS_MERGE_PREFIXES,
                )
                if missing:
                    content = "\n".join([content, *missing])
            elif section.key == "recommendations" and usable:
                missing = self._missing_required_lines(
                    section.content,
                    content,
                    contains=("人工升级", "escalated=true"),
                )
                if missing:
                    content = "\n".join([content, *missing])
            merged.append(
                ReportSection(
                    key=section.key,
                    title=section.title,
                    content=content,
                    data=dict(section.data),
                )
            )
        return merged

    def _stamp_sha(self, sections: list[ReportSection], content_sha256: str) -> list[ReportSection]:
        out: list[ReportSection] = []
        for section in sections:
            data = dict(section.data)
            if section.key == "appendix_index":
                data["content_sha256"] = content_sha256
                content = section.content
                if "content_sha256=" not in content:
                    content = f"{content}\ncontent_sha256={content_sha256}"
                else:
                    lines = [
                        line
                        for line in content.splitlines()
                        if not line.startswith("content_sha256=")
                    ]
                    lines.append(f"content_sha256={content_sha256}")
                    content = "\n".join(lines)
                out.append(
                    ReportSection(
                        key=section.key,
                        title=section.title,
                        content=content,
                        data=data,
                    )
                )
            else:
                out.append(section)
        return out

    def _render_markdown(
        self,
        *,
        title: str,
        summary: str,
        sections: list[ReportSection],
        generated_by: str = GENERATED_BY_TEMPLATE,
    ) -> str:
        template = self._jinja.get_template("report_template.md.j2")
        overview_data: dict[str, Any] = {}
        for section in sections:
            if section.key == "overview" and isinstance(section.data, dict):
                overview_data = section.data
                break
        return (
            template.render(
                title=title,
                summary=summary,
                generated_by=generated_by,
                decision_brief=overview_data.get(DECISION_BRIEF_LABEL),
                evidence_summary=overview_data.get(EVIDENCE_SUMMARY_LABEL),
                evidence_limited_reason=overview_data.get(EVIDENCE_LIMITED_REASON_LABEL),
                actions_status_summary=overview_data.get(ACTIONS_STATUS_SUMMARY_LABEL),
                sections=[
                    {
                        "key": s.key,
                        "title": s.title,
                        "content": s.content,
                    }
                    for s in sections
                ],
            ).strip()
            + "\n"
        )

    def _context_summary(
        self,
        *,
        input: ReportAgentInput,
        triage: TriageResult | None,
        final_verdict: FinalVerdict,
        rag: dict[str, Any] | None,
    ) -> dict[str, Any]:
        evidence_sample = [
            {
                "source": item.source.value,
                "evidence_type": item.evidence_type,
                "description": item.description[:240],
                "confidence": item.confidence,
                "mitre_technique": item.mitre_technique,
            }
            for item in input.evidence_output.evidence_list[:20]
        ]
        response_actions = []
        if input.response_plan is not None:
            response_actions = [
                {
                    "action_id": a.action_id,
                    "tool_name": a.tool_name,
                    "status": a.status.value,
                    "target": a.target,
                }
                for a in input.response_plan.actions
                if a.action_category is ActionCategory.RESPONSE
            ]
        return {
            "event_id": input.event_id,
            "triage": (
                {
                    "event_type": triage.event_type.value,
                    "severity": triage.severity.value,
                    "ioc_list": list(triage.ioc_list),
                    "decision_summary": triage.decision_summary,
                    "accounts": [a.username for a in triage.entities.accounts],
                    "hosts": [h.hostname for h in triage.entities.hosts],
                    "external_ips": [
                        ip.address
                        for ip in triage.entities.ips
                        if ip.scope in {"external", "unknown"}
                    ],
                }
                if triage is not None
                else {}
            ),
            "risk": {
                "risk_score": input.risk_assessment.risk_score,
                "severity": input.risk_assessment.severity.value,
                "confidence": input.risk_assessment.confidence,
                "factors": [
                    {
                        "name": f.factor_name,
                        "raw_score": f.raw_score,
                        "weighted_score": f.weighted_score,
                    }
                    for f in input.risk_assessment.risk_factors
                ],
            },
            "final_verdict": final_verdict.value,
            "evidence_sample": evidence_sample,
            # ISSUE-205: make phase-execution state explicit to the LLM so it can
            # neither invent disposition/verification content for phases that
            # never ran nor claim an empty run when data is degraded.
            "response_phase_status": input.response_phase_status.value,
            "verification_phase_status": input.verification_phase_status.value,
            "response_actions": response_actions,
            "verification": (
                input.verification_result.model_dump(mode="json")
                if input.verification_result is not None
                else None
            ),
            "rag": rag or {},
        }

    async def _load_triage(self, event_id: str) -> TriageResult | None:
        raw = await self._read_optional(event_id, "triage_result")
        if raw is None:
            return None
        try:
            if isinstance(raw, TriageResult):
                return raw
            if isinstance(raw, dict):
                return TriageResult.model_validate(raw)
        except Exception:
            logger.debug("triage_result parse failed event=%s", event_id, exc_info=True)
        return None

    async def _resolve_final_verdict(self, event_id: str) -> FinalVerdict:
        if self.event_service is not None:
            getter = getattr(self.event_service, "get_event", None)
            if getter is not None:
                try:
                    event = await getter(event_id)
                    if event is not None:
                        verdict = getattr(event, "final_verdict", None)
                        if isinstance(verdict, FinalVerdict):
                            return verdict
                        if isinstance(verdict, str):
                            return FinalVerdict(verdict)
                except Exception:
                    logger.debug(
                        "get_event for verdict failed event=%s",
                        event_id,
                        exc_info=True,
                    )
            # Unit-test helpers may expose last verdict directly.
            stored = getattr(self.event_service, "final_verdicts", None)
            if isinstance(stored, dict) and event_id in stored:
                value = stored[event_id]
                if isinstance(value, FinalVerdict):
                    return value
                return FinalVerdict(str(value))
        return FinalVerdict.NONE

    async def _read_optional(self, event_id: str, key: str) -> Any:
        if self.working_memory is None:
            return None
        try:
            return await self.working_memory.read(event_id, key)
        except Exception:
            logger.debug("optional WM read failed key=%s", key, exc_info=True)
            return None

    async def _load_detection_context_snapshot(
        self, event_id: str
    ) -> DetectionContextSnapshot | None:
        from app.models.detection_context_snapshot import (
            DetectionContextSnapshotRef,
        )

        raw_ref = await self._read_optional(event_id, "detection_context_snapshot")
        if raw_ref is None:
            return None
        try:
            ref = (
                raw_ref
                if isinstance(raw_ref, DetectionContextSnapshotRef)
                else DetectionContextSnapshotRef.model_validate(raw_ref)
            )
        except Exception:
            logger.debug("invalid detection_context_snapshot ref", exc_info=True)
            return None
        if self.detection_context_service is None:
            return None
        if self.event_service is None:
            return None
        event = await self.event_service.get_event(event_id)
        tenant_id = (
            event.creation_source_ref.source_tenant_id
            if event is not None and event.creation_source_ref is not None
            else None
        )
        if tenant_id is None:
            logger.debug(
                "skip detection context snapshot load: tenant unknown event_id=%s",
                event_id,
            )
            return None
        snapshot = await self.detection_context_service.get_snapshot(
            ref.snapshot_id,
            tenant_id=tenant_id,
        )
        if snapshot is None:
            logger.debug(
                "skip detection context snapshot load: snapshot not found snapshot_id=%s",
                ref.snapshot_id,
            )
            return None
        if not isinstance(snapshot, DetectionContextSnapshot):
            logger.debug(
                "skip detection context snapshot load: unexpected snapshot type snapshot_id=%s",
                ref.snapshot_id,
            )
            return None
        if snapshot.revision != ref.revision or snapshot.content_hash != ref.content_hash:
            logger.error(
                "detection context snapshot ref mismatch event_id=%s snapshot_id=%s "
                "ref_revision=%s snapshot_revision=%s",
                event_id,
                ref.snapshot_id,
                ref.revision,
                snapshot.revision,
            )
            return None
        return snapshot

    async def _write_context(self, event_id: str, report: InvestigationReport) -> None:
        raise RuntimeError(
            "ReportAgent._write_context is retired; use AgentPublicationService "
            "after OutputGuard (ISSUE-270)"
        )

    async def _persist_report(self, report: InvestigationReport) -> None:
        raise RuntimeError(
            "ReportAgent._persist_report is retired; use AgentPublicationService "
            "after OutputGuard (ISSUE-270)"
        )

    async def _record_generate_report_action(self, input: ReportAgentInput) -> None:
        raise RuntimeError(
            "ReportAgent._record_generate_report_action is retired; use "
            "AgentPublicationService after OutputGuard (ISSUE-270)"
        )

    async def _publish_report_generated(
        self,
        report: InvestigationReport,
    ) -> None:
        raise RuntimeError(
            "ReportAgent._publish_report_generated is retired; use "
            "AgentPublicationService after OutputGuard (ISSUE-270)"
        )


def generate_report_action_fingerprint(event_id: str, plan_revision: int) -> str:
    """Stable fingerprint for the system generate_report Action."""
    material = f"{event_id}|{plan_revision}|generate_report|system|system||immediate|"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def build_generate_report_action(
    *,
    event_id: str,
    plan_revision: int = 1,
    action_id: str | None = None,
    executed_at: datetime | None = None,
) -> dict[str, Any]:
    """ORM-friendly payload for the system generate_report Action.

    ISSUE-036 prose allows empty ``tool_name``; locked Action / agent schema
    tests use ``generate_report``. Empty string is avoided.
    """
    now = executed_at or datetime.now(UTC)
    return {
        "action_id": action_id or new_action_id(),
        "event_id": event_id,
        "plan_revision": plan_revision,
        "action_fingerprint": generate_report_action_fingerprint(event_id, plan_revision),
        "action_category": ActionCategory.SYSTEM.value,
        "action_name": "generate_report",
        "tool_name": "generate_report",
        "action_level": ActionLevel.L0.value,
        "target_type": "system",
        "target": "system",
        "parameters": {},
        "status": ActionStatus.SUCCESS.value,
        "auto_execute": True,
        "reason": "报告自动生成",
        "impact_assessment": None,
        "execution_owner": None,
        "writeback_required": False,
        "writeback_applicable": False,
        "writeback_readiness": WritebackReadiness.NOT_REQUIRED.value,
        "writeback_status": None,
        "executed_at": now,
        "source_action_id": None,
    }


__all__ = [
    "GENERATED_BY_LLM",
    "GENERATED_BY_TEMPLATE",
    "ReportAgent",
    "SECTION_KEYS",
    "SECTION_SPECS",
    "SECTION_TITLES",
    "build_generate_report_action",
    "generate_report_action_fingerprint",
]
