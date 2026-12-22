"""Post-PolicyFilter response-plan quality gates for OpenHarmony EDR Probe."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol, TypeVar

from app.models.agent_io import (
    CollectionStatus,
    EvidenceOutput,
    ResponsePlanGeneratedBy,
    RiskAssessment,
)
from app.models.entities import EntitySet, IPEntity
from app.models.enums import ActionLevel, EventType, FinalVerdict, Severity

_BLOCK_IP_SOURCE_FIELDS = frozenset({"src_ip", "source_ip", "local_ip"})

# OpenHarmony probe containment tools
CONTAINMENT_TOOLS = frozenset(
    {
        "ADD_APP_RUNNING_CONTROL_RULE",
        "ADD_APP_INSTALL_CONTROL_RULE",
        "REVOKE_PERMISSION",
        "SET_MUTE_POLICY",
        "SET_DISABLE_POLICY",
        "UPDATE_WATCH_DIRS",
        "UPDATE_IOC_RULES",
    }
)

_NON_CONTAINMENT_TOOLS: frozenset[str] = frozenset()

IDENTITY_CONTAINMENT_TOOLS = frozenset(
    {
        "REVOKE_PERMISSION",
    }
)

_IDENTITY_CONTAINMENT_PRIORITY: dict[str, int] = {
    "REVOKE_PERMISSION": 0,
}

RISK_CONTAINMENT_THRESHOLD = 70
MAX_ACTION_LEVEL_WHEN_EVIDENCE_INSUFFICIENT = ActionLevel.L1
# L1 is auto-approvable. These two still change the device, so thin evidence holds them.
_HELD_WHEN_EVIDENCE_THIN = frozenset({"UPDATE_WATCH_DIRS", "UPDATE_IOC_RULES"})

_CandidateT = TypeVar("_CandidateT", bound="ActionCandidateLike")


class ActionCandidateLike(Protocol):
    @property
    def tool_name(self) -> str: ...


@dataclass(frozen=True)
class EntityCoverageNeed:
    """One EntitySet-grounded containment obligation for OpenHarmony probe entities."""

    tool_name: str
    target_type: str
    canonical_target: str
    aliases: frozenset[str]


def _normalized_token(value: str | None) -> str:
    return str(value or "").strip().lower()


def _candidate_target(item: ActionCandidateLike) -> str:
    return str(getattr(item, "target", "") or "").strip()


def _alias_set(*values: str | None) -> frozenset[str]:
    return frozenset(token for token in (_normalized_token(item) for item in values) if token)


def _block_ip_coverage_entities(
    entities: EntitySet,
    *,
    event_type: EventType | None = None,
) -> list[IPEntity]:
    covered: list[IPEntity] = []
    allow_internal = event_type is EventType.B1_DSOFTBUS
    for ip in entities.ips:
        if ip.scope != "external" and not allow_internal:
            continue
        field = _normalized_token(str((ip.attributes or {}).get("normalized_field") or ""))
        if field in _BLOCK_IP_SOURCE_FIELDS:
            continue
        if not (ip.address or ip.entity_id):
            continue
        covered.append(ip)
    return covered


def entity_containment_coverage_needs(
    entities: EntitySet,
    *,
    event_type: EventType | None = None,
) -> tuple[EntityCoverageNeed, ...]:
    needs: list[EntityCoverageNeed] = []

    def _add(need: EntityCoverageNeed) -> None:
        if not need.canonical_target.strip() or not need.aliases:
            return
        for index, existing in enumerate(needs):
            if existing.tool_name != need.tool_name:
                continue
            if existing.aliases & need.aliases:
                needs[index] = EntityCoverageNeed(
                    tool_name=existing.tool_name,
                    target_type=existing.target_type,
                    canonical_target=existing.canonical_target,
                    aliases=existing.aliases | need.aliases,
                )
                return
        needs.append(need)

    for ip in _block_ip_coverage_entities(entities, event_type=event_type):
        canonical = (ip.address or ip.entity_id or "").strip()
        aliases = _alias_set(ip.address, ip.entity_id)
        if canonical and aliases:
            _add(
                EntityCoverageNeed(
                    tool_name="UPDATE_IOC_RULES",
                    target_type="ip",
                    canonical_target=canonical,
                    aliases=aliases,
                )
            )
    return tuple(needs)


def has_actionable_containment_targets(entities: EntitySet) -> bool:
    if (
        entities.hosts
        or entities.domains
        or entities.processes
        or entities.files
    ):
        return True
    return any((ip.address or ip.entity_id) for ip in entities.ips)


def evidence_blocks_high_impact_actions(
    *,
    evidence_output: EvidenceOutput | None,
    risk_assessment: RiskAssessment | None = None,
    evidence_limited: bool | None = None,
) -> bool:
    limited = (
        bool(evidence_limited)
        if evidence_limited is not None
        else bool(risk_assessment.evidence_limited)
        if risk_assessment is not None
        else False
    )
    if evidence_output is None:
        return limited
    if evidence_output.collection_status is CollectionStatus.FAILED:
        return True
    if limited and len(evidence_output.evidence_list) == 0:
        return True
    return False


def evidence_insufficiency_reason_code(
    *,
    evidence_output: EvidenceOutput | None,
    risk_assessment: RiskAssessment | None = None,
    evidence_limited: bool | None = None,
) -> str | None:
    if not evidence_blocks_high_impact_actions(
        evidence_output=evidence_output,
        risk_assessment=risk_assessment,
        evidence_limited=evidence_limited,
    ):
        return None
    if evidence_output is not None and evidence_output.collection_status is CollectionStatus.FAILED:
        return "collection_failed"
    return "zero_evidence_limited"


def _action_level_rank(level: ActionLevel) -> int:
    raw = level.value
    if raw.startswith("l") and raw[1:].isdigit():
        return int(raw[1:])
    return 99


def resolve_candidate_action_level(
    candidate: ActionCandidateLike,
    *,
    resolve_tool_level: Callable[[str], ActionLevel] | None = None,
) -> ActionLevel:
    if resolve_tool_level is not None:
        return resolve_tool_level(candidate.tool_name)
    return ActionLevel.L2


def apply_evidence_sufficiency_gate(
    *,
    candidates: list[_CandidateT],
    generated_by: ResponsePlanGeneratedBy,
    strategy: str,
    evidence_output: EvidenceOutput | None,
    risk_assessment: RiskAssessment,
    disposition_only: bool,
    resolve_tool_level: Callable[[str], ActionLevel] | None = None,
    fallback_safe_candidates: list[_CandidateT] | None = None,
) -> tuple[list[_CandidateT], ResponsePlanGeneratedBy, str]:
    if disposition_only:
        return candidates, generated_by, strategy
    if not evidence_blocks_high_impact_actions(
        evidence_output=evidence_output,
        risk_assessment=risk_assessment,
    ):
        return candidates, generated_by, strategy

    max_rank = _action_level_rank(MAX_ACTION_LEVEL_WHEN_EVIDENCE_INSUFFICIENT)
    kept = [
        item
        for item in candidates
        if item.tool_name not in _HELD_WHEN_EVIDENCE_THIN
        and _action_level_rank(
            resolve_candidate_action_level(item, resolve_tool_level=resolve_tool_level)
        )
        <= max_rank
    ]
    removed = len(kept) != len(candidates)

    if not kept and fallback_safe_candidates:
        kept = [
            item
            for item in fallback_safe_candidates
            if item.tool_name not in _HELD_WHEN_EVIDENCE_THIN
            and _action_level_rank(
                resolve_candidate_action_level(item, resolve_tool_level=resolve_tool_level)
            )
            <= max_rank
        ]
        removed = removed or bool(kept)

    reason = (
        evidence_insufficiency_reason_code(
            evidence_output=evidence_output,
            risk_assessment=risk_assessment,
        )
        or "evidence_insufficient"
    )
    note = f"evidence_sufficiency_gate: high_impact_blocked:{reason}"
    if removed or note not in strategy:
        strategy = f"{strategy}; {note}" if strategy else note
    if removed and generated_by is ResponsePlanGeneratedBy.LLM:
        generated_by = ResponsePlanGeneratedBy.TEMPLATE
    return kept, generated_by, strategy


def _severity_rank(severity: Severity) -> int:
    order = {
        Severity.LOW: 0,
        Severity.MEDIUM: 1,
        Severity.HIGH: 2,
        Severity.CRITICAL: 3,
    }
    return order.get(severity, 0)


def requires_threat_aligned_containment(
    *,
    severity: Severity,
    risk_assessment: RiskAssessment,
    final_verdict: FinalVerdict | str | None,
    entities: EntitySet,
    disposition_only: bool,
    evidence_output: EvidenceOutput | None = None,
) -> bool:
    if disposition_only:
        return False
    if evidence_blocks_high_impact_actions(
        evidence_output=evidence_output,
        risk_assessment=risk_assessment,
    ):
        return False
    if not has_actionable_containment_targets(entities):
        return False

    verdict: FinalVerdict | None = None
    if final_verdict is not None:
        try:
            verdict = (
                final_verdict
                if isinstance(final_verdict, FinalVerdict)
                else FinalVerdict(str(final_verdict))
            )
        except ValueError:
            verdict = None
    if verdict is FinalVerdict.FALSE_POSITIVE:
        return False
    if verdict is FinalVerdict.CONFIRMED_THREAT:
        return True
    if _severity_rank(severity) >= _severity_rank(Severity.HIGH):
        return True
    return int(risk_assessment.risk_score) >= RISK_CONTAINMENT_THRESHOLD


def deduplicate_identity_containment(
    candidates: list[_CandidateT],
) -> tuple[list[_CandidateT], bool]:
    return candidates, False


def apply_identity_containment_dedup_gate(
    *,
    candidates: list[_CandidateT],
    generated_by: ResponsePlanGeneratedBy,
    strategy: str,
    disposition_only: bool,
) -> tuple[list[_CandidateT], ResponsePlanGeneratedBy, str]:
    return candidates, generated_by, strategy


def apply_containment_quality_gate(
    *,
    candidates: list[_CandidateT],
    rule_fallback_candidates: list[_CandidateT],
    generated_by: ResponsePlanGeneratedBy,
    strategy: str,
    severity: Severity,
    risk_assessment: RiskAssessment,
    final_verdict: FinalVerdict | str | None,
    entities: EntitySet,
    disposition_only: bool,
    evidence_output: EvidenceOutput | None = None,
    event_type: EventType | None = None,
) -> tuple[list[_CandidateT], ResponsePlanGeneratedBy, str]:
    if not requires_threat_aligned_containment(
        severity=severity,
        risk_assessment=risk_assessment,
        final_verdict=final_verdict,
        entities=entities,
        disposition_only=disposition_only,
        evidence_output=evidence_output,
    ):
        return candidates, generated_by, strategy

    if not candidates and rule_fallback_candidates:
        note = "containment_quality_gate: rule fallback applied"
        strategy = f"{strategy}; {note}" if strategy else note
        return list(rule_fallback_candidates), ResponsePlanGeneratedBy.TEMPLATE, strategy
    return candidates, generated_by, strategy


__all__ = [
    "CONTAINMENT_TOOLS",
    "EntityCoverageNeed",
    "IDENTITY_CONTAINMENT_TOOLS",
    "MAX_ACTION_LEVEL_WHEN_EVIDENCE_INSUFFICIENT",
    "RISK_CONTAINMENT_THRESHOLD",
    "apply_containment_quality_gate",
    "apply_evidence_sufficiency_gate",
    "apply_identity_containment_dedup_gate",
    "deduplicate_identity_containment",
    "entity_containment_coverage_needs",
    "evidence_blocks_high_impact_actions",
    "evidence_insufficiency_reason_code",
    "has_actionable_containment_targets",
    "requires_threat_aligned_containment",
    "resolve_candidate_action_level",
]
