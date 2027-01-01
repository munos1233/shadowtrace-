"""ResponseAgent: structured disposition plan generation (ISSUE-057)."""

from __future__ import annotations

import hashlib
import json
import logging
import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from celery.exceptions import SoftTimeLimitExceeded
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.adapters.contracts import (
    get_endpoint_disposition_port,
    get_operation_catalog_port,
    get_parameter_view_port,
)
from app.agents.base import BaseAgent
from app.agents.prompts.response_prompt import (
    ResponsePlanLLMResponse,
    build_response_plan_messages,
)
from app.agents.rules.default_response_rules import ResponseRuleAction, get_rule_actions
from app.agents.rules.response_plan_quality_gate import (
    CONTAINMENT_TOOLS,
    apply_containment_quality_gate,
    apply_evidence_sufficiency_gate,
    apply_identity_containment_dedup_gate,
    evidence_blocks_high_impact_actions,
    requires_threat_aligned_containment,
)
from app.core.errors import LLMError
from app.core.errors import ValidationError as ShadowValidationError
from app.core.llm.prompt_quality import resolve_structured_prompt_timeout
from app.core.llm.scenario_context import resolve_llm_scenario_id
from app.db import models as orm
from app.models.action import Action
from app.models.agent_io import (
    ResponseAgentInput,
    ResponsePlan,
    ResponsePlanGeneratedBy,
    TriageResult,
)
from app.models.disposition import SourceObjectLocator
from app.models.entities import EntitySet, HostEntity, IPEntity
from app.models.enums import (
    TERMINAL_SOURCE_DISPOSITIONS,
    ActionCategory,
    ActionExecutionPhase,
    ActionLevel,
    ActionStatus,
    CapabilityState,
    DispositionIntentKind,
    DispositionPolicy,
    EventType,
    ExecutionOwner,
    FinalVerdict,
    Severity,
    SourceDisposition,
    SourceObjectKind,
    WritebackReadiness,
)
from app.models.playbook import Playbook
from app.models.playbook_release import PlaybookActionTemplateSnapshot, PlaybookRef
from app.models.tool_meta import (
    TERMINAL_DISPOSITION_TOOL as VIRTUAL_DISPOSITION_TOOL,
)
from app.models.tool_meta import (
    CapabilityManifest,
    ToolMeta,
)
from app.models.workflow import FP_HIGH_THRESHOLD
from app.services.context_service import append_context_journal_in_session
from app.services.playbook_approval_binding import (
    compute_playbook_binding_hash,
    manifest_supports_template_capabilities,
)
from app.services.playbook_release_resolver import build_action_template_snapshot
from app.services.response_targets import response_entities
from app.services.source_policy_resolver import SourcePolicyResolver
from app.tools.inputs import TOOL_INPUT_MODELS
from app.tools.specs import baseline_tool_index

logger = logging.getLogger(__name__)

_QUERY_TOOL_PREFIX = "query_"
_NON_TARGET_TOOLS = frozenset({"create_ticket", "notify_security_team"})
# L1 DIRECT-only tools that may coexist with XDR entity actions (ISSUE-315).
# Kept separate from `_NON_TARGET_TOOLS` so rollback close tools are not routed
# through notify/ticket ResponseAgent param-generation branches.
_L1_DIRECT_COEXIST_WITH_XDR = frozenset(
    {
        "create_ticket",
        "notify_security_team",
        "close_false_positive_ticket",
    }
)
_TICKET_TARGET = "ticket"
_CHANNEL_TARGET = "security_team"


def _tool_index_or_baseline(
    tool_index: Mapping[str, ToolMeta] | None,
) -> Mapping[str, ToolMeta]:
    return tool_index if tool_index is not None else baseline_tool_index()


def generate_response_plan_id(event_id: str, plan_revision: int) -> str:
    digest = hashlib.sha256(f"{event_id}|response|{plan_revision}".encode()).hexdigest()[:8]
    return f"rsp-{digest}"


def compute_normalized_params_hash(parameters: dict[str, Any]) -> str:
    payload = json.dumps(parameters or {}, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def compute_source_locator_hash(locator: SourceObjectLocator | None) -> str:
    if locator is None:
        return ""
    material = "|".join(
        (
            locator.source_product,
            locator.source_tenant_id,
            locator.connector_id,
            locator.source_kind.value,
            locator.source_object_id,
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def compute_template_hash(approved: list[SourceDisposition]) -> str:
    if not approved:
        return ""
    material = "|".join(sorted(item.value for item in approved))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def compute_action_fingerprint(
    *,
    event_id: str,
    plan_revision: int,
    tool_name: str,
    target_type: str | None,
    canonical_target: str | None,
    normalized_params_hash: str,
    execution_owner: ExecutionOwner | None,
    source_locator_hash: str,
    execution_phase: ActionExecutionPhase,
    approved_template_hash: str,
    playbook_binding_hash: str = "",
) -> str:
    material = "|".join(
        (
            event_id,
            str(int(plan_revision)),
            tool_name,
            target_type or "",
            canonical_target or "",
            normalized_params_hash,
            execution_owner.value if execution_owner else "",
            source_locator_hash,
            execution_phase.value,
            approved_template_hash,
            playbook_binding_hash,
        )
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def derive_stable_action_id(fingerprint: str) -> str:
    from app.models.ids import stable_action_id

    return stable_action_id(fingerprint)


def derive_disposition_idempotency_key(
    *,
    action_id: str,
    plan_revision: int,
    intent_kind: DispositionIntentKind,
    logical_slot: str = "terminal",
) -> str:
    material = f"{action_id}|{plan_revision}|{intent_kind.value}|{logical_slot}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def build_mock_capability_manifest(
    *, disabled_tools: frozenset[str] | None = None
) -> CapabilityManifest:
    """Full Mock P0 manifest for ResponseAgent filtering tests."""
    from app.models.tool_meta import CapabilityBindingEntry, ExecutionChannel

    disabled = disabled_tools or frozenset()
    index = baseline_tool_index()
    response_ops = sorted(
        name
        for name, meta in index.items()
        if meta.tool_category.value == "response"
        and name not in disabled
        and not name.startswith(_QUERY_TOOL_PREFIX)
    )
    return CapabilityManifest(
        provider_name="ohos_probe",
        online=True,
        source_read=CapabilityState.SUPPORTED,
        event_disposition=CapabilityState.SUPPORTED,
        entity_response=CapabilityState.SUPPORTED,
        allowed_intents=[
            DispositionIntentKind.EVENT_STATUS_UPDATE,
            DispositionIntentKind.ENTITY_ACTION_SUBMIT,
            DispositionIntentKind.EXECUTION_RESULT_RECORD,
        ],
        allowed_operations=response_ops + [VIRTUAL_DISPOSITION_TOOL],
        allowed_target_types=sorted(
            {target for name in response_ops for target in index[name].target_types}
            | {"source_object"}
        ),
        allowed_source_kinds=[SourceObjectKind.INCIDENT, SourceObjectKind.ALERT],
        allowed_native_source_object_types=["xdr_incident"],
        supports_status_query=True,
        supports_lookup_by_idempotency=True,
        supports_idempotency=True,
        supports_concurrency_control=True,
        supports_fencing=True,
        allowed_execution_channels=[
            ExecutionChannel.TOOL_PROVIDER,
            ExecutionChannel.DISPOSITION_ADAPTER,
        ],
        bindings=[
            CapabilityBindingEntry(
                intent_kind=DispositionIntentKind.EVENT_STATUS_UPDATE,
                operation_code="set_event_disposition",
                source_kind=SourceObjectKind.INCIDENT,
                native_source_object_type="xdr_incident",
                state=CapabilityState.SUPPORTED,
            ),
            *[
                CapabilityBindingEntry(
                    intent_kind=DispositionIntentKind.EXECUTION_RESULT_RECORD,
                    operation_code=name,
                    state=CapabilityState.SUPPORTED,
                )
                for name in response_ops
                if name != VIRTUAL_DISPOSITION_TOOL
            ],
        ],
    )


@dataclass(frozen=True)
class ActionCandidate:
    tool_name: str
    target_type: str | None
    target: str | None
    parameters: dict[str, Any]
    reason: str
    step_order: int = 0
    playbook_id: str | None = None
    playbook_ref: PlaybookRef | None = None
    action_template_snapshot: PlaybookActionTemplateSnapshot | None = None


def _parse_playbook_refs(rag_output: Any) -> tuple[list[PlaybookRef], bool]:
    """Return parsed refs and whether raw refs were present but all invalid."""
    if not isinstance(rag_output, dict):
        return [], False
    raw_refs = rag_output.get("playbook_refs") or []
    if not isinstance(raw_refs, list) or not raw_refs:
        return [], False
    refs: list[PlaybookRef] = []
    for item in raw_refs:
        if isinstance(item, PlaybookRef):
            refs.append(item)
            continue
        if isinstance(item, dict):
            try:
                refs.append(PlaybookRef.model_validate(item))
            except ValidationError:
                continue
    return refs, not refs


class ResponsePolicyFilter:
    """Validate candidates against manifest, locator, schema, and owner rules."""

    def __init__(
        self,
        *,
        manifest: CapabilityManifest,
        entities: EntitySet,
        disposition_policy: DispositionPolicy,
        source_locator: SourceObjectLocator | None,
        policy_resolver: SourcePolicyResolver | None = None,
        tool_index: Mapping[str, ToolMeta] | None = None,
    ) -> None:
        self.manifest = manifest
        self.entities = response_entities(entities)
        self.disposition_policy = disposition_policy
        self.source_locator = source_locator
        self.policy_resolver = policy_resolver or SourcePolicyResolver()
        self._tool_index = _tool_index_or_baseline(tool_index)

    def filter_candidates(self, candidates: list[ActionCandidate]) -> list[ActionCandidate]:
        accepted: list[ActionCandidate] = []
        for candidate in candidates:
            filtered = self._filter_one(candidate)
            if filtered is not None:
                accepted.append(filtered)
        return accepted

    def _filter_one(self, candidate: ActionCandidate) -> ActionCandidate | None:
        tool_name = candidate.tool_name
        if tool_name.startswith(_QUERY_TOOL_PREFIX):
            logger.debug("PolicyFilter: reject query tool %s", tool_name)
            return None

        meta = self._tool_index.get(tool_name)
        if meta is None:
            logger.debug("PolicyFilter: unknown tool %s", tool_name)
            return None

        if tool_name != VIRTUAL_DISPOSITION_TOOL:
            if tool_name not in self.manifest.allowed_operations:
                logger.debug("PolicyFilter: tool %s not in manifest", tool_name)
                return None
            if not meta.executable:
                logger.debug("PolicyFilter: non-executable tool %s", tool_name)
                return None

        if not self._validate_parameters(tool_name, candidate):
            return None

        if candidate.action_template_snapshot is not None:
            supported, _ = manifest_supports_template_capabilities(
                self.manifest,
                candidate.action_template_snapshot.required_capabilities,
            )
            if not supported:
                logger.debug(
                    "PolicyFilter: playbook template capability unsupported for %s",
                    tool_name,
                )
                return None

        if tool_name in _NON_TARGET_TOOLS:
            return candidate

        if candidate.target_type is None or candidate.target is None:
            logger.debug("PolicyFilter: missing target for %s", tool_name)
            return None

        if meta is not None and candidate.target_type not in meta.target_types:
            logger.debug(
                "PolicyFilter: target_type %s not allowed for %s",
                candidate.target_type,
                tool_name,
            )
            return None

        if not self._entity_exists(candidate.target_type, candidate.target):
            logger.debug(
                "PolicyFilter: target %s:%s not grounded in EntitySet",
                candidate.target_type,
                candidate.target,
            )
            return None

        return candidate

    def _validate_parameters(self, tool_name: str, candidate: ActionCandidate) -> bool:
        model = TOOL_INPUT_MODELS.get(tool_name)
        if model is None:
            return False
        try:
            if tool_name in _NON_TARGET_TOOLS:
                model.model_validate(candidate.parameters)
            else:
                model.model_validate(
                    {
                        "target_type": candidate.target_type,
                        "target": candidate.target,
                        "parameters": candidate.parameters,
                    }
                )
        except ValidationError:
            logger.debug("PolicyFilter: schema validation failed for %s", tool_name, exc_info=True)
            return False
        return True

    def _entity_exists(self, target_type: str, target: str) -> bool:
        if target_type == _TICKET_TARGET or target_type == "channel":
            return True
        if target_type == "account":
            return any(
                (entity.username or entity.entity_id) == target for entity in self.entities.accounts
            )
        if target_type == "ip":
            return any(
                (entity.address or entity.entity_id) == target for entity in self.entities.ips
            )
        if target_type == "domain":
            return any(
                (entity.fqdn or entity.entity_id) == target for entity in self.entities.domains
            )
        if target_type == "host":
            return any(
                (entity.hostname or entity.ip or entity.entity_id) == target
                for entity in self.entities.hosts
            )
        if target_type == "file":
            return any(
                (entity.path or entity.name or entity.hash or entity.entity_id) == target
                for entity in self.entities.files
            )
        if target_type == "process":
            return any(
                (entity.name or entity.entity_id) == target
                or str((entity.attributes or {}).get("bundle_name") or "") == target
                or str((entity.attributes or {}).get("app_id") or "") == target
                for entity in self.entities.processes
            )
        if target_type == "source_object":
            return self.source_locator is not None
        return False

    def resolve_execution_owner(self, tool_name: str) -> ExecutionOwner | None:
        meta = self._tool_index[tool_name]
        if tool_name == VIRTUAL_DISPOSITION_TOOL:
            return ExecutionOwner.XDR_MANAGED
        owners = list(meta.supported_execution_owners)
        if ExecutionOwner.XDR_MANAGED in owners:
            return ExecutionOwner.XDR_MANAGED
        if ExecutionOwner.DIRECT_TOOL in owners:
            return ExecutionOwner.DIRECT_TOOL
        return None

    def writeback_fields(
        self,
        *,
        tool_name: str,
        execution_owner: ExecutionOwner | None,
    ) -> tuple[bool, bool, WritebackReadiness, str | None]:
        writeback_required = self.disposition_policy is DispositionPolicy.REQUIRED
        if not writeback_required:
            return False, False, WritebackReadiness.NOT_REQUIRED, None

        if tool_name == VIRTUAL_DISPOSITION_TOOL:
            readiness_raw = self.manifest.writeback_readiness_for_required()
            readiness = WritebackReadiness(readiness_raw)
            block = self.policy_resolver.readiness_when_required_but_blocked(
                has_writable_locator=self.source_locator is not None,
                capability_state=self.manifest.event_disposition.value,
            )
            applicable = True
            if block:
                readiness = WritebackReadiness(block)
            return True, applicable, readiness, block

        # Entity side-effect actions inherit event policy but do not carry terminal writeback.
        return True, False, WritebackReadiness.NOT_REQUIRED, None


_BLOCK_IP_SOURCE_FIELDS = frozenset({"src_ip", "source_ip"})
_BLOCK_IP_DESTINATION_FIELDS = frozenset({"dst_ip"})
_EXPLICIT_SOURCE_BLOCK_PARAM = "explicit_source_block"


def _block_ip_sort_key(ip: IPEntity) -> tuple[int, int]:
    normalized = str((ip.attributes or {}).get("normalized_field") or "").strip().lower()
    dest_rank = 0 if normalized in _BLOCK_IP_DESTINATION_FIELDS else 1
    ext_rank = 0 if ip.scope == "external" else 1
    return (dest_rank, ext_rank)


def _filter_block_ip_entities(
    ips: list[IPEntity],
    *,
    include_internal_ip: bool,
) -> list[IPEntity]:
    """Default block_ip expansion: external exfil/C2 destinations only (ISSUE-339)."""
    filtered = ips
    if not include_internal_ip:
        filtered = [ip for ip in filtered if ip.scope == "external"]
    return [
        ip
        for ip in filtered
        if str((ip.attributes or {}).get("normalized_field") or "").strip().lower()
        not in _BLOCK_IP_SOURCE_FIELDS
    ]


def resolve_entity_targets(
    tool_name: str,
    entities: EntitySet,
    *,
    prefer_external_ip: bool = True,
    include_internal_ip: bool = False,
    tool_index: Mapping[str, ToolMeta] | None = None,
) -> list[tuple[str, str]]:
    """Map a tool to zero or more (target_type, canonical_target) pairs."""
    entities = response_entities(entities)
    meta = _tool_index_or_baseline(tool_index).get(tool_name)
    if meta is None:
        return []

    if tool_name == "create_ticket":
        return [(_TICKET_TARGET, _TICKET_TARGET)]
    if tool_name == "notify_security_team":
        return [("channel", _CHANNEL_TARGET)]

    targets: list[tuple[str, str]] = []
    for target_type in meta.target_types:
        if target_type == "account":
            targets.extend(
                ("account", acct.username or acct.entity_id) for acct in entities.accounts
            )
        elif target_type == "ip":
            ips = list(entities.ips)
            if tool_name == "block_ip":
                ips = _filter_block_ip_entities(ips, include_internal_ip=include_internal_ip)
                if prefer_external_ip:
                    ips.sort(key=_block_ip_sort_key)
            elif prefer_external_ip:
                ips.sort(key=lambda item: 0 if item.scope == "external" else 1)
            targets.extend(
                ("ip", ip.address or ip.entity_id) for ip in ips if ip.address or ip.entity_id
            )
        elif target_type == "domain":
            targets.extend(("domain", dom.fqdn or dom.entity_id) for dom in entities.domains)
        elif target_type == "host":
            targets.extend(
                ("host", host.hostname or host.ip or host.entity_id)
                for host in entities.hosts
                if host.hostname or host.ip or host.entity_id
            )
        elif target_type == "file":
            targets.extend(
                ("file", file.path or file.name or file.entity_id)
                for file in entities.files
                if file.path or file.name or file.entity_id
            )
        elif target_type == "process":
            targets.extend(
                ("process", proc.name or proc.entity_id)
                for proc in entities.processes
                if proc.name or proc.entity_id
            )
    # Deduplicate while preserving order.
    seen: set[tuple[str, str]] = set()
    ordered: list[tuple[str, str]] = []
    for item in targets:
        if item not in seen:
            seen.add(item)
            ordered.append(item)
    return ordered


def expand_rule_candidates(
    rule_actions: list[ResponseRuleAction],
    entities: EntitySet,
    *,
    tool_index: Mapping[str, ToolMeta] | None = None,
    include_internal_ip: bool = False,
) -> list[ActionCandidate]:
    candidates: list[ActionCandidate] = []
    index = _tool_index_or_baseline(tool_index)
    for rule in rule_actions:
        if rule.tool_name in _NON_TARGET_TOOLS:
            params = (
                {
                    "title": "Security investigation follow-up",
                    "description": "Auto-generated ticket",
                }
                if rule.tool_name == "create_ticket"
                else {"message": "Automated response plan notification", "channels": ["email"]}
            )
            target_type = _TICKET_TARGET if rule.tool_name == "create_ticket" else "channel"
            target = _TICKET_TARGET if rule.tool_name == "create_ticket" else _CHANNEL_TARGET
            candidates.append(
                ActionCandidate(
                    tool_name=rule.tool_name,
                    target_type=target_type,
                    target=target,
                    parameters=params,
                    reason="rule fallback",
                    step_order=rule.step_order,
                )
            )
            continue

        pairs = resolve_entity_targets(
            rule.tool_name,
            entities,
            tool_index=index,
            include_internal_ip=include_internal_ip,
        )
        probe_rows = get_operation_catalog_port().action_targets(
            rule.tool_name,
            entities,
            include_internal_ip=include_internal_ip,
        )
        rows = (
            probe_rows
            if probe_rows is not None
            else [(target_type, target, {}) for target_type, target in pairs]
        )
        for target_type, target, params in rows:
            candidates.append(
                ActionCandidate(
                    tool_name=rule.tool_name,
                    target_type=target_type,
                    target=target,
                    parameters=dict(params),
                    reason="rule fallback",
                    step_order=rule.step_order,
                )
            )
    return candidates


def candidates_from_playbook(
    playbook: Playbook,
    entities: EntitySet,
    *,
    playbook_ref: PlaybookRef | None = None,
    tool_index: Mapping[str, ToolMeta] | None = None,
) -> list[ActionCandidate]:
    candidates: list[ActionCandidate] = []
    index = _tool_index_or_baseline(tool_index)
    for step in playbook.steps:
        template_snapshot = build_action_template_snapshot(step)
        if step.tool_name.startswith(_QUERY_TOOL_PREFIX):
            continue
        if step.tool_name not in index:
            continue
        if step.tool_name in _NON_TARGET_TOOLS:
            params = (
                {"title": step.action_name, "description": step.expected_outcome}
                if step.tool_name == "create_ticket"
                else {"message": step.action_name, "channels": ["email"]}
            )
            target_type = _TICKET_TARGET if step.tool_name == "create_ticket" else "channel"
            target = _TICKET_TARGET if step.tool_name == "create_ticket" else _CHANNEL_TARGET
            candidates.append(
                ActionCandidate(
                    tool_name=step.tool_name,
                    target_type=target_type,
                    target=target,
                    parameters=params,
                    reason=step.action_name,
                    step_order=step.step_order,
                    playbook_id=playbook.playbook_id,
                    playbook_ref=playbook_ref,
                    action_template_snapshot=template_snapshot,
                )
            )
            continue
        pairs = resolve_entity_targets(
            step.tool_name,
            entities,
            tool_index=index,
            include_internal_ip=playbook.event_type is EventType.B1_DSOFTBUS,
        )
        probe_rows = get_operation_catalog_port().action_targets(
            step.tool_name,
            entities,
            include_internal_ip=playbook.event_type is EventType.B1_DSOFTBUS,
        )
        rows = (
            probe_rows
            if probe_rows is not None
            else [(target_type, target, {}) for target_type, target in pairs]
        )
        for target_type, target, params in rows:
            candidates.append(
                ActionCandidate(
                    tool_name=step.tool_name,
                    target_type=target_type,
                    target=target,
                    parameters=dict(params),
                    reason=step.action_name,
                    step_order=step.step_order,
                    playbook_id=playbook.playbook_id,
                    playbook_ref=playbook_ref,
                    action_template_snapshot=template_snapshot,
                )
            )
    return candidates


def approved_terminal_for_context(
    *,
    disposition_only: bool,
    final_verdict: FinalVerdict | str | None,
) -> list[SourceDisposition]:
    verdict = final_verdict
    if isinstance(verdict, str):
        try:
            verdict = FinalVerdict(verdict)
        except ValueError:
            verdict = None
    if disposition_only or verdict == FinalVerdict.FALSE_POSITIVE:
        return [SourceDisposition.IGNORED]
    return [SourceDisposition.CONTAINED, SourceDisposition.COMPLETED]


def sort_candidates(
    candidates: list[ActionCandidate],
    *,
    tool_index: Mapping[str, ToolMeta] | None = None,
) -> list[ActionCandidate]:
    index = _tool_index_or_baseline(tool_index)

    def sort_key(item: ActionCandidate) -> tuple[int, int, str]:
        meta = index.get(item.tool_name)
        level = meta.action_level if meta is not None else ActionLevel.L0
        level_order = int(level.value[1]) if level.value.startswith("l") else 99
        return (level_order, item.step_order, item.tool_name)

    return sorted(candidates, key=sort_key)


def _filter_probe_category_actions(
    candidates: list[Any],
    *,
    event_type: Any,
    entities: Any,
) -> list[Any]:
    """Drop probe operations the event category is not allowed to store."""
    catalog_port = get_operation_catalog_port()
    filter_actions_for_category = catalog_port.filter_actions_for_category
    strip_legacy_enterprise_actions = catalog_port.strip_legacy_enterprise_actions
    looks_like_bundle_name = catalog_port.looks_like_bundle_name
    probe_categories = catalog_port.event_categories()

    category = event_type.value if hasattr(event_type, "value") else str(event_type or "")
    if category not in probe_categories:
        return candidates
    has_bundle = any(
        looks_like_bundle_name((getattr(proc, "attributes", None) or {}).get("bundle_name"))
        or looks_like_bundle_name((getattr(proc, "attributes", None) or {}).get("bundleName"))
        or looks_like_bundle_name(getattr(proc, "name", None))
        for proc in getattr(entities, "processes", []) or []
    )
    has_sha = any(
        bool(getattr(file_ent, "hash", None) or getattr(file_ent, "path", None))
        for file_ent in getattr(entities, "files", []) or []
    )
    kept: list[Any] = []
    for candidate in candidates:
        tool_name = str(getattr(candidate, "tool_name", "") or "")
        if tool_name in {
            "update_source_event_disposition", "create_ticket", "notify_security_team"
        }:
            kept.append(candidate)
            continue
        params = getattr(candidate, "parameters", None) or {}
        allowed = filter_actions_for_category(
            category,
            [{"tool_name": tool_name}],
            has_bundle_name=has_bundle,
            has_sha256=has_sha,
            human_confirmed_watch_dir=params.get("human_confirmed_watch_dir") is True,
        )
        if allowed:
            reason = getattr(candidate, "reason", None)
            if isinstance(reason, str):
                cleaned_reason = strip_legacy_enterprise_actions(reason)
                try:
                    object.__setattr__(candidate, "reason", cleaned_reason)
                except Exception:
                    pass
            kept.append(candidate)
    return _drop_disable_already_covered_by_mute(kept)


def _drop_disable_already_covered_by_mute(candidates: list[Any]) -> list[Any]:
    """Probe mute already calls SetDisablePolicy for camera and microphone."""
    covered: set[str] = set()
    for candidate in candidates:
        if str(getattr(candidate, "tool_name", "") or "") != "SET_MUTE_POLICY":
            continue
        params = getattr(candidate, "parameters", None) or {}
        caller = str(params.get("callerType") or "").upper()
        if caller == "CAMERA":
            covered.add("ohos.permission.CAMERA")
        elif caller == "MICROPHONE":
            covered.add("ohos.permission.MICROPHONE")
    if not covered:
        return candidates
    kept: list[Any] = []
    for candidate in candidates:
        if str(getattr(candidate, "tool_name", "") or "") == "SET_DISABLE_POLICY":
            params = getattr(candidate, "parameters", None) or {}
            if str(params.get("permissionName") or "") in covered:
                continue
        kept.append(candidate)
    return kept


def _cap_low_severity_candidates(
    candidates: list[ActionCandidate],
    severity: Severity,
    *,
    disposition_only: bool,
) -> list[ActionCandidate]:
    """Issue-057: ordinary low-severity investigations cap at create_ticket."""
    if disposition_only or severity is not Severity.LOW:
        return candidates
    return [candidate for candidate in candidates if candidate.tool_name == "create_ticket"]


def _enforce_execution_owner_consistency(
    candidates: list[ActionCandidate],
    policy_filter: ResponsePolicyFilter,
) -> list[ActionCandidate]:
    """Drop competing entity-class DIRECT_TOOL when XDR_MANAGED actions are also planned.

    L1 direct-only tools (ticket/notify/close_false_positive_ticket) may coexist
    with XDR-managed entity actions (ISSUE-315 / FIX-RISK-001).
    """
    owners = {
        policy_filter.resolve_execution_owner(candidate.tool_name)
        for candidate in candidates
        if candidate.tool_name != VIRTUAL_DISPOSITION_TOOL
    }
    owners.discard(None)
    if ExecutionOwner.XDR_MANAGED not in owners or ExecutionOwner.DIRECT_TOOL not in owners:
        return candidates
    return [
        candidate
        for candidate in candidates
        if candidate.tool_name == VIRTUAL_DISPOSITION_TOOL
        or policy_filter.resolve_execution_owner(candidate.tool_name)
        is not ExecutionOwner.DIRECT_TOOL
        or candidate.tool_name in _L1_DIRECT_COEXIST_WITH_XDR
    ]


class ResponseAgent(BaseAgent[ResponseAgentInput, ResponsePlan]):
    """Generate ResponsePlan and persist idempotent PENDING Actions."""

    agent_name = "response_agent"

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
        playbook_kb_service: Any | None = None,
        playbook_release_service: Any | None = None,
        capability_manifest: CapabilityManifest | None = None,
        session_factory: async_sessionmaker[AsyncSession] | None = None,
        scenario_id: str | None = None,
        tool_index: Mapping[str, ToolMeta] | None = None,
    ) -> None:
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
        self.playbook_kb_service = playbook_kb_service
        self.playbook_release_service = playbook_release_service
        # P0-03：生产 / live 处置链路强制真实能力清单；Mock 回退仅限 dev/test。
        # 生产命中 Mock 回退即 raise，禁止据此派发。
        if capability_manifest is None:
            from app.core.config import get_settings, is_mock_disposition_mode

            settings = get_settings()
            if settings.is_production() or not is_mock_disposition_mode(settings.disposition_mode):
                raise RuntimeError(
                    "live_requires_approved_capability_manifest: "
                    "production/live ResponseAgent requires a real capability manifest"
                )
            capability_manifest = build_mock_capability_manifest()
        self.capability_manifest = capability_manifest
        self.session_factory = session_factory
        self.scenario_id = scenario_id
        self._tool_index = _tool_index_or_baseline(tool_index)
        self.last_generated_by: ResponsePlanGeneratedBy = ResponsePlanGeneratedBy.TEMPLATE

    @staticmethod
    def _apply_probe_capability_gate(candidates: list[Any], source_locator: Any) -> list[Any]:
        """P0-03：按设备目录快照过滤探针操作候选。

        目录（适配器声明∩设备近期实证）拒绝的操作不得出现在可执行建议；
        无会话不能证明可执行。非探针来源仍由对应适配器判定。
        """
        if not candidates or getattr(source_locator, "source_product", None) not in (
            None, "ohos_probe", "ohos_edr_probe"
        ):
            return candidates
        connector_id = getattr(source_locator, "connector_id", None)
        catalog_port = get_operation_catalog_port()
        operations = catalog_port.operations()
        device = (
            get_endpoint_disposition_port().get_session_manager().get_session(connector_id)
            if isinstance(connector_id, str) and connector_id else None
        )
        catalog = catalog_port.operation_catalog(device)
        kept: list[Any] = []
        for candidate in candidates:
            name = str(getattr(candidate, "tool_name", "") or "")
            if name in operations and catalog_port.target_capability_denial(
                catalog, name, getattr(candidate, "parameters", None)
            ):
                continue
            kept.append(candidate)
        return kept

    async def _run(self, input: ResponseAgentInput) -> ResponsePlan:
        ctx = await self._load_context(input)
        plan_revision = int(ctx.get("plan_revision") or 1)
        disposition_only = bool(ctx.get("disposition_only_intent"))
        disposition_policy = ctx.get("disposition_policy") or DispositionPolicy.REQUIRED
        if isinstance(disposition_policy, str):
            disposition_policy = DispositionPolicy(disposition_policy)

        triage = await self._load_triage(input, ctx)
        entities = EntitySet()
        if triage is not None:
            entities = ctx.get("response_entities") or response_entities(triage.entities)
        severity = input.risk_assessment.severity
        if triage is not None:
            severity = max(severity, triage.severity, key=_severity_rank)
        event_type = triage.event_type if triage is not None else EventType.A1_PROCESS

        source_locator = ctx.get("source_locator")
        policy_filter = ResponsePolicyFilter(
            manifest=self.capability_manifest,
            entities=entities,
            disposition_policy=disposition_policy,
            source_locator=source_locator,
            tool_index=self._tool_index,
        )

        candidates: list[ActionCandidate] = []
        generated_by = ResponsePlanGeneratedBy.TEMPLATE
        strategy = ""

        if disposition_only:
            candidates = []
            generated_by = ResponsePlanGeneratedBy.TEMPLATE
            strategy = "disposition-only: deferred terminal writeback only"
        else:
            candidates, generated_by, strategy = await self._generate_candidates(
                input=input,
                triage=triage,
                entities=entities,
                event_type=event_type,
                severity=severity,
                ctx=ctx,
            )

        candidates = policy_filter.filter_candidates(candidates)
        candidates = _filter_probe_category_actions(
            candidates,
            event_type=event_type,
            entities=entities,
        )
        strategy = get_operation_catalog_port().strip_legacy_enterprise_actions(strategy)
        # ISSUE-248: evidence sufficiency has priority over containment alignment.
        # collection_failed / zero-evidence evidence_limited must not encourage
        # or retain L2+ actions even when risk_score/severity floors are high.
        evidence_high_impact_blocked = evidence_blocks_high_impact_actions(
            evidence_output=input.evidence_output,
            risk_assessment=input.risk_assessment,
        )
        rule_actions = get_rule_actions(event_type, severity)
        containment_needed = (
            not evidence_high_impact_blocked
            and requires_threat_aligned_containment(
                severity=severity,
                risk_assessment=input.risk_assessment,
                final_verdict=ctx.get("final_verdict"),
                entities=entities,
                disposition_only=disposition_only,
                evidence_output=input.evidence_output,
            )
        )
        if containment_needed and (
            not any(item.tool_name in CONTAINMENT_TOOLS for item in rule_actions)
            or (event_type is EventType.A3_NETWORK and severity is Severity.MEDIUM)
        ):
            # Lift fallback pool to HIGH when threat-aligned containment is required.
            rule_actions = get_rule_actions(event_type, Severity.HIGH)
        rule_fallback_pool = policy_filter.filter_candidates(
            expand_rule_candidates(
                rule_actions,
                entities,
                tool_index=policy_filter._tool_index,
                include_internal_ip=event_type is EventType.B1_DSOFTBUS,
            ),
        )
        if not evidence_high_impact_blocked:
            candidates, generated_by, strategy = apply_containment_quality_gate(
                candidates=candidates,
                rule_fallback_candidates=rule_fallback_pool,
                generated_by=generated_by,
                strategy=strategy,
                severity=severity,
                risk_assessment=input.risk_assessment,
                final_verdict=ctx.get("final_verdict"),
                entities=entities,
                event_type=event_type,
                disposition_only=disposition_only,
                evidence_output=input.evidence_output,
            )
        candidates, generated_by, strategy = apply_identity_containment_dedup_gate(
            candidates=candidates,
            generated_by=generated_by,
            strategy=strategy,
            disposition_only=disposition_only,
        )

        def _resolve_tool_level(tool_name: str) -> ActionLevel:
            meta = policy_filter._tool_index.get(tool_name)
            return meta.action_level if meta is not None else ActionLevel.L0

        candidates, generated_by, strategy = apply_evidence_sufficiency_gate(
            candidates=candidates,
            generated_by=generated_by,
            strategy=strategy,
            evidence_output=input.evidence_output,
            risk_assessment=input.risk_assessment,
            disposition_only=disposition_only,
            resolve_tool_level=_resolve_tool_level,
            fallback_safe_candidates=rule_fallback_pool,
        )
        candidates = sort_candidates(candidates, tool_index=policy_filter._tool_index)
        candidates = _cap_low_severity_candidates(
            candidates,
            severity,
            disposition_only=disposition_only,
        )
        candidates = _enforce_execution_owner_consistency(candidates, policy_filter)
        # P0-03：生成器与目录/派发共用同一份设备能力快照；
        # 目录拒绝的探针操作不得进入可执行建议。
        candidates = self._apply_probe_capability_gate(candidates, source_locator)

        if self.capability_manifest.event_disposition != CapabilityState.SUPPORTED:
            candidates = [c for c in candidates if c.tool_name != VIRTUAL_DISPOSITION_TOOL]
        elif disposition_policy is DispositionPolicy.REQUIRED:
            deferred = self._build_deferred_candidate(
                source_locator=source_locator,
                approved=approved_terminal_for_context(
                    disposition_only=disposition_only,
                    final_verdict=ctx.get("final_verdict"),
                ),
            )
            candidates = [c for c in candidates if c.tool_name != VIRTUAL_DISPOSITION_TOOL]
            candidates.append(deferred)

        if disposition_only:
            candidates = [c for c in candidates if c.tool_name == VIRTUAL_DISPOSITION_TOOL]

        # ISSUE-361: drop default src/VPN block_ip after 328/339 coverage merge.
        # Quality gate never injects source block_ip; this only affects LLM/playbook.
        dropped_source_ips: list[str] = []
        kept_candidates: list[ActionCandidate] = []
        for candidate in candidates:
            kept = _apply_block_ip_source_policy(candidate, entities=entities)
            if kept is None:
                if candidate.target:
                    dropped_source_ips.append(candidate.target)
                continue
            kept_candidates.append(kept)
        candidates = kept_candidates
        if dropped_source_ips:
            strategy = _strip_dropped_source_block_ips_from_strategy(strategy, dropped_source_ips)

        candidates = _filter_probe_category_actions(
            candidates,
            event_type=event_type,
            entities=entities,
        )

        actions = self._materialize_actions(
            event_id=input.event_id,
            plan_revision=plan_revision,
            candidates=candidates,
            policy_filter=policy_filter,
            disposition_policy=disposition_policy,
            source_locator=source_locator,
        )

        plan = ResponsePlan(
            plan_id=generate_response_plan_id(input.event_id, plan_revision),
            actions=actions,
            strategy_summary=strategy or "response plan generated",
            generated_by=generated_by,
        )
        self.last_generated_by = generated_by

        if self.session_factory is not None:
            await self._persist_actions(input.event_id, plan_revision, actions, plan)
        elif self.event_service is not None:
            old_revision = int(plan_revision) - 1
            if old_revision >= 1:
                supersede = getattr(self.event_service, "supersede_undeployed_deferred", None)
                if supersede is not None:
                    await supersede(
                        input.event_id,
                        old_revision=old_revision,
                        new_revision=plan_revision,
                    )
            upsert = getattr(self.event_service, "upsert_response_plan_actions", None)
            if upsert is not None:
                actions = await upsert(
                    input.event_id,
                    plan_revision=plan_revision,
                    actions=actions,
                    response_plan=plan,
                )
                plan = ResponsePlan(
                    plan_id=plan.plan_id,
                    actions=actions,
                    strategy_summary=plan.strategy_summary,
                    generated_by=plan.generated_by,
                )

        await self._write_response_plan(input.event_id, plan)
        return plan

    async def _generate_candidates(
        self,
        *,
        input: ResponseAgentInput,
        triage: TriageResult | None,
        entities: EntitySet,
        event_type: EventType,
        severity: Severity,
        ctx: dict[str, Any],
    ) -> tuple[list[ActionCandidate], ResponsePlanGeneratedBy, str]:
        rag_output = ctx.get("rag_output")
        playbook_refs, invalid_playbook_refs = _parse_playbook_refs(rag_output)

        if invalid_playbook_refs:
            logger.warning(
                "ResponseAgent playbook refs invalid event=%s",
                input.event_id,
            )
            return (
                expand_rule_candidates(
                    get_rule_actions(event_type, severity),
                    entities,
                    tool_index=self._tool_index,
                    include_internal_ip=event_type is EventType.B1_DSOFTBUS,
                ),
                ResponsePlanGeneratedBy.TEMPLATE,
                "playbook_refs_invalid; DEFAULT_RESPONSE_RULES fallback",
            )

        playbook_resolution_failed_note: str | None = None

        if playbook_refs and self.playbook_release_service is not None:
            try:
                playbook, release = await self.playbook_release_service.resolve_playbook_ref(
                    playbook_refs[0],
                    allow_retired=False,
                )
                pinned_ref = playbook_refs[0].model_copy(
                    update={"lifecycle_state": release.lifecycle_state},
                )
                return (
                    candidates_from_playbook(
                        playbook,
                        entities,
                        playbook_ref=pinned_ref,
                        tool_index=self._tool_index,
                    ),
                    ResponsePlanGeneratedBy.TEMPLATE,
                    f"playbook {playbook.playbook_id}@{release.release_version}",
                )
            except ShadowValidationError as exc:
                logger.warning(
                    "ResponseAgent playbook resolution failed event=%s err=%s",
                    input.event_id,
                    exc.error_message,
                )
                playbook_resolution_failed_note = f"playbook resolution failed ({exc.error_code})"
            except ValidationError as exc:
                logger.warning(
                    "ResponseAgent playbook ref invalid event=%s err=%s",
                    input.event_id,
                    exc,
                )
                playbook_resolution_failed_note = "playbook ref invalid"
        elif playbook_refs and self.playbook_kb_service is not None:
            # Legacy/test bootstrap only — production wires playbook_release_service.
            playbook = await self._load_playbook_legacy(playbook_refs[0].playbook_id)
            if playbook is not None:
                return (
                    candidates_from_playbook(
                        playbook,
                        entities,
                        playbook_ref=playbook_refs[0],
                        tool_index=self._tool_index,
                    ),
                    ResponsePlanGeneratedBy.TEMPLATE,
                    f"playbook {playbook.playbook_id}",
                )

        llm_fallback_reason = "llm empty"
        if self.llm_client is not None and triage is not None:
            try:
                llm_candidates, strategy_summary = await self._generate_with_llm(
                    input=input,
                    triage=triage,
                    entities=entities,
                    final_verdict=ctx.get("final_verdict"),
                )
                if llm_candidates:
                    summary = (strategy_summary or "").strip() or "LLM proposed candidate actions"
                    if playbook_resolution_failed_note:
                        summary = f"{playbook_resolution_failed_note}; {summary}"
                    return (
                        llm_candidates,
                        ResponsePlanGeneratedBy.LLM,
                        summary[:500],
                    )
            except SoftTimeLimitExceeded:
                raise
            except Exception as exc:
                logger.warning(
                    "ResponseAgent LLM path failed event=%s err=%s",
                    input.event_id,
                    exc,
                )
                llm_fallback_reason = "llm failed"

        rule_actions = get_rule_actions(event_type, severity)
        if playbook_resolution_failed_note:
            strategy = f"{playbook_resolution_failed_note}; {llm_fallback_reason}; rule fallback"
        else:
            strategy = "DEFAULT_RESPONSE_RULES fallback"
        return (
            expand_rule_candidates(
                rule_actions,
                entities,
                tool_index=self._tool_index,
                include_internal_ip=event_type is EventType.B1_DSOFTBUS,
            ),
            ResponsePlanGeneratedBy.TEMPLATE,
            strategy,
        )

    async def _generate_with_llm(
        self,
        *,
        input: ResponseAgentInput,
        triage: TriageResult,
        entities: EntitySet,
        final_verdict: FinalVerdict | str | None = None,
    ) -> tuple[list[ActionCandidate], str]:
        assert self.llm_client is not None
        source_snapshot: dict[str, Any] | None = None
        if self.working_memory is not None:
            try:
                raw_snapshot = await self.working_memory.read(input.event_id, "source_snapshot")
                if isinstance(raw_snapshot, dict):
                    source_snapshot = get_parameter_view_port().safe_snapshot(raw_snapshot)
            except Exception:
                logger.debug("optional WM read failed key=source_snapshot", exc_info=True)
        raw_alert_snapshot: dict[str, Any] | None = None
        if self.event_service is not None:
            getter = getattr(self.event_service, "get_event", None)
            if getter is not None:
                try:
                    event = await getter(input.event_id)
                    snapshot = getattr(event, "raw_alert_snapshot", None)
                    if isinstance(snapshot, dict):
                        raw_alert_snapshot = get_parameter_view_port().safe_snapshot(snapshot)
                except Exception:
                    logger.debug(
                        "event_service.get_event failed for scenario resolve",
                        exc_info=True,
                    )
        available = sorted(
            name
            for name in self.capability_manifest.allowed_operations
            if not name.startswith(_QUERY_TOOL_PREFIX) and name != VIRTUAL_DISPOSITION_TOOL
        )
        # ISSUE-248: soft prompt constraint — hide L2+ tools when evidence is
        # insufficient. Hard gate in apply_evidence_sufficiency_gate still enforces.
        if evidence_blocks_high_impact_actions(
            evidence_output=input.evidence_output,
            risk_assessment=input.risk_assessment,
        ):
            tool_index = self._tool_index
            capped: list[str] = []
            for name in available:
                meta = tool_index.get(name)
                level = meta.action_level if meta is not None else ActionLevel.L0
                level_rank = int(level.value[1]) if level.value.startswith("l") else 99
                if level_rank <= 1:
                    capped.append(name)
            available = capped
        messages = build_response_plan_messages(
            triage_result=triage,
            risk_assessment=input.risk_assessment,
            evidence_output=input.evidence_output,
            available_tools=available,
            entities_summary=_entities_summary(entities),
            final_verdict=final_verdict,
        )
        response = await self.llm_client.chat(
            self.context_compressor.prepare(messages, self.agent_name),
            event_id=input.event_id,
            agent_name=self.agent_name,
            prompt_key="response_plan",
            scenario_id=resolve_llm_scenario_id(
                override=self.scenario_id,
                source_snapshot=source_snapshot,
                raw_alert_snapshot=raw_alert_snapshot,
            ),
            json_mode=True,
            response_model=ResponsePlanLLMResponse,
            timeout=resolve_structured_prompt_timeout("response_plan"),
            max_tokens=2048,
        )
        if isinstance(response.parsed, ResponsePlanLLMResponse):
            wire = response.parsed
        else:
            data = json.loads(response.content)
            if not isinstance(data, dict):
                raise LLMError("response_plan LLM response is not an object")
            wire = ResponsePlanLLMResponse.model_validate(data)

        candidates: list[ActionCandidate] = []
        for idx, item in enumerate(wire.actions):
            tool_name = item.tool_name.strip()
            if not tool_name or tool_name == VIRTUAL_DISPOSITION_TOOL:
                continue
            params = dict(item.parameters or {})
            params.pop(_EXPLICIT_SOURCE_BLOCK_PARAM, None)
            grounded = get_operation_catalog_port().ground_proposal(
                tool_name,
                item.target_type,
                item.target,
                params,
                entities,
                include_internal_ip=triage.event_type is EventType.B1_DSOFTBUS,
            )
            for target_type, target, grounded_params in grounded:
                candidates.append(
                    ActionCandidate(
                        tool_name=tool_name,
                        target_type=target_type or item.target_type,
                        target=target or item.target,
                        parameters=grounded_params,
                        reason=item.reason or "llm proposal",
                        step_order=idx + 1,
                    )
                )
        return candidates, wire.strategy_summary or ""

    def _build_deferred_candidate(
        self,
        *,
        source_locator: SourceObjectLocator | None,
        approved: list[SourceDisposition],
    ) -> ActionCandidate:
        return ActionCandidate(
            tool_name=VIRTUAL_DISPOSITION_TOOL,
            target_type="source_object",
            target=source_locator.source_object_id if source_locator else None,
            parameters={
                "approved_terminal_dispositions": [item.value for item in approved],
            },
            reason="deferred EVENT_STATUS_UPDATE after effect verification",
            step_order=9999,
        )

    def _materialize_actions(
        self,
        *,
        event_id: str,
        plan_revision: int,
        candidates: list[ActionCandidate],
        policy_filter: ResponsePolicyFilter,
        disposition_policy: DispositionPolicy,
        source_locator: SourceObjectLocator | None,
    ) -> list[Action]:
        index = policy_filter._tool_index
        locator_hash = compute_source_locator_hash(source_locator)
        actions: list[Action] = []
        for candidate in candidates:
            meta = index.get(candidate.tool_name)
            if meta is None:
                continue
            owner = policy_filter.resolve_execution_owner(candidate.tool_name)

            approved = [
                SourceDisposition(value)
                for value in candidate.parameters.get("approved_terminal_dispositions", [])
                if value in {item.value for item in TERMINAL_SOURCE_DISPOSITIONS}
            ]
            if candidate.tool_name == VIRTUAL_DISPOSITION_TOOL and not approved:
                approved = approved_terminal_for_context(
                    disposition_only=True,
                    final_verdict=None,
                )
            template_hash = compute_template_hash(approved)

            params = dict(candidate.parameters)
            if (
                candidate.tool_name not in _NON_TARGET_TOOLS
                and candidate.tool_name != VIRTUAL_DISPOSITION_TOOL
            ):
                params = dict(candidate.parameters)

            normalized_hash = compute_normalized_params_hash(params)
            phase = (
                ActionExecutionPhase.POST_VERIFY
                if candidate.tool_name == VIRTUAL_DISPOSITION_TOOL
                else ActionExecutionPhase.IMMEDIATE
            )
            binding_hash = compute_playbook_binding_hash(
                playbook_ref=candidate.playbook_ref,
                template_snapshot=candidate.action_template_snapshot,
            )
            fingerprint = compute_action_fingerprint(
                event_id=event_id,
                plan_revision=plan_revision,
                tool_name=candidate.tool_name,
                target_type=candidate.target_type,
                canonical_target=candidate.target,
                normalized_params_hash=normalized_hash,
                execution_owner=owner,
                source_locator_hash=locator_hash,
                execution_phase=phase,
                approved_template_hash=template_hash,
                playbook_binding_hash=binding_hash,
            )
            action_id = derive_stable_action_id(fingerprint)
            wb_required, wb_applicable, wb_readiness, wb_block = policy_filter.writeback_fields(
                tool_name=candidate.tool_name,
                execution_owner=owner,
            )
            idempotency_key = None
            if candidate.tool_name == VIRTUAL_DISPOSITION_TOOL:
                idempotency_key = derive_disposition_idempotency_key(
                    action_id=action_id,
                    plan_revision=plan_revision,
                    intent_kind=DispositionIntentKind.EVENT_STATUS_UPDATE,
                )

            action = Action(
                action_id=action_id,
                event_id=event_id,
                plan_revision=plan_revision,
                action_fingerprint=fingerprint,
                action_category=ActionCategory.RESPONSE,
                action_name=meta.description or candidate.tool_name,
                tool_name=candidate.tool_name,
                action_level=meta.action_level,
                execution_phase=phase,
                activation_condition=(
                    "after_effect_resolution"
                    if candidate.tool_name == VIRTUAL_DISPOSITION_TOOL
                    else None
                ),
                approved_operation_template_hash=template_hash or None,
                approved_terminal_dispositions=approved,
                target_type=candidate.target_type,
                target=candidate.target,
                parameters=params,
                status=ActionStatus.PENDING,
                reason=candidate.reason,
                playbook_id=candidate.playbook_id,
                playbook_ref=candidate.playbook_ref,
                action_template_snapshot=candidate.action_template_snapshot,
                provider_name=self.capability_manifest.provider_name,
                execution_owner=owner,
                idempotency_key=idempotency_key,
                writeback_required=wb_required,
                writeback_applicable=wb_applicable,
                writeback_readiness=wb_readiness,
                writeback_block_reason=wb_block,
                disposition_source_ref=source_locator,
            )
            actions.append(action)
        return actions

    async def _persist_actions(
        self,
        event_id: str,
        plan_revision: int,
        actions: list[Action],
        response_plan: ResponsePlan,
    ) -> None:
        assert self.session_factory is not None
        old_revision = int(plan_revision) - 1
        async with self.session_factory() as session:
            async with session.begin():
                if old_revision >= 1:
                    await _supersede_undeployed_deferred(
                        session,
                        event_id=event_id,
                        old_revision=old_revision,
                        new_revision=int(plan_revision),
                    )
                for action in actions:
                    await _upsert_action_row(session, action)
                await append_context_journal_in_session(
                    session,
                    event_id,
                    "response_plan",
                    response_plan.model_dump(mode="json"),
                )

    async def _load_playbook_legacy(self, playbook_id: str) -> Playbook | None:
        if self.playbook_kb_service is None:
            return None
        getter = getattr(self.playbook_kb_service, "get_playbook", None)
        if getter is None:
            return None
        try:
            result = await getter(playbook_id)
        except Exception:
            logger.debug("playbook lookup failed id=%s", playbook_id, exc_info=True)
            return None
        if isinstance(result, Playbook):
            return result
        return None

    async def _load_context(self, input: ResponseAgentInput) -> dict[str, Any]:
        ctx: dict[str, Any] = {"plan_revision": 1}
        if self.working_memory is None:
            return ctx
        for key in (
            "triage_result",
            "execution_plan",
            "rag_output",
            "disposition_only_intent",
            "false_positive_match",
            "event",
        ):
            try:
                value = await self.working_memory.read(input.event_id, key)
            except Exception:
                value = None
            if value is not None:
                ctx[key] = value

        execution_plan = ctx.get("execution_plan")
        if isinstance(execution_plan, dict):
            ctx["plan_revision"] = int(execution_plan.get("revision") or 0) + 1

        event_summary = ctx.get("event")
        if isinstance(event_summary, dict):
            ctx["disposition_policy"] = event_summary.get("disposition_policy")
            ctx["final_verdict"] = event_summary.get("final_verdict")
            ref = (
                event_summary.get("disposition_source_ref")
                or event_summary.get("primary_source_ref")
                or event_summary.get("creation_source_ref")
            )
            if isinstance(ref, dict):
                ctx["source_locator"] = SourceObjectLocator(
                    source_product=str(ref.get("source_product") or "ohos_probe"),
                    source_tenant_id=str(ref.get("source_tenant_id") or "tenant-1"),
                    connector_id=str(ref.get("connector_id") or "conn-mock"),
                    source_kind=SourceObjectKind(
                        str(ref.get("source_kind") or SourceObjectKind.INCIDENT.value)
                    ),
                    source_object_type=ref.get("source_object_type"),
                    source_object_id=str(ref.get("source_object_id") or "INC-UNKNOWN"),
                )

        if self.event_service is not None:
            getter = getattr(self.event_service, "get_event", None)
            if getter is not None:
                try:
                    event = await getter(input.event_id)
                    if event is not None:
                        policy = getattr(event, "disposition_policy", None)
                        if policy is not None:
                            ctx["disposition_policy"] = policy
                        verdict = getattr(event, "final_verdict", None)
                        if verdict is not None and not isinstance(verdict, FinalVerdict):
                            ctx["final_verdict"] = FinalVerdict(verdict)
                        else:
                            ctx["final_verdict"] = verdict
                        ref = getattr(event, "disposition_source_ref", None) or getattr(
                            event, "creation_source_ref", None
                        )
                        ctx.pop("source_locator", None)
                        ctx["response_entities"] = EntitySet()
                        if ref is not None:
                            dumped = (
                                ref.model_dump(mode="json") if hasattr(ref, "model_dump") else ref
                            )
                            if isinstance(dumped, dict):
                                locator = SourceObjectLocator(
                                    source_product=str(
                                        dumped.get("source_product") or "ohos_probe"
                                    ),
                                    source_tenant_id=str(
                                        dumped.get("source_tenant_id") or "tenant-1"
                                    ),
                                    connector_id=str(dumped.get("connector_id") or "conn-mock"),
                                    source_kind=SourceObjectKind(
                                        str(
                                            dumped.get("source_kind")
                                            or SourceObjectKind.INCIDENT.value
                                        )
                                    ),
                                    source_object_type=dumped.get("source_object_type"),
                                    source_object_id=str(
                                        dumped.get("source_object_id") or "INC-UNKNOWN"
                                    ),
                                )
                                ctx["source_locator"] = locator
                                ctx["response_entities"] = response_entities(
                                    event.entities,
                                    locator=locator,
                                    snapshots=getattr(
                                        event, "source_reference_snapshots", None
                                    ),
                                )
                except Exception:
                    logger.debug("event_service.get_event failed", exc_info=True)

        if ctx.get("disposition_only_intent") is None:
            ctx["disposition_only_intent"] = False
        return ctx

    async def _load_triage(
        self,
        input: ResponseAgentInput,
        ctx: dict[str, Any],
    ) -> TriageResult | None:
        raw = ctx.get("triage_result")
        if isinstance(raw, dict):
            return TriageResult.model_validate(raw)
        return None

    async def _write_response_plan(self, event_id: str, plan: ResponsePlan) -> None:
        if self.working_memory is None:
            return
        try:
            await self.working_memory.write(
                event_id,
                "response_plan",
                plan.model_dump(mode="json"),
            )
        except Exception:
            logger.warning(
                "failed to write response_plan to working memory event=%s",
                event_id,
                exc_info=True,
            )


def approval_confidence_for_disposition_only(
    *,
    event_confidence: float | None,
    false_positive_match: dict[str, Any] | None = None,
    fp_adjudication: dict[str, Any] | None = None,
) -> float:
    """Compute approval confidence when RiskAgent was skipped (ISSUE-057 / ISSUE-114)."""
    fp_score = 0.0
    recommendation: str | None = None
    if isinstance(fp_adjudication, dict):
        try:
            fp_score = float(fp_adjudication.get("max_score") or 0.0)
        except (TypeError, ValueError):
            fp_score = 0.0
        recommendation = fp_adjudication.get("recommendation")
    elif isinstance(false_positive_match, dict):
        try:
            fp_score = float(false_positive_match.get("max_score") or 0.0)
        except (TypeError, ValueError):
            fp_score = 0.0
        recommendation = false_positive_match.get("recommendation")
    base = float(event_confidence or 0.0)
    combined = max(base, fp_score)
    if recommendation == "close_as_fp" and fp_score >= FP_HIGH_THRESHOLD:
        return max(combined, FP_HIGH_THRESHOLD)
    return combined


def _severity_rank(severity: Severity) -> int:
    order = {
        Severity.LOW: 0,
        Severity.MEDIUM: 1,
        Severity.HIGH: 2,
        Severity.CRITICAL: 3,
    }
    return order.get(severity, 0)


_HOST_WORKSTATION_MARKERS = re.compile(
    r"(?:^|[-_])(?:wks|pc|lap|workstation|laptop)(?:[-_]|$)",
    re.IGNORECASE,
)
_HOST_SERVER_MARKERS = re.compile(
    r"(?:^|[-_])(?:srv|db|web|dc|sql|ad|fs|mail|server)(?:[-_]|$)",
    re.IGNORECASE,
)


def _infer_host_kind(host: HostEntity) -> str | None:
    attrs = host.attributes or {}
    for key in ("host_kind", "host_role", "business_role", "asset_type"):
        value = str(attrs.get(key) or "").strip().lower()
        if not value:
            continue
        if value in {"workstation", "endpoint", "laptop"}:
            return "workstation"
        if value == "server":
            return "server"
    hostname = (host.hostname or "").strip()
    if hostname:
        is_workstation = bool(_HOST_WORKSTATION_MARKERS.search(hostname))
        is_server = bool(_HOST_SERVER_MARKERS.search(hostname))
        if is_workstation and is_server:
            return None
        if is_workstation:
            return "workstation"
        if is_server:
            return "server"
        return None
    return None


def _host_summary(host: HostEntity) -> dict[str, Any]:
    summary: dict[str, Any] = {}
    if host.hostname:
        summary["hostname"] = host.hostname
    if host.ip:
        summary["ip"] = host.ip
    host_kind = _infer_host_kind(host)
    if host_kind:
        summary["host_kind"] = host_kind
    attrs = host.attributes or {}
    hints: dict[str, Any] = {}
    for key in ("provenance", "source_kind", "asset_hostname", "normalized_field"):
        value = attrs.get(key)
        if value:
            hints[key] = value
    if hints:
        summary["source_hints"] = hints
    if not summary:
        summary["entity_id"] = host.entity_id
    return summary


def _ip_summary(ip: IPEntity) -> dict[str, Any]:
    summary: dict[str, Any] = {"scope": ip.scope}
    if ip.address:
        summary["address"] = ip.address
    else:
        summary["entity_id"] = ip.entity_id
    attrs = ip.attributes or {}
    filtered_attrs: dict[str, Any] = {}
    normalized = attrs.get("normalized_field")
    if normalized:
        filtered_attrs["normalized_field"] = normalized
    for key in ("provenance", "source_kind"):
        value = attrs.get(key)
        if value:
            filtered_attrs[key] = value
    if filtered_attrs:
        summary["attributes"] = filtered_attrs
    return summary


def _entities_summary(entities: EntitySet) -> dict[str, Any]:
    return {
        "accounts": [
            {"username": entity.username or entity.entity_id} for entity in entities.accounts
        ],
        "hosts": [_host_summary(entity) for entity in entities.hosts],
        "ips": [_ip_summary(entity) for entity in entities.ips],
        "domains": [{"fqdn": entity.fqdn or entity.entity_id} for entity in entities.domains],
        "processes": [{"name": entity.name or entity.entity_id} for entity in entities.processes],
        "files": [
            {"path": entity.path or entity.name or entity.entity_id} for entity in entities.files
        ],
    }


def _lookup_ip_entity(entities: EntitySet, target: str | None) -> IPEntity | None:
    if not target:
        return None
    needle = target.strip().lower()
    for ip in entities.ips:
        address = (ip.address or "").strip().lower()
        if address and address == needle:
            return ip
        if ip.entity_id.lower() == needle:
            return ip
    return None


def _explicit_source_block_requested(candidate: ActionCandidate) -> bool:
    params = candidate.parameters or {}
    flag = params.get(_EXPLICIT_SOURCE_BLOCK_PARAM)
    if flag is True:
        return True
    if isinstance(flag, int) and flag == 1:
        return True
    if isinstance(flag, str) and flag.strip().lower() in {"1", "true", "yes"}:
        return True
    return False


def _strip_dropped_source_block_ips_from_strategy(strategy: str, dropped_ips: list[str]) -> str:
    """Remove dropped VPN/source IPs from approval narrative (ISSUE-361)."""
    text = strategy or ""
    if not dropped_ips:
        return text
    for ip in dropped_ips:
        token = (ip or "").strip()
        if not token:
            continue
        text = re.sub(re.escape(token), "", text, flags=re.IGNORECASE)
    text = re.sub(r"[ \t]{2,}", " ", text)
    text = re.sub(r"\s*,\s*,+", ",", text)
    text = re.sub(r"\s*;\s*;+", ";", text)
    text = text.strip(" ,;.")
    note = "source egress block_ip omitted"
    if note in text.lower():
        return text
    return f"{text}; {note}" if text else note


def _apply_block_ip_source_policy(
    candidate: ActionCandidate,
    *,
    entities: EntitySet,
) -> ActionCandidate | None:
    """Drop default block_ip on VPN/source egress IPs; keep exfil/C2 destinations (ISSUE-361).

    Classification uses EntitySet ``normalized_field`` (src_ip / source_ip), not
    reason substring heuristics. Analyst/playbook override:
    parameters.explicit_source_block=true (stripped from LLM proposals).
    """
    if candidate.tool_name != "block_ip" or candidate.target_type != "ip":
        return candidate
    ip_entity = _lookup_ip_entity(entities, candidate.target)
    if ip_entity is None:
        return candidate
    normalized = str((ip_entity.attributes or {}).get("normalized_field") or "").strip().lower()
    if normalized not in _BLOCK_IP_SOURCE_FIELDS:
        return candidate
    if _explicit_source_block_requested(candidate):
        return candidate
    return None


async def _upsert_action_row(session: AsyncSession, action: Action) -> str:
    existing = await session.scalar(
        select(orm.Action).where(orm.Action.action_fingerprint == action.action_fingerprint)
    )
    payload = action.model_dump(mode="json")
    if existing is not None:
        # 升级前的行仍由短 ID 引用。计划、上下文日志及后续审批必须使用真实主键。
        if existing.action_id != action.action_id:
            action.action_id = existing.action_id
            action.idempotency_key = existing.idempotency_key
        existing.status = payload["status"]
        existing.reason = payload.get("reason")
        existing.updated_at = datetime.now(UTC)
        await session.flush()
        return existing.action_id

    row = orm.Action(
        action_id=action.action_id,
        event_id=action.event_id,
        plan_revision=action.plan_revision,
        action_fingerprint=action.action_fingerprint,
        action_category=payload["action_category"],
        action_name=payload["action_name"],
        tool_name=payload["tool_name"],
        action_level=payload["action_level"],
        execution_phase=payload.get("execution_phase"),
        activation_condition=payload.get("activation_condition"),
        approved_operation_template_hash=payload.get("approved_operation_template_hash"),
        approved_terminal_dispositions=payload.get("approved_terminal_dispositions"),
        target_type=payload.get("target_type"),
        target=payload.get("target"),
        parameters=payload.get("parameters"),
        status=payload["status"],
        auto_execute=payload.get("auto_execute", False),
        reason=payload.get("reason"),
        impact_assessment=payload.get("impact_assessment"),
        playbook_id=payload.get("playbook_id"),
        playbook_ref=payload.get("playbook_ref"),
        action_template_snapshot=payload.get("action_template_snapshot"),
        provider_name=payload.get("provider_name"),
        execution_owner=payload.get("execution_owner"),
        execution_job_id=payload.get("execution_job_id"),
        tool_call_id=payload.get("tool_call_id"),
        idempotency_key=payload.get("idempotency_key"),
        writeback_required=payload.get("writeback_required", False),
        writeback_applicable=payload.get("writeback_applicable", False),
        writeback_readiness=payload.get("writeback_readiness"),
        writeback_block_reason=payload.get("writeback_block_reason"),
        writeback_status=payload.get("writeback_status"),
        disposition_source_ref=payload.get("disposition_source_ref"),
        superseded_by_revision=payload.get("superseded_by_revision"),
        executed_at=payload.get("executed_at"),
        effect_verification_status=payload.get("effect_verification_status"),
        rollback_status=payload.get("rollback_status"),
        source_action_id=payload.get("source_action_id"),
    )
    session.add(row)
    await session.flush()
    return action.action_id


async def _supersede_undeployed_deferred(
    session: AsyncSession,
    *,
    event_id: str,
    old_revision: int,
    new_revision: int,
) -> int:
    """Mark undeployed deferred actions SUPERSEDED when replanning."""
    result = await session.execute(
        update(orm.Action)
        .where(
            orm.Action.event_id == event_id,
            orm.Action.plan_revision == old_revision,
            orm.Action.execution_job_id.is_(None),
            orm.Action.status.in_(
                (
                    ActionStatus.PENDING.value,
                    ActionStatus.WAITING_APPROVAL.value,
                    ActionStatus.APPROVED.value,
                )
            ),
        )
        .values(
            status=ActionStatus.SUPERSEDED.value,
            writeback_applicable=False,
            superseded_by_revision=new_revision,
            updated_at=datetime.now(UTC),
        )
    )
    rowcount = getattr(result, "rowcount", 0) or 0
    return int(rowcount)


__all__ = [
    "ActionCandidate",
    "ResponseAgent",
    "ResponsePolicyFilter",
    "approval_confidence_for_disposition_only",
    "build_mock_capability_manifest",
    "compute_action_fingerprint",
    "derive_stable_action_id",
    "expand_rule_candidates",
    "generate_response_plan_id",
    "resolve_entity_targets",
]
