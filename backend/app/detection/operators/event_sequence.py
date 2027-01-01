"""event_sequence operator — ordered observation subsequence detection (ISSUE-123 / #628)."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime
from typing import Any

from app.core.errors import ValidationError
from app.detection.operators.base import (
    OperatorExecutionContext,
    OperatorMatch,
    bounded_observations,
    handle_missing_group_key,
    observation_matches_criteria,
    should_process_observation,
    unique_user_subject,
)
from app.detection.sequences.evidence import Point as _Point
from app.detection.sequences.evidence import StepRef as _StepRef
from app.detection.sequences.evidence import current_evidence
from app.detection.sequences.privileges import FIELDS, proof, resolve_grants
from app.detection.sequences.releases import (
    ALL_SEQUENCES as SEQUENCES,
)
from app.detection.sequences.releases import (
    PRIVILEGE_RULES,
    TRANSFER_RULES,
    SequenceRelease,
    eligible_rows,
    eligible_step,
    execution_policy,
    frozen_release,
    transfer_trust_matches,
)
from app.detection.sequences.selection import select_evidence
from app.detection.sequences.volume import metered, windows
from app.models.behavior_observation import BehaviorObservation
from app.models.detection_rule import DetectionRuleDefinition, RuleOperatorKind

_KNOWN_SEQUENCE_RELEASES = SEQUENCES


_IndexKey = tuple[tuple[tuple[str, str], ...], tuple[str, ...]]


def _matches_step(row: BehaviorObservation | _StepRef, step: dict[str, object]) -> bool:
    # 仅对已冻结的动作并集逐项匹配，不能跳过类别或其他条件。
    actions = step.get("action")
    if isinstance(actions, str) and "|" in actions:
        if not row.action or row.action not in actions.split("|"):
            return False
        step = {**step, "action": row.action}
    if isinstance(row, _StepRef):
        # 冻结的影子规则只使用动作与类别。入索引前已对完整观察执行准入判断。
        return step == {"action": row.action, "category": row.category}
    return observation_matches_criteria(row, step)


def _ensure_utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _dedupe_observations(observations: list[_Point]) -> list[_Point]:
    """Keep earliest occurrence per observation_id — duplicate refs are ignored."""
    ordered = sorted(observations, key=lambda item: (item.observed_at, item.observation_id))
    seen: set[str] = set()
    deduped: list[_Point] = []
    for observation in ordered:
        if observation.observation_id in seen:
            continue
        seen.add(observation.observation_id)
        deduped.append(observation)
    return deduped


def _resolve_sequence_release(rule: DetectionRuleDefinition) -> tuple[SequenceRelease, int]:
    criteria = rule.match_criteria
    sequence_id = criteria.get("sequence_id")
    if not isinstance(sequence_id, str) or not sequence_id:
        raise ValidationError(
            "event_sequence requires sequence_id in match_criteria",
            details={"rule_id": rule.rule_id},
        )
    release = frozen_release(sequence_id, criteria.get("sequence_hash"))
    if release is None:
        raise ValidationError(
            "unsupported sequence package",
            details={"rule_id": rule.rule_id, "sequence_id": sequence_id},
        )

    sequence_hash = criteria.get("sequence_hash")
    if not isinstance(sequence_hash, str) or not sequence_hash:
        raise ValidationError(
            "event_sequence requires sequence_hash in match_criteria",
            details={"rule_id": rule.rule_id, "sequence_id": sequence_id},
        )
    if sequence_hash != release.sequence_hash:
        raise ValidationError(
            "sequence package hash mismatch",
            details={
                "rule_id": rule.rule_id,
                "sequence_id": sequence_id,
                "expected_sequence_hash": sequence_hash,
            },
        )

    max_gap_raw = criteria.get("max_step_gap_seconds")
    if not isinstance(max_gap_raw, int) or max_gap_raw <= 0:
        raise ValidationError(
            "max_step_gap_seconds must be a positive integer",
            details={"rule_id": rule.rule_id, "max_step_gap_seconds": max_gap_raw},
        )
    if max_gap_raw != release.max_step_gap_seconds:
        raise ValidationError(
            "max_step_gap_seconds must match frozen sequence release",
            details={
                "rule_id": rule.rule_id,
                "sequence_id": sequence_id,
                "expected_max_step_gap_seconds": release.max_step_gap_seconds,
            },
        )
    return release, max_gap_raw


def sequence_subject(observation: BehaviorObservation) -> tuple[str, ...]:
    """主体分区必须贯穿匹配和发布。旧审计没有全程设备证明，单独归组。"""
    attrs = observation.normalized_attributes
    tenant = observation.source_tenant_id
    session = attrs.get("session_id") or ""
    if attrs.get("audit_issuer"):
        return (
            tenant,
            session,
            "trusted",
            ("realm/" + attrs["audit_realm"])
            if attrs.get("audit_realm")
            else ("issuer/" + attrs["audit_issuer"]),
            attrs.get("session_instance") or "",
            attrs.get("trusted_device_fingerprint") or "",
        )
    return (tenant, session, "legacy", "", "", "")


def find_ordered_sequence_matches(
    observations: list[_Point],
    steps: list[dict[str, object]],
    *,
    max_step_gap_seconds: int | None,
    max_window_seconds: float | None = None,
    seed: list[list[_Point]] | None = None,
    remaining: list[list[_Point]] | None = None,
) -> list[list[_Point]]:
    """按步骤在有序输入上单向推进。未命中的候选由输入本身保存，无须枚举前缀。"""
    if remaining is not None:
        remaining.clear()
    if not steps:
        return []
    if max_window_seconds is None:
        # 直接回放冻结规则时与在线、影子运行保持相同总窗。
        for release in _KNOWN_SEQUENCE_RELEASES.values():
            if tuple(steps) == release.sequence_steps:
                max_window_seconds = release.max_window_seconds
                break
    inputs = (
        [row for prefix in seed or () for row in prefix] + observations if seed else observations
    )
    ordered = _dedupe_observations(inputs)
    count = len(steps)
    # 每个步骤仅保存一个游标。后继过晚则向前推进前驱，不能丢弃还可复用的后继。
    positions = [0] * count
    matches: list[list[_Point]] = []
    level = 0
    while True:
        index = positions[level]
        if level:
            index = max(index, positions[level - 1] + 1)
        while index < len(ordered):
            item = ordered[index]
            # 同一时刻没有因果凭证，ID 仅稳定展示顺序。
            if (not level or item.observed_at > ordered[positions[level - 1]].observed_at) and (
                _matches_step(item, steps[level])
            ):
                break
            index += 1
        positions[level] = index
        if index == len(ordered):
            # 仅返回诊断用前缀。分页匹配使用同一份轻量步骤索引，不能丢弃备用起点。
            if remaining is not None and level:
                remaining.append([ordered[p] for p in positions[:level]])
            return matches
        now = ordered[index].observed_at
        if (
            level
            and max_window_seconds is not None
            and (now - ordered[positions[0]].observed_at).total_seconds() > max_window_seconds
        ):
            level = 0
            positions[0] += 1
            continue
        if (
            level
            and max_step_gap_seconds is not None
            and (now - ordered[positions[level - 1]].observed_at).total_seconds()
            > max_step_gap_seconds
        ):
            level -= 1
            positions[level] += 1
            continue
        level += 1
        if level == count:
            matches.append([ordered[p] for p in positions])
            # 冻结包每一步动作互斥。相同动作的通用调用也不能重复消费同一观察。
            if len({step.get("action") for step in steps}) == count and all(
                "action" in step for step in steps
            ):
                positions = [p + 1 for p in positions]
            else:
                positions = [index + 1] * count
            level = 0


def selected_sequences(
    observations: list[_Point], release: SequenceRelease, window_seconds: float | None = None
) -> Iterator[tuple[list[_Point], list[_Point]]]:
    steps = list(release.sequence_steps)
    window = release.max_window_seconds if window_seconds is None else window_seconds
    if release in TRANSFER_RULES:
        from app.detection.sequences.transfers import transfers

        metered_rows = metered(_dedupe_observations(observations))
        filtered_rows = [
            r for r in metered_rows if r.action != "egress" or transfer_trust_matches(release, r)
        ]
        yield from transfers(filtered_rows, release, window)
        return
    base_rows = _dedupe_observations(observations)
    if steps[-1]["action"] == "egress":
        # 计量身份按整段分区核对，随后恢复各条规则精确的目的地准入条件。
        base_rows = [
            r
            for r in metered(base_rows)
            if r.action != "egress"
            or not r.normalized_attributes.get("volume_kind")
            or eligible_step(release, r)
        ]
    rows = [o for o in base_rows if any(_matches_step(o, s) for s in steps)]
    if release in PRIVILEGE_RULES:
        rows = list(resolve_grants(rows))
    # 无法跨越的空档切成独立分量。不同分量不争用触发名额。
    start = 0
    for end in range(1, len(rows) + 1):
        if (
            end < len(rows)
            and (rows[end].observed_at - rows[end - 1].observed_at).total_seconds()
            <= release.max_step_gap_seconds
        ):
            continue
        segment = rows[start:end]
        triggers = find_ordered_sequence_matches(
            [r for r in segment if not r.normalized_attributes.get("fragment_only")],
            steps,
            max_step_gap_seconds=release.max_step_gap_seconds,
            max_window_seconds=window,
        )
        yield from select_evidence(segment, release, window, triggers)
        start = end


def trigger_refs(trigger: list[_Point]) -> list[dict[str, Any]]:
    return [
        {
            "observation_id": o.observation_id,
            "source_revision": o.source_revision
            if isinstance(o, _StepRef)
            else o.source_ref.source_revision,
        }
        for o in trigger
    ]


def find_ordered_sequence_match(
    observations: list[BehaviorObservation],
    steps: list[dict[str, object]],
    *,
    max_step_gap_seconds: int | None,
) -> list[BehaviorObservation] | None:
    """Return the earliest completed match, if one exists."""
    matches = find_ordered_sequence_matches(
        observations,
        steps,
        max_step_gap_seconds=max_step_gap_seconds,
    )
    return matches[0] if matches else None


WeakMember = tuple[str, str, datetime, str | None]


def weak_host_contexts(
    observations: list[BehaviorObservation],
    steps: list[dict[str, object]],
    members: list[WeakMember] | None = None,
) -> list[dict[str, Any]]:
    """Same host without one user is context only, not a completed chain."""
    by_host: dict[str, list[BehaviorObservation]] = {}
    for observation in _dedupe_observations(observations):
        if steps and not any(_matches_step(observation, step) for step in steps):
            continue
        hosts = {
            ref.entity_id.strip()
            for ref in observation.entity_refs
            if ref.entity_type == "host"
            and isinstance(ref.entity_id, str)
            and ref.entity_id.strip()
        }
        for host in hosts:
            by_host.setdefault(host, []).append(observation)
            if members is not None:
                users = {
                    ref.entity_id.strip()
                    for ref in observation.entity_refs
                    if ref.entity_type == "user" and ref.entity_id and ref.entity_id.strip()
                }
                members.append(
                    (
                        host,
                        observation.observation_id,
                        observation.observed_at,
                        next(iter(users)) if len(users) == 1 else None,
                    )
                )
    notes: list[dict[str, Any]] = []
    for host, rows in by_host.items():
        if len(rows) < 2:
            continue
        user_sets = [
            {
                ref.entity_id.strip()
                for ref in observation.entity_refs
                if ref.entity_type == "user"
                and isinstance(ref.entity_id, str)
                and ref.entity_id.strip()
            }
            for observation in rows
        ]
        distinct = set().union(*user_sets)
        if len(distinct) == 1 and all(len(item) == 1 for item in user_sets):
            continue
        notes.append(
            {
                "reason": "shared_host_without_unique_user",
                "host_id": host,
                "observation_ids": [observation.observation_id for observation in rows],
                "subject_strength": "host_only",
            }
        )
    return notes


def _build_step_match_records(
    matched: list[_Point],
    steps: list[dict[str, object]],
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for index, (observation, step) in enumerate(zip(matched, steps, strict=True)):
        records.append(
            {
                **windows(observation),
                **proof(observation),
                "step_index": index,
                "observation_id": observation.observation_id,
                "source_revision": observation.source_revision
                if isinstance(observation, _StepRef)
                else observation.source_ref.source_revision,
                "action": observation.action,
                "category": observation.category,
                "observed_at": _ensure_utc(observation.observed_at).isoformat(),
                "step_criteria": {key: step[key] for key in sorted(step)},
            }
        )
    return records


def _build_match_explanation(sequence_id: str, matched: list[_Point]) -> str:
    actions = "→".join(obs.action or "?" for obs in matched)
    return f"matched sequence {sequence_id}: {actions}"


class EventSequenceOperator:
    operator_kind = RuleOperatorKind.EVENT_SEQUENCE.value

    def __init__(self) -> None:
        self.weak_contexts: list[dict[str, Any]] = []
        self._index: dict[_IndexKey, list[_StepRef]] = {}

    def evaluate(
        self,
        rule: DetectionRuleDefinition,
        context: OperatorExecutionContext,
        *,
        more_pages: bool = False,
    ) -> list[OperatorMatch]:
        observations = bounded_observations(
            context.observations,
            max_scan=rule.max_observation_scan,
        )
        release, max_step_gap_seconds = _resolve_sequence_release(rule)
        steps = [dict(step) for step in release.sequence_steps]
        eligible = [
            observation
            for observation in eligible_rows(release, map(current_evidence, observations))
            if should_process_observation(rule, observation)
        ]
        self.weak_members: list[WeakMember] = []
        self.weak_contexts = weak_host_contexts(eligible, steps, self.weak_members)
        # 分页仅索引命中步骤的最小引用，跨页不复制正文，不按候选个数截断。
        for observation in eligible:
            subject = unique_user_subject(observation)
            if subject is None:
                handle_missing_group_key(rule)
                continue
            if release not in TRANSFER_RULES and not any(
                _matches_step(observation, step) for step in steps
            ):
                continue
            partition = sequence_subject(observation)
            if partition[2] == "trusted" and (
                not partition[-1]
                or observation.normalized_attributes.get("account_id") != subject["entity_id"]
            ):
                continue
            key = (tuple(sorted(subject.items())), partition)
            self._index.setdefault(key, []).append(
                _StepRef(
                    observation.observation_id,
                    observation.observed_at,
                    observation.action,
                    observation.category,
                    observation.source_ref.source_revision,
                    {
                        k: observation.normalized_attributes[k]
                        for k in (
                            "location_exception",
                            "destination_new",
                            "new_device",
                            "resource_alias",
                            "audit_issuer",
                            "trusted_device_fingerprint",
                            "task_alias",
                            "session_instance",
                            "destination_alias",
                            "destination_fingerprint",
                            "transfer_alias",
                            "part_alias",
                            "volume_kind",
                            "fragment_only",
                            *FIELDS,
                            "privilege_level",
                            "privilege_direction",
                            "quantity",
                            "object_class",
                            "destination_trust",
                            "upload_bytes",
                            "result",
                            "object_count",
                        )
                        if k in observation.normalized_attributes
                    },
                )
            )
        if more_pages:
            return []
        groups, self._index = self._index, {}
        window_seconds: float = release.max_window_seconds
        if context.window_start is not None and context.window_end is not None:
            window_seconds = min(
                window_seconds,
                (
                    _ensure_utc(context.window_end) - _ensure_utc(context.window_start)
                ).total_seconds(),
            )
        matches: list[OperatorMatch] = []
        for (key_tuple, _partition), group_observations in groups.items():
            for matched_observations, trigger in selected_sequences(
                group_observations, release, window_seconds
            ):
                matched_value = float(len(matched_observations))
                if matched_value < rule.threshold:
                    continue
                ordered_ids = [obs.observation_id for obs in matched_observations]
                step_records = _build_step_match_records(matched_observations, steps)
                step_records[0]["trigger_refs"] = trigger_refs(trigger)
                for record in step_records:
                    record["execution_policy"] = execution_policy(release)
                matches.append(
                    OperatorMatch(
                        group_key=dict(key_tuple),
                        matched_value=matched_value,
                        observation_ids=ordered_ids,
                        snapshot_ids=[],
                        window_start=context.window_start,
                        window_end=context.window_end,
                        sequence_provenance={
                            "sequence_id": release.sequence_id,
                            "sequence_hash": release.sequence_hash,
                            "max_step_gap_seconds": release.max_step_gap_seconds,
                            "ordered_observation_ids": ordered_ids,
                            "sequence_step_matches": step_records,
                            "missing_steps": [],
                            "subject_strength": "unique_user",
                            "match_explanation": _build_match_explanation(
                                release.sequence_id,
                                matched_observations,
                            ),
                        },
                    )
                )
        return matches
