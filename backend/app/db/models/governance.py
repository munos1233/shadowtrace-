"""Governance, detection rules, knowledge releases, intents, and audit trace ORM models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import _TS, Base


class AgentTrace(Base):
    __tablename__ = "agent_trace"

    trace_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String, nullable=False)
    input_data: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    output_data: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    llm_model: Mapped[str | None] = mapped_column(String, nullable=True)
    llm_tokens_used: Mapped[int | None] = mapped_column(Integer, nullable=True)


class DecisionRecord(Base):
    """Durable sanitized decision artifact (ISSUE-131 Phase B)."""

    __tablename__ = "decision_record"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_decision_record_idempotency_key"),
        Index("ix_decision_record_event_id", "event_id"),
        Index("ix_decision_record_trace_ref", "trace_ref"),
    )

    record_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(String, nullable=False)
    stage: Mapped[str] = mapped_column(String, nullable=False)
    actor: Mapped[str] = mapped_column(String, nullable=False)
    input_refs: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    candidates: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, default=list, nullable=False)
    selected: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    reason_codes: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    decision_summary: Mapped[str] = mapped_column(String, default="", nullable=False)
    rule_version: Mapped[str | None] = mapped_column(String, nullable=True)
    model_version: Mapped[str | None] = mapped_column(String, nullable=True)
    prompt_policy_version: Mapped[str | None] = mapped_column(String, nullable=True)
    kb_version: Mapped[str | None] = mapped_column(String, nullable=True)
    confidence: Mapped[float | None] = mapped_column(Float, nullable=True)
    uncertainty_codes: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    guardrail_flags: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    degraded: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    trace_ref: Mapped[str | None] = mapped_column(String, nullable=True)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    record_hash: Mapped[str] = mapped_column(String, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    parent_record_id: Mapped[str | None] = mapped_column(
        String, ForeignKey("decision_record.record_id"), nullable=True
    )
    supersedes_record_id: Mapped[str | None] = mapped_column(
        String, ForeignKey("decision_record.record_id"), nullable=True
    )
    retention_policy: Mapped[str] = mapped_column(String, default="standard", nullable=False)
    unresolved_refs: Mapped[list[str]] = mapped_column(JSONB, default=list, nullable=False)
    owner: Mapped[str] = mapped_column(String, default="", nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class EvaluationCaseTruth(Base):
    """Canonical adjudicated evaluation truth (ISSUE-113 Phase A)."""

    __tablename__ = "evaluation_case_truth"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_evaluation_case_truth_idempotency_key"),
        Index("ix_evaluation_case_truth_tenant_dataset", "tenant_id", "dataset_id"),
        Index(
            "ix_evaluation_case_truth_tenant_dataset_case_rev",
            "tenant_id",
            "dataset_id",
            "case_id",
            "revision",
        ),
    )

    truth_id: Mapped[str] = mapped_column(String, primary_key=True)
    tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    source_tenant_id: Mapped[str | None] = mapped_column(String, nullable=True)
    source_product: Mapped[str | None] = mapped_column(String, nullable=True)
    connector_id: Mapped[str | None] = mapped_column(String, nullable=True)
    dataset_id: Mapped[str] = mapped_column(String, nullable=False)
    dataset_version: Mapped[str] = mapped_column(String, nullable=False)
    case_id: Mapped[str] = mapped_column(String, nullable=False)
    case_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    observation_refs: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, default=list, nullable=False
    )
    slice_expectation: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    label_provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    operational_mapping: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    supersedes_truth_id: Mapped[str | None] = mapped_column(
        String, ForeignKey("evaluation_case_truth.truth_id"), nullable=True
    )
    correction_reason: Mapped[str | None] = mapped_column(String, nullable=True)
    retention_policy: Mapped[str] = mapped_column(
        String, default="evaluation_standard", nullable=False
    )
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    truth_hash: Mapped[str] = mapped_column(String, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class DetectionScopeRevision(Base):
    """Canonical detection scope revision (ISSUE-120 Phase 0)."""

    __tablename__ = "detection_scope_revision"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_detection_scope_revision_idempotency_key"),
        Index(
            "ix_detection_scope_revision_tenant_product_instance",
            "source_tenant_id",
            "source_product",
            "integration_instance_id",
        ),
        Index(
            "ix_detection_scope_revision_scope_id_rev",
            "detection_scope_id",
            "revision",
        ),
        Index(
            "ix_detection_scope_revision_scope_lifecycle",
            "detection_scope_id",
            "lifecycle_state",
        ),
        Index(
            "uq_detection_scope_revision_one_active_per_scope",
            "detection_scope_id",
            unique=True,
            postgresql_where=text("lifecycle_state = 'active'"),
        ),
        Index(
            "uq_detection_scope_revision_one_active_per_instance",
            "source_tenant_id",
            "source_product",
            "integration_instance_id",
            unique=True,
            postgresql_where=text("lifecycle_state = 'active'"),
        ),
    )

    scope_revision_id: Mapped[str] = mapped_column(String, primary_key=True)
    detection_scope_id: Mapped[str] = mapped_column(String, nullable=False)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    source_product: Mapped[str] = mapped_column(String, nullable=False)
    integration_instance_id: Mapped[str] = mapped_column(String, nullable=False)
    environment: Mapped[str | None] = mapped_column(String, nullable=True)
    region: Mapped[str | None] = mapped_column(String, nullable=True)
    connector_set: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    connector_set_version: Mapped[int] = mapped_column(Integer, nullable=False)
    lifecycle_state: Mapped[str] = mapped_column(String, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    supersedes_scope_revision_id: Mapped[str | None] = mapped_column(
        String,
        ForeignKey("detection_scope_revision.scope_revision_id"),
        nullable=True,
    )
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    identity_hash: Mapped[str] = mapped_column(String, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    activated_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    retired_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ToolCallLog(Base):
    __tablename__ = "tool_call_log"

    call_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    action_id: Mapped[str | None] = mapped_column(String, nullable=True)
    tool_name: Mapped[str] = mapped_column(String, nullable=False)
    tool_category: Mapped[str] = mapped_column(String, nullable=False)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    result: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    started_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    retry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)


class LLMCallLog(Base):
    __tablename__ = "llm_call_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    agent_name: Mapped[str] = mapped_column(String, nullable=False)
    prompt_key: Mapped[str] = mapped_column(String, nullable=False)
    model_name: Mapped[str] = mapped_column(String, nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    total_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    latency_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fallback_level: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    # ISSUE-240: bounded failure taxonomy for durable audit (null on success).
    error_class: Mapped[str | None] = mapped_column(String(64), nullable=True)
    error_detail: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class FeatureSnapshot(Base):
    """Event-time feature materialization over behavior observations (ISSUE-120 Phase A/B)."""

    __tablename__ = "feature_snapshot"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_feature_snapshot_idempotency_key"),
        Index(
            "ix_feature_snapshot_tenant_scope_entity_cutoff",
            "source_tenant_id",
            "detection_scope_id",
            "entity_type",
            "entity_id",
            "window_kind",
            "cutoff_at",
        ),
        Index(
            "ix_feature_snapshot_cache_key",
            "source_tenant_id",
            "cache_key",
        ),
    )

    snapshot_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    detection_scope_id: Mapped[str] = mapped_column(String, nullable=False)
    entity_type: Mapped[str] = mapped_column(String, nullable=False)
    entity_id: Mapped[str] = mapped_column(String, nullable=False)
    feature_contract_version: Mapped[str] = mapped_column(String, nullable=False)
    window_kind: Mapped[str] = mapped_column(String, nullable=False)
    window_start: Mapped[datetime] = mapped_column(_TS, nullable=False)
    window_end: Mapped[datetime] = mapped_column(_TS, nullable=False)
    cutoff_at: Mapped[datetime] = mapped_column(_TS, nullable=False)
    allowed_lateness_seconds: Mapped[int] = mapped_column(Integer, nullable=False)
    source_watermark: Mapped[datetime] = mapped_column(_TS, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    features: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    supersedes_snapshot_id: Mapped[str | None] = mapped_column(
        String,
        ForeignKey("feature_snapshot.snapshot_id"),
        nullable=True,
    )
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    cache_key: Mapped[str] = mapped_column(String, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class DetectionFeatureBaseline(Base):
    """Rolling baseline stats from snapshots at or before cutoff (ISSUE-120 Phase B)."""

    __tablename__ = "detection_feature_baseline"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_detection_feature_baseline_idempotency_key"),
        Index(
            "ix_detection_baseline_tenant_scope_entity_cutoff",
            "source_tenant_id",
            "detection_scope_id",
            "entity_type",
            "entity_id",
            "window_kind",
            "cutoff_at",
        ),
        Index(
            "ix_detection_baseline_peer_group",
            "source_tenant_id",
            "peer_group_id",
        ),
    )

    baseline_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    detection_scope_id: Mapped[str] = mapped_column(String, nullable=False)
    entity_type: Mapped[str] = mapped_column(String, nullable=False)
    entity_id: Mapped[str] = mapped_column(String, nullable=False)
    peer_group_id: Mapped[str | None] = mapped_column(String, nullable=True)
    feature_contract_version: Mapped[str] = mapped_column(String, nullable=False)
    window_kind: Mapped[str] = mapped_column(String, nullable=False)
    cutoff_at: Mapped[datetime] = mapped_column(_TS, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    stats: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    seasonality_profile: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    snapshot_revision_refs: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    supersedes_baseline_id: Mapped[str | None] = mapped_column(
        String,
        ForeignKey("detection_feature_baseline.baseline_id"),
        nullable=True,
    )
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    cache_key: Mapped[str] = mapped_column(String, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class DetectionRulePackage(Base):
    """Versioned detection-as-code rule package (ISSUE-121 / #626)."""

    __tablename__ = "detection_rule_package"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_detection_rule_package_idempotency_key"),
        Index(
            "ix_detection_rule_package_tenant_state",
            "source_tenant_id",
            "runtime_state",
        ),
    )

    package_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    package_version: Mapped[int] = mapped_column(Integer, nullable=False)
    runtime_state: Mapped[str] = mapped_column(String, nullable=False)
    rules: Mapped[list[Any]] = mapped_column(JSONB, nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    supersedes_package_id: Mapped[str | None] = mapped_column(
        String,
        ForeignKey("detection_rule_package.package_id"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class CandidateDetection(Base):
    """Shadow-only candidate detection output (ISSUE-121 / #626)."""

    __tablename__ = "candidate_detection"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_candidate_detection_idempotency_key"),
        Index("ix_candidate_observations", text("(provenance->'observation_ids')"),
              postgresql_using="gin"),
        Index("ix_candidate_ordered", text("(provenance->'ordered_observation_ids')"),
              postgresql_using="gin"),
        Index(
            "ix_candidate_detection_tenant_scope_cutoff",
            "source_tenant_id",
            "detection_scope_id",
            "cutoff_at",
        ),
        Index(
            "ix_candidate_detection_package_rule",
            "source_tenant_id",
            "package_id",
            "rule_id",
        ),
    )

    candidate_detection_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    detection_scope_id: Mapped[str] = mapped_column(String, nullable=False)
    package_id: Mapped[str] = mapped_column(String, nullable=False)
    package_version: Mapped[int] = mapped_column(Integer, nullable=False)
    rule_id: Mapped[str] = mapped_column(String, nullable=False)
    rule_version: Mapped[int] = mapped_column(Integer, nullable=False)
    operator: Mapped[str] = mapped_column(String, nullable=False)
    group_key: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    cutoff_at: Mapped[datetime] = mapped_column(_TS, nullable=False)
    window_kind: Mapped[str] = mapped_column(String, nullable=False)
    matched_value: Mapped[float] = mapped_column(Float, nullable=False)
    severity: Mapped[str] = mapped_column(String, nullable=False)
    shadow_only: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class DetectionRuleRuntimeError(Base):
    """Typed runtime execution failure (ISSUE-121 / #626)."""

    __tablename__ = "detection_rule_runtime_error"
    __table_args__ = (
        Index("ix_shadow_gap_due", "source_tenant_id", "shadow_cursor_id", "package_id",
              "retry_at", postgresql_where=text("resolved_at IS NULL")),
        Index(
            "ix_detection_rule_runtime_error_tenant_package",
            "source_tenant_id",
            "package_id",
        ),
    )

    shadow_cursor_id: Mapped[str | None] = mapped_column(String)
    retry_at: Mapped[datetime | None] = mapped_column(_TS)
    resolved_at: Mapped[datetime | None] = mapped_column(_TS)
    error_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    package_id: Mapped[str] = mapped_column(String, nullable=False)
    rule_id: Mapped[str | None] = mapped_column(String, nullable=True)
    error_category: Mapped[str] = mapped_column(String, nullable=False)
    error_message: Mapped[str] = mapped_column(String, nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class InvestigationIntent(Base):
    """PostgreSQL durable auto-investigate intent/outbox (ISSUE-108 / #612)."""

    __tablename__ = "investigation_intent"
    __table_args__ = (
        UniqueConstraint(
            "event_id",
            "intent_kind",
            "intent_version",
            name="uq_investigation_intent_event_kind_version",
        ),
        Index("ix_investigation_intent_status_updated", "status", "updated_at"),
        Index("ix_investigation_intent_claim_expires", "claim_expires_at"),
        Index(
            "uq_investigation_intent_broker_task_id",
            "broker_task_id",
            unique=True,
            postgresql_where=text("broker_task_id IS NOT NULL"),
        ),
        Index(
            "uq_investigation_intent_request_key",
            "requested_by",
            "request_idempotency_key",
            unique=True,
            postgresql_where=text("request_idempotency_key IS NOT NULL"),
        ),
    )

    intent_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("security_event.event_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    intent_kind: Mapped[str] = mapped_column(String, nullable=False)
    intent_version: Mapped[str] = mapped_column(String, nullable=False)
    admission_version: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    admission_fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String, nullable=False, index=True)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    request_idempotency_key: Mapped[str | None] = mapped_column(String(200), nullable=True)
    request_payload_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    requested_by: Mapped[str | None] = mapped_column(String, nullable=True)
    orchestration_mode: Mapped[str] = mapped_column(String, default="graph", nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    claim_owner: Mapped[str | None] = mapped_column(String, nullable=True)
    claim_expires_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    broker_task_id: Mapped[str | None] = mapped_column(String, nullable=True)
    skip_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    include_response_execution: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    # ISSUE-204: API default True for backward compat; auto/Celery intents set False.
    generate_report: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class GraphResumeIntent(Base):
    """PostgreSQL durable manual-resolution graph resume intent (ISSUE-277 / #873)."""

    __tablename__ = "graph_resume_intent"
    __table_args__ = (
        Index("ix_graph_resume_intent_status_updated", "status", "updated_at"),
        Index("ix_graph_resume_intent_claim_expires", "claim_expires_at"),
        Index(
            "uq_graph_resume_intent_operation_id",
            "operation_id",
            unique=True,
            postgresql_where=text("operation_id IS NOT NULL"),
        ),
        Index(
            "uq_graph_resume_intent_active_hold",
            "event_id",
            "hold_generation",
            unique=True,
            postgresql_where=text("status IN ('pending', 'claimed', 'started', 'retry')"),
        ),
    )

    intent_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("security_event.event_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    intent_kind: Mapped[str] = mapped_column(String, nullable=False)
    intent_version: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False, index=True)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    hold_generation: Mapped[int] = mapped_column(Integer, nullable=False)
    checkpoint_id: Mapped[str | None] = mapped_column(String, nullable=True)
    operation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolution_source: Mapped[str] = mapped_column(String, nullable=False)
    subject_kind: Mapped[str] = mapped_column(String, nullable=False)
    subject_id: Mapped[str] = mapped_column(String, nullable=False)
    resolution: Mapped[str | None] = mapped_column(String, nullable=True)
    principal: Mapped[str | None] = mapped_column(String, nullable=True)
    comment: Mapped[str | None] = mapped_column(Text, nullable=True)
    evidence_ref: Mapped[str | None] = mapped_column(String, nullable=True)
    payload_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    claim_owner: Mapped[str | None] = mapped_column(String, nullable=True)
    claim_expires_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    last_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    skip_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class KnowledgeReleaseORM(Base):
    """ATT&CK STIX knowledge release registry (ISSUE-128 / #634)."""

    __tablename__ = "knowledge_release"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_knowledge_release_idempotency_key"),
        Index("ix_knowledge_release_corpus_lifecycle", "corpus_id", "lifecycle_state"),
        Index(
            "uq_knowledge_release_one_active_per_corpus",
            "corpus_id",
            unique=True,
            postgresql_where=text("lifecycle_state = 'active'"),
        ),
    )

    release_id: Mapped[str] = mapped_column(String, primary_key=True)
    corpus_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    source_id: Mapped[str] = mapped_column(String, nullable=False)
    release_version: Mapped[str] = mapped_column(String, nullable=False)
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    import_status: Mapped[str] = mapped_column(String, nullable=False)
    lifecycle_state: Mapped[str] = mapped_column(String, nullable=False)
    revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    supersedes_release_id: Mapped[str | None] = mapped_column(
        String,
        ForeignKey("knowledge_release.release_id"),
        nullable=True,
    )
    object_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    relationship_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    vector_ready: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    embedding_release_id: Mapped[str | None] = mapped_column(String, nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    failure_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    activated_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    retired_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class KnowledgeStixObjectORM(Base):
    """Immutable STIX object rows bound to one knowledge release."""

    __tablename__ = "knowledge_stix_object"
    __table_args__ = (
        UniqueConstraint(
            "release_id",
            "stix_id",
            name="uq_knowledge_stix_object_release_stix_id",
        ),
        Index(
            "uq_knowledge_stix_object_release_external_id",
            "release_id",
            "external_id",
            unique=True,
            postgresql_where=text("external_id IS NOT NULL"),
        ),
    )

    object_row_id: Mapped[str] = mapped_column(String, primary_key=True)
    release_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("knowledge_release.release_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    stix_id: Mapped[str] = mapped_column(String, nullable=False)
    stix_type: Mapped[str] = mapped_column(String, nullable=False)
    external_id: Mapped[str | None] = mapped_column(String, nullable=True)
    object_hash: Mapped[str] = mapped_column(String, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class PlaybookReleaseObjectORM(Base):
    """Immutable playbook object rows bound to one playbook release (ISSUE-139 / #645)."""

    __tablename__ = "playbook_release_object"
    __table_args__ = (
        UniqueConstraint(
            "release_id",
            "playbook_id",
            name="uq_playbook_release_object_release_playbook_id",
        ),
    )

    object_row_id: Mapped[str] = mapped_column(String, primary_key=True)
    release_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("knowledge_release.release_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    playbook_id: Mapped[str] = mapped_column(String, nullable=False)
    object_hash: Mapped[str] = mapped_column(String, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class OrganizationPolicyProfileORM(Base):
    """Server-owned tenant policy applicability profile (ISSUE-129 / #635)."""

    __tablename__ = "organization_policy_profile"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "profile_id",
            "revision",
            name="uq_organization_policy_profile_tenant_profile_revision",
        ),
        UniqueConstraint(
            "tenant_id",
            "revision",
            name="uq_organization_policy_profile_tenant_revision",
        ),
        Index("ix_organization_policy_profile_tenant_revision", "tenant_id", "revision"),
    )

    profile_row_id: Mapped[str] = mapped_column(String, primary_key=True)
    profile_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    tenant_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    revision: Mapped[int] = mapped_column(Integer, nullable=False)
    owner_principal: Mapped[str] = mapped_column(String, nullable=False)
    framework_allowlist: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    jurisdiction_codes: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    industry_codes: Mapped[list[str]] = mapped_column(JSONB, nullable=False)
    effective_at: Mapped[datetime] = mapped_column(_TS, nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String, nullable=True)
    audit_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class PolicyReleaseObjectORM(Base):
    """Immutable policy control rows bound to one policy release (ISSUE-129 / #635)."""

    __tablename__ = "policy_release_object"
    __table_args__ = (
        UniqueConstraint(
            "release_id",
            "control_id",
            name="uq_policy_release_object_release_control_id",
        ),
    )

    object_row_id: Mapped[str] = mapped_column(String, primary_key=True)
    release_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("knowledge_release.release_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    control_id: Mapped[str] = mapped_column(String, nullable=False)
    framework_id: Mapped[str] = mapped_column(String, nullable=False)
    object_hash: Mapped[str] = mapped_column(String, nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class AttackControlMappingORM(Base):
    """Curated ATT&CK↔control mappings bound to one policy release."""

    __tablename__ = "attack_control_mapping"
    __table_args__ = (
        UniqueConstraint(
            "release_id",
            "mapping_id",
            name="uq_attack_control_mapping_release_mapping_id",
        ),
        Index(
            "ix_attack_control_mapping_release_technique",
            "release_id",
            "technique_id",
        ),
    )

    mapping_row_id: Mapped[str] = mapped_column(String, primary_key=True)
    release_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("knowledge_release.release_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    mapping_id: Mapped[str] = mapped_column(String, nullable=False)
    technique_id: Mapped[str] = mapped_column(String, nullable=False)
    control_id: Mapped[str] = mapped_column(String, nullable=False)
    framework_id: Mapped[str] = mapped_column(String, nullable=False)
    approval_state: Mapped[str] = mapped_column(String, nullable=False)
    mapping_version: Mapped[str] = mapped_column(String, nullable=False)
    provenance: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ToolCallGrantORM(Base):
    """Authoritative ToolCallGrant ledger (ISSUE-134 / #640)."""

    __tablename__ = "tool_call_grant"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_tool_call_grant_idempotency_key"),
        Index("ix_tool_call_grant_event_id", "event_id"),
        Index("ix_tool_call_grant_namespace_key", "namespace_key"),
        Index("ix_tool_call_grant_mode_namespace", "mode", "namespace_key"),
    )

    grant_id: Mapped[str] = mapped_column(String, primary_key=True)
    mode: Mapped[str] = mapped_column(String, nullable=False)
    namespace_key: Mapped[str] = mapped_column(String, nullable=False)
    shadow_run_id: Mapped[str | None] = mapped_column(String, nullable=True)
    event_id: Mapped[str] = mapped_column(String, nullable=False)
    plan_step_id: Mapped[str | None] = mapped_column(String, nullable=True)
    task_id: Mapped[str | None] = mapped_column(String, nullable=True)
    tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    scope: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    execution_principal: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    max_calls: Mapped[int] = mapped_column(Integer, nullable=False)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    valid_from: Mapped[datetime] = mapped_column(_TS, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(_TS, nullable=False)
    policy_version: Mapped[str] = mapped_column(String, nullable=False)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    grant_token_hash: Mapped[str] = mapped_column(String, nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ToolCallAttemptORM(Base):
    """Grant-bound attempt / audit ledger with shadow namespace isolation."""

    __tablename__ = "tool_call_attempt"
    __table_args__ = (
        UniqueConstraint("grant_id", "attempt_seq", name="uq_tool_call_attempt_grant_seq"),
        Index("ix_tool_call_attempt_grant_id", "grant_id"),
        Index("ix_tool_call_attempt_namespace_key", "namespace_key"),
        Index("ix_tool_call_attempt_event_id", "event_id"),
    )

    attempt_id: Mapped[str] = mapped_column(String, primary_key=True)
    grant_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("tool_call_grant.grant_id", ondelete="CASCADE"),
        nullable=False,
    )
    mode: Mapped[str] = mapped_column(String, nullable=False)
    namespace_key: Mapped[str] = mapped_column(String, nullable=False)
    shadow_run_id: Mapped[str | None] = mapped_column(String, nullable=True)
    event_id: Mapped[str] = mapped_column(String, nullable=False)
    tool_name: Mapped[str] = mapped_column(String, nullable=False)
    attempt_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    denial_reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    params_hash: Mapped[str] = mapped_column(String, nullable=False)
    result_status: Mapped[str | None] = mapped_column(String, nullable=True)
    projection_hash: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


from app.db.orm.agent_task import (  # noqa: E402,F401
    AgentArtifactORM,
    AgentTaskAttemptORM,
    AgentTaskORM,
)
from app.db.orm.detection_context_snapshot import DetectionContextSnapshotORM  # noqa: E402,F401
from app.db.orm.detection_governance import DetectionGovernanceDecisionORM  # noqa: E402,F401
from app.db.orm.memory_review import MemoryReviewORM  # noqa: E402,F401
from app.db.orm.profile import EntityProfileORM  # noqa: E402,F401
from app.db.orm.shadow_run import (  # noqa: E402,F401
    ShadowDecisionRecordORM,
    ShadowQueryArtifactORM,
    ShadowRunORM,
)

__all__ = [
    "AgentArtifactORM",
    "AgentTaskAttemptORM",
    "AgentTaskORM",
    "AgentTrace",
    "AttackControlMappingORM",
    "CandidateDetection",
    "DecisionRecord",
    "DetectionContextSnapshotORM",
    "DetectionFeatureBaseline",
    "DetectionGovernanceDecisionORM",
    "DetectionRulePackage",
    "DetectionRuleRuntimeError",
    "DetectionScopeRevision",
    "EntityProfileORM",
    "EvaluationCaseTruth",
    "FeatureSnapshot",
    "GraphResumeIntent",
    "InvestigationIntent",
    "KnowledgeReleaseORM",
    "KnowledgeStixObjectORM",
    "LLMCallLog",
    "MemoryReviewORM",
    "OrganizationPolicyProfileORM",
    "PlaybookReleaseObjectORM",
    "PolicyReleaseObjectORM",
    "ShadowDecisionRecordORM",
    "ShadowQueryArtifactORM",
    "ShadowRunORM",
    "ToolCallAttemptORM",
    "ToolCallGrantORM",
    "ToolCallLog",
]
