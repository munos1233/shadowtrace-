"""Behavior observation, correlation, shadow sequence, and audit baseline ORM models."""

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
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import _TS, Base


class ProbeObservation(Base):
    """每设备每种观测一行，确认记录、待组装页和已发布快照在同一事务。"""

    __tablename__ = "probe_observation"
    __table_args__ = (
        Index(
            "ix_probe_signature_waiting", "device_id",
            postgresql_where=text("kind = 'SIGNATURE_PENDING' AND state->'waiting' <> '{}'::jsonb"),
        ),
    )

    device_id: Mapped[str] = mapped_column(String, primary_key=True)
    kind: Mapped[str] = mapped_column(String(32), primary_key=True)
    state: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)


class BehaviorObservation(Base):
    """Durable semantic projection of one source object revision (ISSUE-119 / #624)."""

    __tablename__ = "behavior_observation"
    __table_args__ = (
        Index("ix_ops_behavior_observation", "source_tenant_id", "created_at"),
        UniqueConstraint("idempotency_key", name="uq_behavior_observation_idempotency_key"),
        *(
            Index(
                f"ix_audit_health_{clock}",
                "source_tenant_id",
                "source_product",
                "connector_id",
                text("(normalized_attributes->>'trusted_device_fingerprint')"),
                clock,
                postgresql_where=text(
                    "source_object_type='trusted-audit-v1' AND source_kind='log'"
                ),
            )
            for clock in ("observed_at", "ingested_at")
        ),
        Index("ix_audit_read_history", "source_tenant_id",
              text("(normalized_attributes->>'account_id')"),
              text("(normalized_attributes->>'trusted_device_fingerprint')"),
              text("observed_at DESC"), text("observation_id DESC"),
              postgresql_where=text("source_product='business_audit'")),
        Index("ix_observation_superseded", "supersedes_observation_id",
              postgresql_where=text("supersedes_observation_id IS NOT NULL")),
        Index("ix_probe_mapping_source", text("(provenance->>'source_record_id')"),
              postgresql_where=text("action='mapping_signal'")),
        Index("ix_observation_process", "source_tenant_id", "connector_id",
              text("(coalesce(normalized_attributes->>'pid', "
                   "normalized_attributes#>>'{attributes,pid}'))"),
              text("(coalesce(normalized_attributes->>'process_start_ticks', "
                   "normalized_attributes#>>'{attributes,process_start_ticks}'))"),
              text("(coalesce(nullif(normalized_attributes->>'boot_id',''), "
                   "normalized_attributes#>>'{attributes,boot_id}'))")),
        Index(
            "ix_probe_fact_link",
            "source_tenant_id",
            "connector_id",
            text(
                "(coalesce(nullif(normalized_attributes->>'boot_id',''), "
                "normalized_attributes#>>'{attributes,boot_id}'))"
            ),
            text(
                "(left(coalesce(normalized_attributes#>>'{attributes,conn_id}', "
                "normalized_attributes#>>'{attributes,fileObjectId}'),512))"
            ),
            "observed_at",
            postgresql_where=text(
                "left(coalesce(normalized_attributes#>>'{attributes,conn_id}', "
                "normalized_attributes#>>'{attributes,fileObjectId}'),512) IS NOT NULL"
            ),
        ),
        Index(
            "ix_probe_file_path", "source_tenant_id", "connector_id",
            text("(coalesce(nullif(normalized_attributes->>'boot_id',''), "
                 "normalized_attributes#>>'{attributes,boot_id}'))"),
            text("(left(coalesce(normalized_attributes->>'file_path', "
                 "normalized_attributes#>>'{attributes,file_path}'),512))"),
            "observed_at",
            postgresql_where=text("left(coalesce(normalized_attributes->>'file_path', "
                                  "normalized_attributes#>>'{attributes,file_path}'),512) "
                                  "IS NOT NULL"),
        ),
        Index("ix_observation_audit", "source_tenant_id", "source_product",
              text("(normalized_attributes->>'account_id')")),
        Index("ix_audit_process_binding", "source_tenant_id",
              text("(normalized_attributes->>'binding_key')"), "observed_at",
              postgresql_where=text("normalized_attributes->>'binding_key' IS NOT NULL")),
        Index("ix_observation_binding", "source_tenant_id",
              text("(normalized_attributes->>'trusted_device_fingerprint')"),
              postgresql_where=text(
                  "normalized_attributes->>'trusted_device_fingerprint' IS NOT NULL"
              )),
        Index("ix_audit_session_window", "source_tenant_id",
              text("(normalized_attributes->>'account_id')"),
              text("(coalesce(normalized_attributes->>'session_id',''))"), "observed_at"),
        Index("ix_observation_session", "source_tenant_id",
              text("(normalized_attributes->>'session_id')"),
              postgresql_where=text("normalized_attributes->>'session_id' IS NOT NULL")),
        Index("ix_observation_cursor", "source_tenant_id", "detection_scope_id",
              "ingested_at", "observation_id"),
        Index(
            "ix_behavior_observation_tenant_scope_observed",
            "source_tenant_id",
            "detection_scope_id",
            "observed_at",
        ),
        Index(
            "ix_behavior_observation_source_identity",
            "source_tenant_id",
            "detection_scope_id",
            "source_kind",
            "source_object_id",
            "source_revision",
        ),
        Index(
            "ix_behavior_observation_probe_source",
            "source_tenant_id",
            "connector_id",
            "source_product",
            "source_kind",
            "source_object_id",
            "observation_id",
        ),
    )

    observation_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    detection_scope_id: Mapped[str] = mapped_column(String, nullable=False)
    source_product: Mapped[str] = mapped_column(String, nullable=False)
    connector_id: Mapped[str] = mapped_column(String, nullable=False)
    source_kind: Mapped[str] = mapped_column(String, nullable=False)
    source_object_id: Mapped[str] = mapped_column(String, nullable=False)
    source_object_type: Mapped[str | None] = mapped_column(String, nullable=True)
    source_revision: Mapped[int] = mapped_column(Integer, nullable=False)
    source_ref: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    observed_at: Mapped[datetime] = mapped_column(_TS, nullable=False)
    ingested_at: Mapped[datetime] = mapped_column(_TS, nullable=False)
    entity_refs: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    action: Mapped[str | None] = mapped_column(String, nullable=True)
    category: Mapped[str | None] = mapped_column(String, nullable=True)
    normalized_attributes: Mapped[dict[str, Any]] = mapped_column(
        JSONB, default=dict, nullable=False
    )
    detection_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    projection_schema_version: Mapped[str] = mapped_column(String, nullable=False)
    content_hash: Mapped[str] = mapped_column(String, nullable=False)
    observation_hash: Mapped[str] = mapped_column(String, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    provenance: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    supersedes_observation_id: Mapped[str | None] = mapped_column(
        String,
        ForeignKey("behavior_observation.observation_id"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class CorrelationEntry(Base):
    """就绪时间非空表示待处理，完成后只保留设备索引，随原观察一并回收。"""

    __tablename__ = "correlation_entry"
    __table_args__ = (
        Index("ix_context_window", "source_tenant_id", "device_key",
              "observed_at", "observation_id",
              postgresql_where=text("device_key IS NOT NULL")),
        Index("ix_context_session", "source_tenant_id", "device_key", "session_key", "observed_at",
              postgresql_where=text("session_key IS NOT NULL")),
        Index("ix_correlation_ready", "ready_at", "observation_id",
              postgresql_where=text("ready_at IS NOT NULL")),
        Index("ix_correlation_device", "source_tenant_id", "device_key",
              postgresql_where=text("device_key IS NOT NULL")),
    )
    observation_id: Mapped[str] = mapped_column(
        ForeignKey("behavior_observation.observation_id", ondelete="CASCADE"), primary_key=True
    )
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    device_key: Mapped[str | None] = mapped_column(String(64))
    # 复用单条观察索引。按发生时刻筛选迟到记录，禁止按接收时刻截断。
    observed_at: Mapped[datetime | None] = mapped_column(_TS)
    session_key: Mapped[str | None] = mapped_column(String(64))
    ready_at: Mapped[datetime | None] = mapped_column(_TS)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, server_default=text("0"))
    queued_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    rebuild: Mapped[bool] = mapped_column(Boolean, server_default=text("false"), nullable=False)
    covered_revision: Mapped[int | None] = mapped_column(BigInteger)


class CorrelationProgress(Base):
    __tablename__ = "correlation_progress"
    source_tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    completed_at: Mapped[datetime | None] = mapped_column(_TS)
    sampled_at: Mapped[datetime] = mapped_column(_TS, nullable=False)
    stats: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb"), nullable=False
    )


class ShadowRetry(Base):
    __tablename__ = "shadow_retry"
    __table_args__ = (Index("ix_shadow_retry_queue", "queued_at", "observation_id"),)
    observation_id: Mapped[str] = mapped_column(
        ForeignKey("behavior_observation.observation_id", ondelete="CASCADE"), primary_key=True
    )
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    queued_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class BehaviorObservationProjectionFailure(Base):
    """Durable retry/dead-letter queue for semantic projection failures."""

    __tablename__ = "behavior_observation_projection_failure"
    __table_args__ = (
        Index(
            "ix_behavior_obs_projection_failure_retry",
            "status",
            "next_retry_at",
        ),
        Index(
            "ix_behavior_obs_projection_failure_source",
            "source_record_id",
            "status",
        ),
    )

    failure_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_record_id: Mapped[str] = mapped_column(String, nullable=False)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    attempt: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    error_category: Mapped[str] = mapped_column(String, nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    next_retry_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class SequenceShadowCursor(Base):
    """Per tenant, scope, and rule version, how far shadow sequence detection has read."""

    __tablename__ = "sequence_shadow_cursor"
    __table_args__ = (
        UniqueConstraint(
            "source_tenant_id",
            "detection_scope_id",
            "rule_id",
            "rule_version",
            "sequence_hash",
            name="uq_sequence_shadow_cursor",
        ),
    )

    cursor_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    detection_scope_id: Mapped[str] = mapped_column(String, nullable=False)
    rule_id: Mapped[str] = mapped_column(String, nullable=False)
    rule_version: Mapped[int] = mapped_column(Integer, nullable=False)
    sequence_hash: Mapped[str] = mapped_column(String, nullable=False)
    weak_windows: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    last_success: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    consumed_ingested_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    consumed_observation_id: Mapped[str | None] = mapped_column(String, nullable=True)
    event_watermark: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    late_watermark: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class SequenceWeakMember(Base):
    __tablename__ = "sequence_weak_member"
    __table_args__ = (
        Index("ix_weak_page", "note_id", "observed_at", "observation_id"),
        Index("ix_weak_changed", "cursor_id", "observation_id"),
    )
    cursor_id: Mapped[str] = mapped_column(String, primary_key=True)
    note_id: Mapped[str] = mapped_column(String, primary_key=True)
    observation_id: Mapped[str] = mapped_column(String, primary_key=True)
    observed_at: Mapped[datetime] = mapped_column(_TS)
    user_key: Mapped[str | None] = mapped_column(String)


class SequenceWeakContext(Base):
    """Same-host context that is not a strong sequence hit."""

    __tablename__ = "sequence_weak_context"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_sequence_weak_context_key"),
    )

    reference_count: Mapped[int] = mapped_column(BigInteger, server_default=text("0"))
    first_seen: Mapped[datetime | None] = mapped_column(_TS)
    last_seen: Mapped[datetime | None] = mapped_column(_TS)
    note_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    detection_scope_id: Mapped[str] = mapped_column(String, nullable=False)
    rule_id: Mapped[str] = mapped_column(String, nullable=False)
    rule_version: Mapped[int] = mapped_column(Integer, nullable=False)
    sequence_hash: Mapped[str] = mapped_column(String, nullable=False)
    reason: Mapped[str] = mapped_column(String, nullable=False)
    subject_strength: Mapped[str] = mapped_column(String, nullable=False)
    observation_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class AuditSessionBaseline(Base):
    """会话对账号基线的可撤回贡献。只存指纹和统计，不复制原始记录。"""

    __tablename__ = "audit_session_baseline"
    source_tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    account_id: Mapped[str] = mapped_column(String, primary_key=True)
    session_id: Mapped[str] = mapped_column(String, primary_key=True)
    kind: Mapped[str] = mapped_column(String, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String, primary_key=True)
    observation_count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)


class AuditAccountBaseline(Base):
    """Counts and fingerprints for one account. Raw content and precise addresses stay out."""

    __tablename__ = "audit_account_baseline"
    __table_args__ = (
        UniqueConstraint(
            "source_tenant_id",
            "account_id",
            "kind",
            "fingerprint",
            name="uq_audit_account_baseline_fingerprint",
        ),
    )

    baseline_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    account_id: Mapped[str] = mapped_column(String, nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    observation_count: Mapped[int] = mapped_column(Integer, nullable=False)
    established: Mapped[bool] = mapped_column(Boolean, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)


class AuditBaselineNote(Base):
    """Insufficient history or a first-seen signal. Neither one is a case."""

    __tablename__ = "audit_baseline_note"
    __table_args__ = (
        UniqueConstraint(
            "source_tenant_id",
            "account_id",
            "status",
            "fingerprint",
            name="uq_audit_baseline_note",
        ),
    )

    note_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    account_id: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    kind: Mapped[str] = mapped_column(String, nullable=False)
    fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)

