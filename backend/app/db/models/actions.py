"""Action execution, disposition outbox, receipt, and probe uplink ORM models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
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


class ProbeUplinkReceipt(Base):
    """同一探针交付 ID 的回执和处置结果在一个事务内提交。"""

    __tablename__ = "probe_uplink_receipt"
    __table_args__ = (
        Index("ix_probe_receipt_device_command_time", "device_id", "command_id", "committed_at"),
        Index("ix_probe_receipt_device_time", "device_id", "committed_at"),
    )

    device_id: Mapped[str] = mapped_column(String, primary_key=True)
    delivery_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    command_id: Mapped[str] = mapped_column(String, nullable=False)
    receipt: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    committed_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ProbeEvidenceDownloadAudit(Base):
    __tablename__ = "probe_evidence_download_audit"
    __table_args__ = (Index("ix_probe_evidence_audit_device_command", "device_id", "command_id"),)

    download_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    device_id: Mapped[str] = mapped_column(String, nullable=False)
    command_id: Mapped[str] = mapped_column(String, nullable=False)
    artifact_id: Mapped[str] = mapped_column(String(64), nullable=False)
    principal: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class Action(Base):
    __tablename__ = "action"
    __table_args__ = (
        UniqueConstraint("action_fingerprint", name="uq_action_action_fingerprint"),
        Index("ix_action_idempotency_key", "idempotency_key"),
    )

    action_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(
        String, ForeignKey("security_event.event_id"), nullable=False, index=True
    )
    plan_revision: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    action_fingerprint: Mapped[str] = mapped_column(String, nullable=False)
    action_category: Mapped[str] = mapped_column(String, nullable=False)
    action_name: Mapped[str] = mapped_column(String, nullable=False)
    tool_name: Mapped[str] = mapped_column(String, nullable=False)
    action_level: Mapped[str] = mapped_column(String, nullable=False)
    execution_phase: Mapped[str] = mapped_column(String, default="immediate", nullable=False)
    activation_condition: Mapped[str | None] = mapped_column(String, nullable=True)
    approved_operation_template_hash: Mapped[str | None] = mapped_column(String, nullable=True)
    approved_terminal_dispositions: Mapped[list[Any]] = mapped_column(
        JSONB, default=list, nullable=False
    )
    target_type: Mapped[str | None] = mapped_column(String, nullable=True)
    target: Mapped[str | None] = mapped_column(String, nullable=True)
    parameters: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    status: Mapped[str] = mapped_column(String, default="pending", nullable=False)
    auto_execute: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    impact_assessment: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    playbook_id: Mapped[str | None] = mapped_column(String, nullable=True)
    playbook_ref: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    action_template_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    provider_name: Mapped[str | None] = mapped_column(String, nullable=True)
    execution_owner: Mapped[str | None] = mapped_column(String, nullable=True)
    execution_job_id: Mapped[str | None] = mapped_column(String, nullable=True)
    tool_call_id: Mapped[str | None] = mapped_column(String, nullable=True)
    idempotency_key: Mapped[str | None] = mapped_column(String, nullable=True)
    writeback_required: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    writeback_applicable: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    writeback_readiness: Mapped[str] = mapped_column(String, default="not_required", nullable=False)
    writeback_block_reason: Mapped[str | None] = mapped_column(String, nullable=True)
    writeback_status: Mapped[str | None] = mapped_column(String, nullable=True)
    disposition_source_ref: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    superseded_by_revision: Mapped[int | None] = mapped_column(Integer, nullable=True)
    executed_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    effect_verification_status: Mapped[str | None] = mapped_column(String, nullable=True)
    rollback_status: Mapped[str | None] = mapped_column(String, nullable=True)
    source_action_id: Mapped[str | None] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ActionExecutionJob(Base):
    __tablename__ = "action_execution_job"
    __table_args__ = (
        Index("ix_action_execution_job_status", "status"),
        # ISSUE-220: one authoritative job per idempotency_key — lease reclaim
        # must never re-insert a duplicate job for the same key (duplicate
        # side-effects).  Migration 0034 deduplicates legacy rows before
        # creating this constraint.
        UniqueConstraint("idempotency_key", name="uq_action_execution_job_idempotency_key"),
        Index("ix_action_execution_job_lease_expires_at", "lease_expires_at"),
    )

    job_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(
        String, ForeignKey("security_event.event_id"), nullable=False, index=True
    )
    action_id: Mapped[str] = mapped_column(
        String, ForeignKey("action.action_id"), nullable=False, index=True
    )
    provider_name: Mapped[str] = mapped_column(String, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    provider_job_id: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, default="queued", nullable=False)
    claimed_by: Mapped[str | None] = mapped_column(String, nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    poll_after_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    attempt: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    provider_code: Mapped[str | None] = mapped_column(String, nullable=True)
    provider_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Provider raw result retained here (internal only).
    raw_result: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )
    started_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)


class ActionTargetResult(Base):
    __tablename__ = "action_target_result"
    __table_args__ = (
        UniqueConstraint(
            "job_id",
            "canonical_target",
            "attempt",
            name="uq_action_target_result_job_target_attempt",
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    job_id: Mapped[str] = mapped_column(
        String, ForeignKey("action_execution_job.job_id"), nullable=False, index=True
    )
    attempt: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    canonical_target: Mapped[str] = mapped_column(String, nullable=False)
    status: Mapped[str] = mapped_column(String, nullable=False)
    code: Mapped[str | None] = mapped_column(String, nullable=True)
    message: Mapped[str | None] = mapped_column(Text, nullable=True)
    artifact_id: Mapped[str | None] = mapped_column(String, nullable=True)
    # Provider raw result retained here (internal only).
    raw_result: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)


class ProbeDeliveryHealth(Base):
    __tablename__ = "probe_delivery_health"
    consumer: Mapped[str] = mapped_column(String, primary_key=True)
    completed_at: Mapped[datetime] = mapped_column(_TS, nullable=False)
    last_claim_at: Mapped[datetime | None] = mapped_column(_TS)
    claimed: Mapped[int] = mapped_column(Integer, nullable=False)


class DispositionOutbox(Base):
    """Reliable writeback outbox; the source of truth for writeback delivery.

    ``command_payload`` is immutable after creation. Only one active (non
    -superseded) EVENT_STATUS_UPDATE head is allowed per
    ``(event_id, closure_cycle, intent_kind, logical_slot)`` via a partial
    unique index over rows where ``superseded_by_disposition_id IS NULL``.
    This is deliberately event-scoped, NOT action-scoped: two different
    Actions racing to submit the terminal disposition for the same event/
    cycle/slot must collide on this index rather than silently coexist as
    two "active" heads (ISSUE-093 §4).
    """

    __tablename__ = "disposition_outbox"
    __table_args__ = (
        UniqueConstraint("idempotency_key", name="uq_disposition_outbox_idempotency_key"),
        UniqueConstraint(
            "source_record_id", "source_sequence", name="uq_disposition_outbox_source_sequence"
        ),
        Index(
            "uq_disposition_outbox_event_status_active_head",
            "event_id",
            "closure_cycle",
            "intent_kind",
            "logical_slot",
            unique=True,
            postgresql_where=text(
                "superseded_by_disposition_id IS NULL AND intent_kind = 'event_status_update'"
            ),
        ),
        Index(
            "ix_probe_ready_age",
            "created_at",
            postgresql_where=text(
                "delivery_status='ready' AND intent_kind='entity_action_submit' "
                "AND probe_command_id IS NULL AND superseded_by_disposition_id IS NULL"
            ),
        ),
        Index("ix_disposition_outbox_delivery_status", "delivery_status"),
        Index("ix_disposition_outbox_latest_writeback_status", "latest_writeback_status"),
        Index("ix_disposition_outbox_next_retry_at", "next_retry_at"),
        Index("ix_disposition_outbox_lease_expires_at", "lease_expires_at"),
        Index("ix_disposition_outbox_disposition_id", "disposition_id"),
        Index("uq_disposition_outbox_probe_command", "probe_command_id", unique=True,
              postgresql_where=text("probe_command_id IS NOT NULL")),
        Index("ix_disposition_outbox_probe_queue", "probe_device_id", "created_at",
              postgresql_where=text("probe_dispatch_state = 'queued'")),
        Index("ix_disposition_outbox_probe_timeout", "probe_claimed_at",
              postgresql_where=text("probe_dispatch_state = 'in_flight'")),
    )

    outbox_id: Mapped[str] = mapped_column(String, primary_key=True)
    writeback_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    disposition_id: Mapped[str] = mapped_column(String, nullable=False)
    action_id: Mapped[str] = mapped_column(
        String, ForeignKey("action.action_id"), nullable=False, index=True
    )
    event_id: Mapped[str] = mapped_column(
        String, ForeignKey("security_event.event_id"), nullable=False, index=True
    )
    closure_cycle: Mapped[int] = mapped_column(Integer, nullable=False)
    source_record_id: Mapped[str] = mapped_column(
        String, ForeignKey("source_object.source_record_id"), nullable=False, index=True
    )
    source_locator_hash: Mapped[str] = mapped_column(String, nullable=False)
    source_sequence: Mapped[int] = mapped_column(BigInteger, nullable=False)
    intent_kind: Mapped[str] = mapped_column(String, nullable=False)
    logical_slot: Mapped[str] = mapped_column(String, nullable=False)
    supersedes_disposition_id: Mapped[str | None] = mapped_column(String, nullable=True)
    superseded_by_disposition_id: Mapped[str | None] = mapped_column(String, nullable=True)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    # immutable after creation
    command_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    command_payload_sha256: Mapped[str] = mapped_column(String, nullable=False)
    delivery_status: Mapped[str] = mapped_column(String, default="ready", nullable=False)
    latest_writeback_status: Mapped[str | None] = mapped_column(String, nullable=True)
    attempt: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    next_retry_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    locked_by: Mapped[str | None] = mapped_column(String, nullable=True)
    locked_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String, nullable=True)
    last_error_detail: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )
    delivered_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    # 探针输送与审批共用 outbox。领取记录提交后，才允许写入设备连接。
    probe_command_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    probe_device_id: Mapped[str | None] = mapped_column(String, nullable=True)
    probe_dispatch_state: Mapped[str | None] = mapped_column(String(16), nullable=True)
    probe_command_body: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    probe_claimed_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)


class DispositionReceipt(Base):
    """XDR writeback receipt; append-only keyed by (writeback_id, sequence)."""

    __tablename__ = "disposition_receipt"

    writeback_id: Mapped[str] = mapped_column(String, primary_key=True)
    sequence: Mapped[int] = mapped_column(Integer, primary_key=True)
    disposition_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    action_id: Mapped[str] = mapped_column(
        String, ForeignKey("action.action_id"), nullable=False, index=True
    )
    source_record_id: Mapped[str] = mapped_column(
        String, ForeignKey("source_object.source_record_id"), nullable=False, index=True
    )
    status: Mapped[str] = mapped_column(String, nullable=False)
    confirmation_evidence: Mapped[str | None] = mapped_column(String, nullable=True)
    provider_record_id: Mapped[str | None] = mapped_column(String, nullable=True)
    provider_job_id: Mapped[str | None] = mapped_column(String, nullable=True)
    provider_code: Mapped[str | None] = mapped_column(String, nullable=True)
    provider_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    observed_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    submitted_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    confirmed_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    target_results: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    raw_result: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    truncated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    simulated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)


from app.db.orm.approval import ApprovalRecordORM  # noqa: E402,F401

__all__ = [
    "Action",
    "ActionExecutionJob",
    "ActionTargetResult",
    "ApprovalRecordORM",
    "DispositionOutbox",
    "DispositionReceipt",
    "ProbeDeliveryHealth",
    "ProbeEvidenceDownloadAudit",
    "ProbeUplinkReceipt",
]
