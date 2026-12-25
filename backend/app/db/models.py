"""ORM models for the 18 core tables (ISSUE-003).

Column names and semantics mirror the ISSUE-002 Pydantic models one-to-one. JSON
container fields use JSONB. Internal investigation, action execution and external
disposition writeback are audited in separate tables so the three concerns never
share a status column.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    DDL,
    BigInteger,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base
from app.db.investigation_schema import EVIDENCE_CLOCK, EVIDENCE_TRIGGER
from app.db.telemetry_schema import TELEMETRY_TRIGGER_FUNCTIONS, TELEMETRY_TRIGGERS

# timezone-aware timestamp used across every table.
_TS = DateTime(timezone=True)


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


class SecurityEvent(Base):
    __tablename__ = "security_event"
    __table_args__ = (
        Index("ix_probe_command_pair", text("(coalesce(occurred_at,created_at))"), "event_id",
              postgresql_where=text(
                  "raw_alert_snapshot#>>'{normalized,command_candidate}' IS NOT NULL"
              )),
        Index("ix_event_correlation", text("(creation_source_ref->>'source_tenant_id')"),
              text("(creation_source_ref->>'source_object_id')")),
        Index(
            "ix_security_event_urgent_probe",
            text("(creation_source_ref->>'source_tenant_id')"),
            text("(creation_source_ref->>'connector_id')"),
            "event_id",
            postgresql_where=text(
                "creation_source_ref->>'source_product' IN ('ohos_edr_probe', 'ohos_probe') "
                "AND severity IN ('critical', 'high') AND status <> 'closed' AND closed_at IS NULL"
            ),
        ),
    )

    event_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_type: Mapped[str] = mapped_column(String, nullable=False)
    title: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    status: Mapped[str] = mapped_column(String, default="new", nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String, default="low", nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    final_verdict: Mapped[str] = mapped_column(String, default="none", nullable=False)

    entities: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    creation_source_ref: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    source_reference_snapshots: Mapped[list[Any]] = mapped_column(
        JSONB, default=list, nullable=False
    )
    current_primary_source_record_id: Mapped[str | None] = mapped_column(String, nullable=True)
    disposition_source_ref: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    disposition_policy: Mapped[str] = mapped_column(String, default="not_required", nullable=False)

    raw_alert_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    raw_alert_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    source_type: Mapped[str | None] = mapped_column(String, nullable=True)

    occurred_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )
    closed_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)

    replan_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    degraded_flags: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    escalated: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    external_unsynced: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    event_context_snapshot: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    # optimistic lock; atomically incremented on every controlled mutable update.
    row_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    investigation_version: Mapped[int] = mapped_column(BigInteger, server_default=text("1"))


# 同时覆盖 ORM、批量更新和其他进程。普通状态、同步水位、同级评分不改变调查依据。
for statement in (EVIDENCE_CLOCK, EVIDENCE_TRIGGER):
    event.listen(
        SecurityEvent.__table__, "after_create", DDL(statement).execute_if(dialect="postgresql")
    )


class ProbeReadonlyReview(Base):
    """高风险弱归因事件的只读复核计划。不创建处置，不覆盖人工结论。"""

    __tablename__ = "probe_readonly_review"
    __table_args__ = (
        UniqueConstraint(
            "source_tenant_id",
            "device_id",
            "object_key",
            "purpose",
            "evidence_fingerprint",
            name="uq_probe_readonly_review_work",
        ),
        Index("ix_probe_readonly_review_event", "event_id", "version"),
    )

    review_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    device_id: Mapped[str] = mapped_column(String, nullable=False)
    event_id: Mapped[str] = mapped_column(
        String, ForeignKey("security_event.event_id"), nullable=False
    )
    object_key: Mapped[str] = mapped_column(String, nullable=False)
    purpose: Mapped[str] = mapped_column(String, nullable=False, default="readonly_review")
    evidence_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    status: Mapped[str] = mapped_column(String, nullable=False)
    reason: Mapped[str] = mapped_column(String, nullable=False)
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    assessment: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    claim_owner: Mapped[str | None] = mapped_column(String, nullable=True)
    claim_expires_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ProbeInvestigationGroup(Base):
    """同一规则演进且对象相交的高危告警共享一项办理义务。阶段事件仍可单独展开。"""

    __tablename__ = "probe_investigation_group"
    __table_args__ = (
        Index("ix_probe_investigation_group_scope", "source_tenant_id", "device_id", "boot_id"),
        Index("ix_probe_investigation_group_primary", "primary_event_id"),
        Index(
            "ix_probe_investigation_group_members",
            "member_event_ids",
            postgresql_using="gin",
            postgresql_where=text("split IS FALSE"),
        ),
    )

    group_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    device_id: Mapped[str] = mapped_column(String, nullable=False)
    boot_id: Mapped[str] = mapped_column(String, nullable=False)
    batch_key: Mapped[str] = mapped_column(String, nullable=False)
    primary_event_id: Mapped[str] = mapped_column(String, nullable=False)
    member_event_ids: Mapped[list[Any]] = mapped_column(JSONB, nullable=False)
    object_ids: Mapped[list[Any]] = mapped_column(JSONB, nullable=False)
    split: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ProbeEvidenceReview(Base):
    """冻结一次人工发起的证据复核。旧结论保留，不覆盖案件状态或原始告警。"""

    __tablename__ = "probe_evidence_review"
    event_id: Mapped[str] = mapped_column(
        String, ForeignKey("security_event.event_id"), primary_key=True
    )
    revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    principal: Mapped[str] = mapped_column(String, nullable=False)
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    assessment: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class SourceObject(Base):
    """Stores the SourceReference full field set plus mutable current_* state.

    Writeback delivery is serialized per source object via ``next_outbox_sequence``,
    allocated under a row lock with ``UPDATE ... RETURNING``.
    """

    __tablename__ = "source_object"
    __table_args__ = (
        Index(
            "ix_ops_probe_history",
            "source_tenant_id",
            "connector_id",
            "source_product",
            "created_at",
        ),
        Index("ix_ops_source_object", "source_tenant_id", "created_at"),
        Index(
            "ix_probe_telemetry_board",
            "source_tenant_id",
            "connector_id",
            "source_product",
            text("(COALESCE(source_updated_at, ingested_at, created_at))"),
            postgresql_where=text(
                "source_product IN ('ohos_edr_probe', 'ohos_probe')"
            ),
        ),
        Index(
            "ix_probe_telemetry_board_time",
            "source_tenant_id",
            "connector_id",
            "board_last_at",
            "board_seen_at",
        ),
        Index(
            "ix_source_object_probe_raw_device_order",
            "source_tenant_id",
            "connector_id",
            text("board_last_at DESC"),
            "source_object_id",
            "source_record_id",
            postgresql_include=[
                "source_product",
                "board_seen_at",
                "board_severity",
                "board_event_type",
                "board_window_valid",
                "created_at",
            ],
            postgresql_where=text(
                "source_product IN ('ohos_edr_probe', 'ohos_probe') AND board_seen_at IS NOT NULL"
            ),
        ),
        Index(
            "ix_source_object_probe_raw_tenant_order",
            "source_tenant_id",
            text("board_last_at DESC"),
            "source_object_id",
            "source_record_id",
            postgresql_include=[
                "connector_id",
                "source_product",
                "board_seen_at",
                "board_severity",
                "board_event_type",
                "board_window_valid",
                "created_at",
            ],
            postgresql_where=text(
                "source_product IN ('ohos_edr_probe', 'ohos_probe') AND board_seen_at IS NOT NULL"
            ),
        ),
        Index(
            "ix_source_object_probe_raw_count",
            "source_tenant_id",
            "connector_id",
            "created_at",
            postgresql_where=text(
                "source_product IN ('ohos_edr_probe', 'ohos_probe') AND board_seen_at IS NOT NULL"
            ),
        ),
        Index(
            "ix_source_object_probe_bucket",
            "source_tenant_id",
            "connector_id",
            "board_bucket",
            text("board_last_at DESC"),
            "source_object_id",
            postgresql_where=text("board_seen_at IS NOT NULL"),
        ),
        Index(
            "ix_source_object_board_unstamped",
            "created_at",
            "source_record_id",
            postgresql_where=text("board_seen_at IS NULL OR board_clock_segment IS NULL"),
        ),
        Index("ix_trusted_audit_health", "source_tenant_id", "source_product", "ingested_at",
              postgresql_where=text("source_object_type='trusted-audit-v1' AND source_kind='log'")),
        Index("ix_probe_collector_gaps", "source_tenant_id", "connector_id",
              text("(raw_payload#>>'{source,layer}')"), "ingested_at", "source_record_id",
              postgresql_where=text(
                  "source_kind='alert' AND source_product IN ('ohos_edr_probe','ohos_probe') "
                  "AND raw_payload#>>'{source,eventName}'='COLLECTOR_GAP' "
                  "AND raw_payload#>>'{source,layer}' IN ('KERNEL_AUDIT','KERNEL_INOTIFY')"
              )),
        Index("ix_probe_ransomware_window", "source_tenant_id", "source_product", "connector_id",
              text("(left(raw_payload->>'bootId', 37))"),
              text("(md5(raw_payload#>>'{payload,directory}'))"), "source_updated_at",
              postgresql_where=text(
                  "source_kind='alert' AND raw_payload#>>'{source,eventName}'='RANSOMWARE_ACTIVITY'"
              )),
        UniqueConstraint(
            "source_product",
            "source_tenant_id",
            "connector_id",
            "source_kind",
            "source_object_id",
            name="uq_source_object_identity",
        ),
    )

    source_record_id: Mapped[str] = mapped_column(String, primary_key=True)

    # identity five-tuple + adapter-native type (not part of identity)
    source_product: Mapped[str] = mapped_column(String, nullable=False)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    connector_id: Mapped[str] = mapped_column(
        String, ForeignKey("source_connector.connector_id"), nullable=False, index=True
    )
    source_kind: Mapped[str] = mapped_column(String, nullable=False)
    source_object_id: Mapped[str] = mapped_column(String, nullable=False)
    source_object_type: Mapped[str | None] = mapped_column(String, nullable=True)
    parent_source_object_id: Mapped[str | None] = mapped_column(String, nullable=True)

    # immutable investigation snapshot fields
    source_status_raw: Mapped[str | None] = mapped_column(String, nullable=True)
    source_disposition: Mapped[str] = mapped_column(String, default="unknown", nullable=False)
    source_concurrency_token: Mapped[str | None] = mapped_column(String, nullable=True)
    source_updated_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    schema_version: Mapped[str] = mapped_column(String, default="1", nullable=False)
    ingested_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    raw_payload_hash: Mapped[str | None] = mapped_column(String, nullable=True)

    normalized: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    raw_payload: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    board_seen_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    board_last_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    board_weight: Mapped[int | None] = mapped_column(Integer, nullable=True)
    board_bucket: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    board_event_name: Mapped[str | None] = mapped_column(String, nullable=True)
    board_event_type: Mapped[str | None] = mapped_column(String, nullable=True)
    board_severity: Mapped[str | None] = mapped_column(String, nullable=True)
    board_bundle: Mapped[str | None] = mapped_column(String, nullable=True)
    board_process: Mapped[str | None] = mapped_column(String, nullable=True)
    board_pid: Mapped[str | None] = mapped_column(String, nullable=True)
    board_uid: Mapped[str | None] = mapped_column(String, nullable=True)
    board_probe_key: Mapped[str | None] = mapped_column(String, nullable=True)
    board_chain_rule: Mapped[str | None] = mapped_column(String, nullable=True)
    board_ioc_rule: Mapped[str | None] = mapped_column(String, nullable=True)
    board_title: Mapped[str | None] = mapped_column(String, nullable=True)
    board_parameter_key: Mapped[str | None] = mapped_column(String, nullable=True)
    board_window_valid: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    board_clock_segment: Mapped[str | None] = mapped_column(String, nullable=True)
    board_rule_revision: Mapped[str | None] = mapped_column(String, nullable=True)
    board_gap_reason: Mapped[str | None] = mapped_column(String, nullable=True)

    # mutable current state (never overwrites the snapshot)
    current_source_status_raw: Mapped[str | None] = mapped_column(String, nullable=True)
    current_source_disposition: Mapped[str] = mapped_column(
        String, default="unknown", nullable=False
    )
    current_concurrency_token: Mapped[str | None] = mapped_column(String, nullable=True)
    current_source_updated_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    current_state_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    source_sync_state: Mapped[str | None] = mapped_column(String, nullable=True)

    next_outbox_sequence: Mapped[int] = mapped_column(BigInteger, default=0, nullable=False)

    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ProbeSignatureArchive(Base):
    """每个来源修订仅一行，保留旧修订并随来源清理。"""

    __tablename__ = "probe_signature_archive"
    source_record_id: Mapped[str] = mapped_column(
        String, ForeignKey("source_object.source_record_id", ondelete="CASCADE"), primary_key=True
    )
    source_revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSONB, nullable=False)


class SourceConnector(Base):
    __tablename__ = "source_connector"

    connector_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_product: Mapped[str] = mapped_column(String, nullable=False)
    display_name: Mapped[str] = mapped_column(String, nullable=False)
    device_type: Mapped[str | None] = mapped_column(String, nullable=True)
    status: Mapped[str] = mapped_column(String, default="unknown", nullable=False)
    read_endpoint: Mapped[str | None] = mapped_column(String, nullable=True)
    disposition_endpoint: Mapped[str | None] = mapped_column(String, nullable=True)
    capabilities: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    # NULL = not explicitly provisioned (live must fail closed; mock/file set a value).
    disposition_policy_default: Mapped[str | None] = mapped_column(String, nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    watermark: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    schema_version: Mapped[str] = mapped_column(String, default="1", nullable=False)
    # only credential references are stored; the secret material never lands here.
    read_credential_ref: Mapped[str | None] = mapped_column(String, nullable=True)
    disposition_credential_ref: Mapped[str | None] = mapped_column(String, nullable=True)
    connector_metadata: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)

    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class SourceCheckpoint(Base):
    """Durable ingestion progress isolated by connector and source object kind."""

    __tablename__ = "source_checkpoint"

    connector_id: Mapped[str] = mapped_column(
        String,
        ForeignKey("source_connector.connector_id", ondelete="CASCADE"),
        primary_key=True,
    )
    object_kind: Mapped[str] = mapped_column(String, primary_key=True)
    stream_scope: Mapped[str] = mapped_column(String, primary_key=True, default="")
    schema_version: Mapped[str] = mapped_column(String, nullable=False)
    cursor: Mapped[str | None] = mapped_column(String, nullable=True)
    watermark: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    status: Mapped[str] = mapped_column(String, default="unknown", nullable=False)
    degraded_reason: Mapped[str | None] = mapped_column(String, nullable=True)
    last_sync_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    row_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class SourceEventLink(Base):
    """Links a source object to an internal event with a role + promotion status."""

    __tablename__ = "source_event_link"
    __table_args__ = (
        UniqueConstraint("source_record_id", "event_id", name="uq_source_event_link_pair"),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    source_record_id: Mapped[str] = mapped_column(
        String, ForeignKey("source_object.source_record_id"), nullable=False, index=True
    )
    event_id: Mapped[str] = mapped_column(
        String, ForeignKey("security_event.event_id"), nullable=False, index=True
    )
    role: Mapped[str] = mapped_column(String, default="primary", nullable=False)
    promotion_status: Mapped[str] = mapped_column(String, default="none", nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class Evidence(Base):
    __tablename__ = "evidence"

    evidence_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(
        String, ForeignKey("security_event.event_id"), nullable=False, index=True
    )
    source: Mapped[str] = mapped_column(String, nullable=False)
    evidence_type: Mapped[str] = mapped_column(String, nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    timestamp: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    related_entities: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    source_ref: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    raw_data: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    mitre_technique: Mapped[str | None] = mapped_column(String, nullable=True)
    is_conflicting: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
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
        Index("ix_probe_ready_age", "created_at",
              postgresql_where=text("delivery_status='ready' AND intent_kind='entity_action_submit' "
                                    "AND probe_command_id IS NULL AND superseded_by_disposition_id IS NULL")),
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


class Report(Base):
    __tablename__ = "report"

    report_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(
        String, ForeignKey("security_event.event_id"), nullable=False, index=True
    )
    title: Mapped[str] = mapped_column(String, nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    sections: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    final_verdict: Mapped[str] = mapped_column(String, default="none", nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    severity: Mapped[str] = mapped_column(String, default="low", nullable=False)
    version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    generated_by: Mapped[str | None] = mapped_column(String, nullable=True)
    # ISSUE-212: complete | degraded_template | quick_close | incomplete_placeholder
    report_quality: Mapped[str] = mapped_column(
        String, default="complete", server_default="complete", nullable=False
    )
    generated_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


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


class EventAuditLog(Base):
    __tablename__ = "event_audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    from_status: Mapped[str | None] = mapped_column(String, nullable=True)
    to_status: Mapped[str | None] = mapped_column(String, nullable=True)
    operator: Mapped[str | None] = mapped_column(String, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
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


class BehaviorObservation(Base):
    """Durable semantic projection of one source object revision (ISSUE-119 / #624)."""

    __tablename__ = "behavior_observation"
    __table_args__ = (
        Index("ix_ops_behavior_observation", "source_tenant_id", "created_at"),
        UniqueConstraint("idempotency_key", name="uq_behavior_observation_idempotency_key"),
        *(Index(f"ix_audit_health_{clock}", "source_tenant_id", "source_product", "connector_id",
                text("(normalized_attributes->>'trusted_device_fingerprint')"), clock,
                postgresql_where=text("source_object_type='trusted-audit-v1' AND source_kind='log'"))
          for clock in ("observed_at", "ingested_at")),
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
        Index("ix_probe_fact_link", "source_tenant_id", "connector_id",
              text("(coalesce(nullif(normalized_attributes->>'boot_id',''), normalized_attributes#>>'{attributes,boot_id}'))"),
              text("(left(coalesce(normalized_attributes#>>'{attributes,conn_id}', normalized_attributes#>>'{attributes,fileObjectId}'),512))"), "observed_at",
              postgresql_where=text("left(coalesce(normalized_attributes#>>'{attributes,conn_id}', normalized_attributes#>>'{attributes,fileObjectId}'),512) IS NOT NULL")),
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


class IncidentPublication(Base):
    """同一租户、同一关联范围的发布序号。事务回滚时不前移。"""

    __tablename__ = "incident_publication"
    family: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    scope_key: Mapped[str] = mapped_column(String, primary_key=True)
    revision: Mapped[int] = mapped_column(BigInteger, nullable=False)


class IncidentRevision(Base):
    """已替代或撤回的证据快照，独立于当前案件和人工研判。"""

    __tablename__ = "incident_revision"
    source_tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(String, primary_key=True)
    revision: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    family: Mapped[str] = mapped_column(String, nullable=False)
    scope_key: Mapped[str] = mapped_column(String, nullable=False)
    retired_by: Mapped[int] = mapped_column(BigInteger, nullable=False)
    reason: Mapped[str] = mapped_column(String, nullable=False)
    case_version: Mapped[str | None] = mapped_column(String(64))
    snapshot: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False)
    retired_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ProbeIncident(Base):
    """Investigation case that references telemetry and detections without copying them."""

    __tablename__ = "probe_incident"
    __table_args__ = (
        Index("ix_ops_probe_incident", "source_tenant_id", "updated_at"),
        Index("ix_probe_incident_facts", "observation_ids", postgresql_using="gin"),
        UniqueConstraint("identity_key", name="uq_probe_incident_identity"),
    )

    # 仅继承分派和时限，复核结论仍须与判定版本对应。
    recheck_pending: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    work_owner: Mapped[str | None] = mapped_column(String)
    work_due_at: Mapped[datetime | None] = mapped_column(_TS)
    work_floor: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    publication_version: Mapped[int] = mapped_column(
        BigInteger, server_default=text("1"), nullable=False
    )
    incident_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    device_id: Mapped[str] = mapped_column(String, nullable=False)
    boot_id: Mapped[str] = mapped_column(String, nullable=False)
    file_path: Mapped[str] = mapped_column(String, nullable=False)
    pid: Mapped[int] = mapped_column(Integer, nullable=False)
    start_ticks: Mapped[int] = mapped_column(BigInteger, nullable=False)
    exec_gen: Mapped[int] = mapped_column(Integer, nullable=False)
    identity_key: Mapped[str] = mapped_column(String, nullable=False)
    title: Mapped[str] = mapped_column(String, nullable=False)
    evidence_strength: Mapped[str] = mapped_column(String, nullable=False)
    missing_steps: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    timeline: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    observation_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    source_object_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    security_event_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    candidate_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ProbeFileActivityCase(Base):
    """文件对象活动案件。写者未知时仍可调查，不能直接获得进程处置资格。"""

    __tablename__ = "probe_file_activity_case"
    __table_args__ = (
        Index("ix_probe_file_activity_scope", "source_tenant_id", "device_id", "last_seen"),
        Index("ix_probe_file_activity_directory", "source_tenant_id", "device_id", "directory"),
        UniqueConstraint("identity_key", name="uq_probe_file_activity_identity"),
    )

    activity_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    device_id: Mapped[str] = mapped_column(String, nullable=False)
    boot_id: Mapped[str | None] = mapped_column(String, nullable=True)
    directory: Mapped[str] = mapped_column(String(512), nullable=False)
    identity_key: Mapped[str] = mapped_column(String(64), nullable=False)
    publication_version: Mapped[int] = mapped_column(
        BigInteger, server_default=text("1"), nullable=False
    )
    first_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    observation_count: Mapped[int] = mapped_column(Integer, nullable=False)
    object_count: Mapped[int] = mapped_column(Integer, nullable=False)
    object_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    observation_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    source_object_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    writer: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    assessment: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    evidence_truncated: Mapped[bool] = mapped_column(
        Boolean, server_default=text("false"), nullable=False
    )
    state: Mapped[str] = mapped_column(String(32), server_default=text("'active'"), nullable=False)
    withdrawal_reason: Mapped[str | None] = mapped_column(String(128), nullable=True)
    source_object_count: Mapped[int] = mapped_column(
        Integer, server_default=text("0"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ProbeFileActivityBackfill(Base):
    """文件活动历史补算进度。按租户、设备和算法版本续跑。"""

    __tablename__ = "probe_file_activity_backfill"

    source_tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    device_id: Mapped[str] = mapped_column(String, primary_key=True)
    algorithm_version: Mapped[str] = mapped_column(String(64), primary_key=True)
    cursor_observed_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    cursor_observation_id: Mapped[str | None] = mapped_column(String, nullable=True)
    processed_count: Mapped[int] = mapped_column(Integer, server_default=text("0"), nullable=False)
    state: Mapped[str] = mapped_column(String(32), server_default=text("'running'"), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ProbePendingCorrelation(Base):
    """FD or live-lookup evidence that must not be shown as an established case."""

    __tablename__ = "probe_pending_correlation"
    __table_args__ = (
        Index("ix_probe_pending_batch", "source_tenant_id", "device_id", "batch_id"),
        Index("ix_probe_pending_tail", "batch_id",
              postgresql_where=text("jsonb_array_length(observation_ids) < 64")),
        Index("ix_probe_pending_facts", "observation_ids", postgresql_using="gin"),
        Index(
            "ix_probe_pending_scope_created",
            "source_tenant_id",
            "device_id",
            text("created_at DESC"),
            "batch_id",
        ),
        UniqueConstraint("idempotency_key", name="uq_probe_pending_correlation_key"),
    )

    batch_id: Mapped[str] = mapped_column(String(64), nullable=False)
    note_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    device_id: Mapped[str] = mapped_column(String, nullable=False)
    file_path: Mapped[str] = mapped_column(String, nullable=False)
    reason: Mapped[str] = mapped_column(String, nullable=False)
    observation_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    idempotency_key: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ProbeIncidentReview(Base):
    """One successful model reading of a strong case. It does not change the case."""

    __tablename__ = "probe_incident_review"
    __table_args__ = (
        UniqueConstraint(
            "incident_id",
            "case_version",
            name="uq_probe_incident_review_version",
        ),
    )

    review_id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(String, nullable=False)
    case_version: Mapped[str] = mapped_column(String(64), nullable=False)
    evidence_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    model_name: Mapped[str] = mapped_column(String, nullable=False)
    conclusion: Mapped[str] = mapped_column(String, nullable=False)
    step_references: Mapped[list[Any]] = mapped_column(JSONB, nullable=False)
    principal: Mapped[str] = mapped_column(String, nullable=False)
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


class CrossDomainIncident(Base):
    """One account session. Probe rows are steps only when that session is explicit."""

    __tablename__ = "cross_domain_incident"
    __table_args__ = (
        Index("ix_ops_cross_domain_incident", "source_tenant_id", "updated_at"),
        UniqueConstraint("identity_key", name="uq_cross_domain_incident_identity"),
        Index("ix_cross_incident_account", "source_tenant_id", "account_id"),
    )

    # 仅继承分派和时限，复核结论仍须与判定版本对应。
    work_owner: Mapped[str | None] = mapped_column(String)
    work_due_at: Mapped[datetime | None] = mapped_column(_TS)
    work_floor: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    context_version: Mapped[int] = mapped_column(BigInteger, server_default=text("1"))
    context_hash: Mapped[str] = mapped_column(String, server_default=text("''"))
    publication_version: Mapped[int] = mapped_column(
        BigInteger, server_default=text("1"), nullable=False
    )
    incident_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_tenant_id: Mapped[str] = mapped_column(String, nullable=False)
    account_id: Mapped[str] = mapped_column(String, nullable=False)
    session_id: Mapped[str] = mapped_column(String, nullable=False)
    identity_key: Mapped[str] = mapped_column(String, nullable=False)
    # 案件生成时冻结的身份分区，仅含可展示的指纹和会话实例，不含原始凭据。
    identity_scope: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    risk_level: Mapped[str] = mapped_column(String, default="low", nullable=False)
    risk_reasons: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    baseline_state: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    title: Mapped[str] = mapped_column(String, nullable=False)
    timeline: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    weak_context: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    sequence_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    sequence_hashes: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    observation_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    source_object_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    candidate_ids: Mapped[list[Any]] = mapped_column(JSONB, default=list, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class DataQualityError(Base):
    """Ingestion/normalization quality issues; event_id nullable (pre-event errors)."""

    __tablename__ = "data_quality_error"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[str | None] = mapped_column(String, nullable=True, index=True)
    stage: Mapped[str] = mapped_column(String, nullable=False)
    error_category: Mapped[str] = mapped_column(String, nullable=False)
    field_name: Mapped[str | None] = mapped_column(String, nullable=True)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONB, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class EventContextJournal(Base):
    """Append-only versioned journal of EventContext field values."""

    __tablename__ = "event_context_journal"
    __table_args__ = (
        UniqueConstraint(
            "event_id", "field_name", "version", name="uq_event_context_journal_field_version"
        ),
    )

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    field_name: Mapped[str] = mapped_column(String, nullable=False)
    value: Mapped[dict[str, Any] | None] = mapped_column(JSONB, nullable=True)
    version: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class EventContextFieldVersion(Base):
    """Sole allocation source for context field versions; PK (event_id, field_name)."""

    __tablename__ = "event_context_field_version"

    event_id: Mapped[str] = mapped_column(String, primary_key=True)
    field_name: Mapped[str] = mapped_column(String, primary_key=True)
    current_version: Mapped[int] = mapped_column(Integer, default=0, nullable=False)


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
from app.db.orm.approval import ApprovalRecordORM  # noqa: E402,F401
from app.db.orm.detection_context_snapshot import DetectionContextSnapshotORM  # noqa: E402,F401
from app.db.orm.detection_governance import DetectionGovernanceDecisionORM  # noqa: E402,F401
from app.db.orm.memory_review import MemoryReviewORM  # noqa: E402,F401
from app.db.orm.profile import EntityProfileORM  # noqa: E402,F401
from app.db.orm.shadow_run import (  # noqa: E402,F401
    ShadowDecisionRecordORM,
    ShadowQueryArtifactORM,
    ShadowRunORM,
)

# Explicit exports for ORM classes re-imported from app.db.orm.* (mypy attr-defined).
__all__ = [
    "AgentArtifactORM",
    "AgentTaskAttemptORM",
    "AgentTaskORM",
    "ApprovalRecordORM",
    "DetectionContextSnapshotORM",
    "DetectionGovernanceDecisionORM",
    "EntityProfileORM",
    "MemoryReviewORM",
    "ShadowDecisionRecordORM",
    "ShadowQueryArtifactORM",
    "ShadowRunORM",
]


class IncidentObligation(Base):
    """一条冻结命令只履行一次。并案沿用同一条义务，日志保留每次变更依据。"""

    __tablename__ = "incident_obligation"
    __table_args__ = (
        Index("ix_obligation_event", "source_tenant_id", "event_id", "pending"),
        Index("ix_obligation_cases", "incident_ids", postgresql_using="gin"),
    )
    source_tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    command_id: Mapped[str] = mapped_column(String, primary_key=True)
    event_id: Mapped[str] = mapped_column(String)
    incident_ids: Mapped[list[str]] = mapped_column(ARRAY(String))
    binding: Mapped[dict[str, Any]] = mapped_column(JSONB)
    actor: Mapped[str] = mapped_column(String)
    pending: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))


class IncidentWorkLog(Base):
    """每个证据版本独立的人工调查记录。旧结论不能关闭新版本。"""

    __tablename__ = "incident_work_log"
    __table_args__ = (
        Index(
            "ix_work_other_responses",
            "details",
            postgresql_using="gin",
            postgresql_ops={"details": "jsonb_path_ops"},
            postgresql_where=text("state='resolved'"),
        ),
        Index(
            "ix_work_response_command",
            "source_tenant_id",
            text("(details #>> '{response,command_id}')"),
            postgresql_where=text("state='resolved'"),
        ),
    )
    source_tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    incident_id: Mapped[str] = mapped_column(String, primary_key=True)
    publication_version: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    revision: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str] = mapped_column(String, nullable=False)
    owner: Mapped[str | None] = mapped_column(String)
    operation: Mapped[str] = mapped_column(String, nullable=False)
    state: Mapped[str] = mapped_column(String, nullable=False)
    reason: Mapped[str] = mapped_column(String(500), nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class IncidentBackground(Base):
    __tablename__ = "incident_background"

    incident_id: Mapped[str] = mapped_column(
        ForeignKey("cross_domain_incident.incident_id", ondelete="CASCADE"), primary_key=True
    )
    observation_id: Mapped[str] = mapped_column(
        ForeignKey("behavior_observation.observation_id", ondelete="CASCADE"), primary_key=True
    )


class QueueSnapshot(Base):
    __tablename__ = "queue_snapshot"

    token: Mapped[str] = mapped_column(String, primary_key=True)
    actor: Mapped[str] = mapped_column(String, index=True)
    scope: Mapped[str] = mapped_column(String)
    expires_at: Mapped[datetime] = mapped_column(_TS, index=True)
    ordered_ids: Mapped[list[str]] = mapped_column(ARRAY(String))
    family_counts: Mapped[list[int]] = mapped_column(ARRAY(Integer))
    signature: Mapped[str] = mapped_column(String)


class ProbeTelemetryBucket(Base):
    """普通遥测按 10 分钟分桶增量预聚合，保留设备、时钟段、规则修订和缺口原因维度。"""

    __tablename__ = "probe_telemetry_bucket"
    __table_args__ = (
        Index(
            "ix_probe_telemetry_bucket_order",
            "tenant_id",
            "severity_slice",
            text("last_seen DESC"),
            "group_digest",
            postgresql_include=[
                "device_id",
                "severity",
                "single_severity",
                "event_type",
                "bucket",
                "min_source_seen",
                "max_source_last",
                "has_window_rows",
            ],
        ),
        Index(
            "ix_probe_telemetry_bucket_device_order",
            "tenant_id",
            "device_id",
            "severity_slice",
            text("last_seen DESC"),
            "group_digest",
            postgresql_include=[
                "severity",
                "single_severity",
                "event_type",
                "bucket",
                "min_source_seen",
                "max_source_last",
                "has_window_rows",
            ],
        ),
        Index(
            "ix_probe_telemetry_bucket_scope_bucket",
            "tenant_id",
            "device_id",
            "bucket",
        ),
        Index(
            "ix_probe_telemetry_bucket_windowed",
            "tenant_id",
            "device_id",
            "max_source_last",
            "min_source_seen",
            postgresql_where=text("has_window_rows IS TRUE"),
        ),
    )

    tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    device_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_product: Mapped[str] = mapped_column(String, primary_key=True)
    bucket: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    group_digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    severity_slice: Mapped[str] = mapped_column(String(16), primary_key=True)
    event_type: Mapped[str] = mapped_column(String, nullable=False)
    event_name: Mapped[str] = mapped_column(String, nullable=False)
    chain_rule: Mapped[str | None] = mapped_column(String, nullable=True)
    ioc_rule: Mapped[str | None] = mapped_column(String, nullable=True)
    bundle: Mapped[str | None] = mapped_column(String, nullable=True)
    process: Mapped[str | None] = mapped_column(String, nullable=True)
    pid: Mapped[str | None] = mapped_column(String, nullable=True)
    uid: Mapped[str | None] = mapped_column(String, nullable=True)
    probe_key: Mapped[str | None] = mapped_column(String, nullable=True)
    clock_segment: Mapped[str] = mapped_column(
        String, nullable=False, default="", server_default=text("''")
    )
    rule_revision: Mapped[str] = mapped_column(
        String, nullable=False, default="", server_default=text("''")
    )
    gap_reason: Mapped[str] = mapped_column(
        String, nullable=False, default="", server_default=text("''")
    )
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    single_severity: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    event_count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    occurrence_count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    first_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    last_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    min_source_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    max_source_last: Mapped[datetime] = mapped_column(_TS, nullable=False)
    has_window_rows: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ProbeTelemetryBucketStat(Base):
    """按 10 分钟桶与筛选维度的精确分组计数摘要，与 probe_telemetry_bucket 同事务原子更新。"""

    __tablename__ = "probe_telemetry_bucket_stat"
    __table_args__ = (
        Index(
            "ix_probe_telemetry_bucket_stat_lookup",
            "tenant_id",
            "device_id",
            "severity_slice",
            "bucket",
        ),
    )

    tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    device_id: Mapped[str] = mapped_column(String, primary_key=True)
    bucket: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    source_product: Mapped[str] = mapped_column(String, primary_key=True)
    event_type: Mapped[str] = mapped_column(String, primary_key=True)
    severity_slice: Mapped[str] = mapped_column(String(16), primary_key=True)
    severity: Mapped[str] = mapped_column(String(16), primary_key=True)
    single_severity: Mapped[bool] = mapped_column(Boolean, primary_key=True)
    group_count: Mapped[int] = mapped_column(BigInteger, nullable=False)
    min_source_seen: Mapped[datetime] = mapped_column(_TS, nullable=False)
    max_source_last: Mapped[datetime] = mapped_column(_TS, nullable=False)


class ProbeTelemetryDirty(Base):
    """MVCC 安全的遥测脏桶记录，由数据库语句级触发器写入、后台任务原子认领。"""

    __tablename__ = "probe_telemetry_dirty"
    __table_args__ = (
        Index("ix_probe_telemetry_dirty_at", "dirty_at", "tenant_id", "device_id", "bucket"),
    )

    tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    device_id: Mapped[str] = mapped_column(String, primary_key=True)
    bucket: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    dirty_seq: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=1, server_default=text("1")
    )
    dirty_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


class ProbeTelemetryBackfill(Base):
    """历史来源看板列补齐的可恢复后台游标。"""

    __tablename__ = "probe_telemetry_backfill"

    task_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    cursor_created_at: Mapped[datetime | None] = mapped_column(_TS, nullable=True)
    cursor_record_id: Mapped[str | None] = mapped_column(String, nullable=True)
    processed_count: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    state: Mapped[str] = mapped_column(
        String(32), nullable=False, default="pending", server_default=text("'pending'")
    )
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ProbeInvestigationGroupState(Base):
    """按租户与设备跟踪调查分组脏水位，避免无关遥测触发全量重算。"""

    __tablename__ = "probe_investigation_group_state"
    __table_args__ = (
        Index(
            "ix_probe_investigation_group_state_dirty",
            "source_tenant_id",
            "device_id",
            postgresql_where=text("dirty_seq > synced_seq"),
        ),
    )

    source_tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    device_id: Mapped[str] = mapped_column(String, primary_key=True)
    dirty_seq: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    synced_seq: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    updated_at: Mapped[datetime] = mapped_column(
        _TS, server_default=func.now(), onupdate=func.now(), nullable=False
    )


class ProbeInvestigationGroupRef(Base):
    """调查分组关注的主来源与代表来源编号集合。"""

    __tablename__ = "probe_investigation_group_ref"

    source_tenant_id: Mapped[str] = mapped_column(String, primary_key=True)
    device_id: Mapped[str] = mapped_column(String, primary_key=True)
    source_object_id: Mapped[str] = mapped_column(String, primary_key=True)


def _install_telemetry_triggers(_target: Any, connection: Any, **kw: Any) -> None:
    """仅当相关表均被创建时挂载脏桶触发器，兼容按表子集建表的隔离单测。"""
    if connection.dialect.name != "postgresql":
        return
    tables = kw.get("tables")
    required = {
        SourceObject.__table__,
        SourceEventLink.__table__,
        ProbeTelemetryDirty.__table__,
    }
    if tables is not None and not required.issubset(set(tables)):
        return
    for stmt in (*TELEMETRY_TRIGGER_FUNCTIONS, *TELEMETRY_TRIGGERS):
        connection.execute(text(stmt))


def _install_investigation_group_triggers(_target: Any, connection: Any, **kw: Any) -> None:
    """仅当相关表均被创建时挂载调查分组脏水位触发器，兼容按表子集建表的隔离单测。"""
    if connection.dialect.name != "postgresql":
        return
    tables = kw.get("tables")
    required = {
        SecurityEvent.__table__,
        SourceObject.__table__,
        ProbeInvestigationGroupState.__table__,
        ProbeInvestigationGroupRef.__table__,
    }
    if tables is not None and not required.issubset(set(tables)):
        return
    from app.db.investigation_group_schema import (
        INVESTIGATION_GROUP_TRIGGER_FUNCTIONS,
        INVESTIGATION_GROUP_TRIGGERS,
    )

    for stmt in (*INVESTIGATION_GROUP_TRIGGER_FUNCTIONS, *INVESTIGATION_GROUP_TRIGGERS):
        connection.execute(text(stmt))


event.listen(Base.metadata, "after_create", _install_telemetry_triggers)
event.listen(Base.metadata, "after_create", _install_investigation_group_triggers)


def _auto_stamp_source_board_insert(_mapper: Any, _connection: Any, target: SourceObject) -> None:
    """所有 ORM 新建写入自动补齐 board_* 索引列，读请求绝不写库。"""
    from app.services.telemetry_board import stamp_source_board

    stamp_source_board(target)


def _auto_stamp_source_board_update(_mapper: Any, _connection: Any, target: SourceObject) -> None:
    """仅当来源语义列变化或缺失 board_* 列时重算，避免无关写回字段触发脏桶。"""
    from sqlalchemy import inspect as sa_inspect

    from app.services.telemetry_board import stamp_source_board

    if target.board_seen_at is None or target.board_clock_segment is None:
        stamp_source_board(target)
        return
    state = sa_inspect(target)
    watched = (
        "normalized",
        "raw_payload",
        "source_updated_at",
        "ingested_at",
        "current_state_version",
        "source_product",
        "source_object_id",
    )
    if any(state.attrs[name].history.has_changes() for name in watched):
        stamp_source_board(target)


event.listen(SourceObject, "before_insert", _auto_stamp_source_board_insert)
event.listen(SourceObject, "before_update", _auto_stamp_source_board_update)
