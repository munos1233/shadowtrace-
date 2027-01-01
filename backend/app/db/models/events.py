"""Core security event, source ingestion, report, context, and telemetry ORM models."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    DDL,
    BigInteger,
    Boolean,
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
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.investigation_schema import EVIDENCE_CLOCK_0089, EVIDENCE_TRIGGER
from app.db.models.base import _TS, Base
from app.db.telemetry_schema import TELEMETRY_TRIGGER_FUNCTIONS, TELEMETRY_TRIGGERS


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
    published_source_version: Mapped[int | None] = mapped_column(Integer, nullable=True)
    evidence_digest: Mapped[str | None] = mapped_column(String(64), nullable=True)
    primary_conflict: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=text("false"), nullable=False
    )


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
        Index("ix_source_object_lookup", "source_product", "source_tenant_id", "source_object_id"),
        Index(
            "ix_supporting_parent",
            "source_product",
            "source_tenant_id",
            "parent_source_object_id",
            postgresql_where=text("parent_source_object_id IS NOT NULL"),
        ),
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
        Index(
            "uq_current_primary", "event_id", unique=True, postgresql_where=text("role='primary'")
        ),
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


class EventAuditLog(Base):
    __tablename__ = "event_audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    event_id: Mapped[str] = mapped_column(String, nullable=False, index=True)
    from_status: Mapped[str | None] = mapped_column(String, nullable=True)
    to_status: Mapped[str | None] = mapped_column(String, nullable=True)
    operator: Mapped[str | None] = mapped_column(String, nullable=True)
    reason: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(_TS, server_default=func.now(), nullable=False)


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


# 同时覆盖 ORM、批量更新和其他进程。普通状态、同步水位、同级评分不改变调查依据。
for _statement in (EVIDENCE_CLOCK_0089, EVIDENCE_TRIGGER):
    event.listen(
        SecurityEvent.__table__,
        "after_create",
        DDL(_statement).execute_if(dialect="postgresql"),  # type: ignore[no-untyped-call]
    )

event.listen(Base.metadata, "after_create", _install_telemetry_triggers)
event.listen(SourceObject, "before_insert", _auto_stamp_source_board_insert)
event.listen(SourceObject, "before_update", _auto_stamp_source_board_update)
