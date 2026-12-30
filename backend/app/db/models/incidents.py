"""Probe incidents, file activity, cross-domain, review, and investigation group ORM models."""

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
    UniqueConstraint,
    event,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.models.base import _TS, Base
from app.db.models.events import SecurityEvent, SourceObject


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


event.listen(Base.metadata, "after_create", _install_investigation_group_triggers)
