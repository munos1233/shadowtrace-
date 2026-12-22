"""持久化增量关联进度，按进程、设备和账号检索关联输入。"""

import sqlalchemy as sa
from alembic import op

revision = "0053_correlation_queue"
down_revision = "0052_incident_review_version"
branch_labels = None
depends_on = None

_INDEXES = {
    "ix_observation_superseded": (
        "(supersedes_observation_id) WHERE supersedes_observation_id IS NOT NULL"
    ),
    "ix_observation_process": (
        "(source_tenant_id, connector_id, "
        "(coalesce(normalized_attributes->>'pid', normalized_attributes#>>'{attributes,pid}')), "
        "(coalesce(normalized_attributes->>'process_start_ticks', "
        "normalized_attributes#>>'{attributes,process_start_ticks}')), "
        "(coalesce(nullif(normalized_attributes->>'boot_id',''), "
        "normalized_attributes#>>'{attributes,boot_id}')))"
    ),
    "ix_observation_audit": (
        "(source_tenant_id, source_product, (normalized_attributes->>'account_id'))"
    ),
    "ix_observation_binding": (
        "(source_tenant_id, (normalized_attributes->>'trusted_device_fingerprint')) "
        "WHERE normalized_attributes->>'trusted_device_fingerprint' IS NOT NULL"
    ),
    "ix_observation_session": (
        "(source_tenant_id, (normalized_attributes->>'session_id')) "
        "WHERE normalized_attributes->>'session_id' IS NOT NULL"
    ),
    "ix_observation_cursor": "(source_tenant_id, detection_scope_id, ingested_at, observation_id)",
}


def upgrade() -> None:
    op.create_table(
        "correlation_entry",
        sa.Column(
            "observation_id",
            sa.String,
            sa.ForeignKey("behavior_observation.observation_id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("source_tenant_id", sa.String, nullable=False),
        sa.Column("device_key", sa.String(64)),
        sa.Column("ready_at", sa.DateTime(timezone=True)),
        sa.Column("attempts", sa.Integer, nullable=False, server_default=sa.text("0")),
    )
    # 旧事实仅补检索键，不把已处理过的历史重新标为新告警。
    op.execute("""
        INSERT INTO correlation_entry(observation_id, source_tenant_id, device_key)
        SELECT observation_id, source_tenant_id, encode(sha256(convert_to(device, 'UTF8')), 'hex')
        FROM (
            SELECT observation_id, source_tenant_id,
                btrim(coalesce(nullif(normalized_attributes->>'device_id',''),
                               normalized_attributes->>'hostname')) AS device
            FROM behavior_observation WHERE source_product IN ('ohos_edr_probe','ohos_probe')
        ) AS history WHERE device <> ''
    """)
    op.create_index(
        "ix_correlation_ready",
        "correlation_entry",
        ["ready_at", "observation_id"],
        postgresql_where=sa.text("ready_at IS NOT NULL"),
    )
    op.create_index(
        "ix_correlation_device",
        "correlation_entry",
        ["source_tenant_id", "device_key"],
        postgresql_where=sa.text("device_key IS NOT NULL"),
    )
    for name, expression in _INDEXES.items():
        op.execute(f"CREATE INDEX {name} ON behavior_observation {expression}")
    op.execute(
        "CREATE INDEX ix_candidate_observations ON candidate_detection "
        "USING gin ((provenance->'observation_ids'))"
    )
    op.execute(
        "CREATE INDEX ix_candidate_ordered ON candidate_detection "
        "USING gin ((provenance->'ordered_observation_ids'))"
    )
    op.execute("""CREATE INDEX ix_event_correlation ON security_event
               ((creation_source_ref->>'source_tenant_id'),
                (creation_source_ref->>'source_object_id'))""")


def downgrade() -> None:
    op.drop_index("ix_candidate_ordered", table_name="candidate_detection")
    op.drop_index("ix_candidate_observations", table_name="candidate_detection")
    op.drop_index("ix_event_correlation", table_name="security_event")
    for name in _INDEXES:
        op.drop_index(name, table_name="behavior_observation")
    op.drop_table("correlation_entry")
