"""第四批：原始来源游标索引、遥测增量聚合表与调查队列复合索引。"""

import sqlalchemy as sa
from alembic import op

from app.db.telemetry_schema import (
    TELEMETRY_DROP_DDL,
    TELEMETRY_TRIGGER_FUNCTIONS,
    TELEMETRY_TRIGGERS,
)

revision = "0085_query_performance_batch4"
down_revision = "0084_investigation_closure"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("source_object", sa.Column("board_clock_segment", sa.String(), nullable=True))
    op.add_column("source_object", sa.Column("board_rule_revision", sa.String(), nullable=True))
    op.add_column("source_object", sa.Column("board_gap_reason", sa.String(), nullable=True))

    op.create_table(
        "probe_telemetry_bucket",
        sa.Column("tenant_id", sa.String(), primary_key=True),
        sa.Column("device_id", sa.String(), primary_key=True),
        sa.Column("source_product", sa.String(), primary_key=True),
        sa.Column("bucket", sa.BigInteger(), primary_key=True),
        sa.Column("group_digest", sa.String(64), primary_key=True),
        sa.Column("severity_slice", sa.String(16), primary_key=True),
        sa.Column("event_type", sa.String(), nullable=False),
        sa.Column("event_name", sa.String(), nullable=False),
        sa.Column("chain_rule", sa.String(), nullable=True),
        sa.Column("ioc_rule", sa.String(), nullable=True),
        sa.Column("bundle", sa.String(), nullable=True),
        sa.Column("process", sa.String(), nullable=True),
        sa.Column("pid", sa.String(), nullable=True),
        sa.Column("uid", sa.String(), nullable=True),
        sa.Column("probe_key", sa.String(), nullable=True),
        sa.Column("clock_segment", sa.String(), nullable=False, server_default=sa.text("''")),
        sa.Column("rule_revision", sa.String(), nullable=False, server_default=sa.text("''")),
        sa.Column("gap_reason", sa.String(), nullable=False, server_default=sa.text("''")),
        sa.Column("severity", sa.String(16), nullable=False),
        sa.Column("single_severity", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("event_count", sa.BigInteger(), nullable=False),
        sa.Column("occurrence_count", sa.BigInteger(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("min_source_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("max_source_last", sa.DateTime(timezone=True), nullable=False),
        sa.Column("has_window_rows", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_probe_telemetry_bucket_order",
        "probe_telemetry_bucket",
        ["tenant_id", "severity_slice", sa.text("last_seen DESC"), "group_digest"],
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
    )
    op.create_index(
        "ix_probe_telemetry_bucket_device_order",
        "probe_telemetry_bucket",
        ["tenant_id", "device_id", "severity_slice", sa.text("last_seen DESC"), "group_digest"],
        postgresql_include=[
            "severity",
            "single_severity",
            "event_type",
            "bucket",
            "min_source_seen",
            "max_source_last",
            "has_window_rows",
        ],
    )
    op.create_index(
        "ix_probe_telemetry_bucket_scope_bucket",
        "probe_telemetry_bucket",
        ["tenant_id", "device_id", "bucket"],
    )
    op.create_index(
        "ix_probe_telemetry_bucket_windowed",
        "probe_telemetry_bucket",
        ["tenant_id", "device_id", "max_source_last", "min_source_seen"],
        postgresql_where=sa.text("has_window_rows IS TRUE"),
    )

    op.create_table(
        "probe_telemetry_bucket_stat",
        sa.Column("tenant_id", sa.String(), primary_key=True),
        sa.Column("device_id", sa.String(), primary_key=True),
        sa.Column("bucket", sa.BigInteger(), primary_key=True),
        sa.Column("source_product", sa.String(), primary_key=True),
        sa.Column("event_type", sa.String(), primary_key=True),
        sa.Column("severity_slice", sa.String(16), primary_key=True),
        sa.Column("severity", sa.String(16), primary_key=True),
        sa.Column("single_severity", sa.Boolean(), primary_key=True),
        sa.Column("group_count", sa.BigInteger(), nullable=False),
        sa.Column("min_source_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("max_source_last", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_index(
        "ix_probe_telemetry_bucket_stat_lookup",
        "probe_telemetry_bucket_stat",
        ["tenant_id", "device_id", "severity_slice", "bucket"],
    )

    op.create_table(
        "probe_telemetry_dirty",
        sa.Column("tenant_id", sa.String(), primary_key=True),
        sa.Column("device_id", sa.String(), primary_key=True),
        sa.Column("bucket", sa.BigInteger(), primary_key=True),
        sa.Column("dirty_seq", sa.BigInteger(), nullable=False, server_default=sa.text("1")),
        sa.Column(
            "dirty_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_probe_telemetry_dirty_at",
        "probe_telemetry_dirty",
        ["dirty_at", "tenant_id", "device_id", "bucket"],
    )

    op.create_table(
        "probe_telemetry_backfill",
        sa.Column("task_key", sa.String(64), primary_key=True),
        sa.Column("cursor_created_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cursor_record_id", sa.String(), nullable=True),
        sa.Column("processed_count", sa.BigInteger(), nullable=False, server_default=sa.text("0")),
        sa.Column("state", sa.String(32), nullable=False, server_default=sa.text("'pending'")),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
    )

    op.create_index(
        "ix_source_object_probe_raw_device_order",
        "source_object",
        [
            "source_tenant_id",
            "connector_id",
            sa.text("board_last_at DESC"),
            "source_object_id",
            "source_record_id",
        ],
        postgresql_include=[
            "source_product",
            "board_seen_at",
            "board_severity",
            "board_event_type",
            "board_window_valid",
            "created_at",
        ],
        postgresql_where=sa.text(
            "source_product IN ('ohos_edr_probe', 'ohos_probe') AND board_seen_at IS NOT NULL"
        ),
    )
    op.create_index(
        "ix_source_object_probe_raw_tenant_order",
        "source_object",
        [
            "source_tenant_id",
            sa.text("board_last_at DESC"),
            "source_object_id",
            "source_record_id",
        ],
        postgresql_include=[
            "connector_id",
            "source_product",
            "board_seen_at",
            "board_severity",
            "board_event_type",
            "board_window_valid",
            "created_at",
        ],
        postgresql_where=sa.text(
            "source_product IN ('ohos_edr_probe', 'ohos_probe') AND board_seen_at IS NOT NULL"
        ),
    )
    op.create_index(
        "ix_source_object_probe_raw_count",
        "source_object",
        ["source_tenant_id", "connector_id", "created_at"],
        postgresql_where=sa.text(
            "source_product IN ('ohos_edr_probe', 'ohos_probe') AND board_seen_at IS NOT NULL"
        ),
    )
    op.create_index(
        "ix_source_object_probe_bucket",
        "source_object",
        [
            "source_tenant_id",
            "connector_id",
            "board_bucket",
            sa.text("board_last_at DESC"),
            "source_object_id",
        ],
        postgresql_where=sa.text("board_seen_at IS NOT NULL"),
    )
    op.create_index(
        "ix_source_object_board_unstamped",
        "source_object",
        ["created_at", "source_record_id"],
        postgresql_where=sa.text("board_seen_at IS NULL OR board_clock_segment IS NULL"),
    )

    op.create_index(
        "ix_behavior_observation_probe_source",
        "behavior_observation",
        [
            "source_tenant_id",
            "connector_id",
            "source_product",
            "source_kind",
            "source_object_id",
            "observation_id",
        ],
    )
    op.create_index(
        "ix_security_event_urgent_probe",
        "security_event",
        [
            sa.text("(creation_source_ref->>'source_tenant_id')"),
            sa.text("(creation_source_ref->>'connector_id')"),
            "event_id",
        ],
        postgresql_where=sa.text(
            "creation_source_ref->>'source_product' IN ('ohos_edr_probe', 'ohos_probe') "
            "AND severity IN ('critical', 'high') AND status <> 'closed' AND closed_at IS NULL"
        ),
    )
    op.create_index(
        "ix_probe_investigation_group_members",
        "probe_investigation_group",
        ["member_event_ids"],
        postgresql_using="gin",
        postgresql_where=sa.text("split IS FALSE"),
    )
    op.create_index(
        "ix_probe_pending_scope_created",
        "probe_pending_correlation",
        ["source_tenant_id", "device_id", sa.text("created_at DESC"), "batch_id"],
    )

    for statement in (*TELEMETRY_TRIGGER_FUNCTIONS, *TELEMETRY_TRIGGERS):
        op.execute(statement)


def downgrade() -> None:
    for statement in TELEMETRY_DROP_DDL:
        op.execute(statement)

    op.drop_index("ix_probe_pending_scope_created", table_name="probe_pending_correlation")
    op.drop_index(
        "ix_probe_investigation_group_members", table_name="probe_investigation_group"
    )
    op.drop_index("ix_security_event_urgent_probe", table_name="security_event")
    op.drop_index("ix_behavior_observation_probe_source", table_name="behavior_observation")

    op.drop_index("ix_source_object_board_unstamped", table_name="source_object")
    op.drop_index("ix_source_object_probe_bucket", table_name="source_object")
    op.drop_index("ix_source_object_probe_raw_count", table_name="source_object")
    op.drop_index("ix_source_object_probe_raw_tenant_order", table_name="source_object")
    op.drop_index("ix_source_object_probe_raw_device_order", table_name="source_object")

    op.drop_table("probe_telemetry_backfill")
    op.drop_index("ix_probe_telemetry_dirty_at", table_name="probe_telemetry_dirty")
    op.drop_table("probe_telemetry_dirty")
    op.drop_index(
        "ix_probe_telemetry_bucket_stat_lookup", table_name="probe_telemetry_bucket_stat"
    )
    op.drop_table("probe_telemetry_bucket_stat")
    op.drop_index(
        "ix_probe_telemetry_bucket_windowed", table_name="probe_telemetry_bucket"
    )
    op.drop_index(
        "ix_probe_telemetry_bucket_scope_bucket", table_name="probe_telemetry_bucket"
    )
    op.drop_index(
        "ix_probe_telemetry_bucket_device_order", table_name="probe_telemetry_bucket"
    )
    op.drop_index("ix_probe_telemetry_bucket_order", table_name="probe_telemetry_bucket")
    op.drop_table("probe_telemetry_bucket")

    op.drop_column("source_object", "board_gap_reason")
    op.drop_column("source_object", "board_rule_revision")
    op.drop_column("source_object", "board_clock_segment")
