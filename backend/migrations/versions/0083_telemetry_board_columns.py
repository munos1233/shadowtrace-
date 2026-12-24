"""固化遥测看板的时间、权重、桶和主体键。"""

import sqlalchemy as sa
from alembic import op

revision = "0083_telemetry_board_columns"
down_revision = "0082_telemetry_board_index"
branch_labels = None
depends_on = None

COLUMNS = (
    ("board_seen_at", sa.DateTime(timezone=True)),
    ("board_last_at", sa.DateTime(timezone=True)),
    ("board_weight", sa.Integer()),
    ("board_bucket", sa.BigInteger()),
    ("board_event_name", sa.String()),
    ("board_event_type", sa.String()),
    ("board_severity", sa.String()),
    ("board_bundle", sa.String()),
    ("board_process", sa.String()),
    ("board_pid", sa.String()),
    ("board_uid", sa.String()),
    ("board_probe_key", sa.String()),
    ("board_chain_rule", sa.String()),
    ("board_ioc_rule", sa.String()),
    ("board_title", sa.String()),
    ("board_parameter_key", sa.String()),
    ("board_window_valid", sa.Boolean()),
)


def upgrade() -> None:
    for name, kind in COLUMNS:
        op.add_column("source_object", sa.Column(name, kind, nullable=True))
    op.create_index(
        "ix_probe_telemetry_board_time",
        "source_object",
        ["source_tenant_id", "connector_id", "board_last_at", "board_seen_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_probe_telemetry_board_time", table_name="source_object")
    for name, _kind in reversed(COLUMNS):
        op.drop_column("source_object", name)
