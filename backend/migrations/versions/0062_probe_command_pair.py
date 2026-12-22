"""看板只扫描有完整执行代次的编码命令候选。"""

from alembic import op

revision = "0062_probe_command_pair"
down_revision = "0061_probe_collector_gaps"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE INDEX ix_probe_command_pair ON security_event
        ((coalesce(occurred_at,created_at)), event_id)
        WHERE raw_alert_snapshot#>>'{normalized,command_candidate}' IS NOT NULL
    """)


def downgrade():
    op.drop_index("ix_probe_command_pair", table_name="security_event")
