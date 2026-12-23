"""按原命令定位已办调查。数据纠正由独立预览、续跑流程执行。"""

from alembic import op

revision = "0074_receipt_consensus"
down_revision = "0073_soc_operations"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE INDEX ix_work_response_command ON incident_work_log
        (source_tenant_id, (details #>> '{response,command_id}')) WHERE state='resolved'
    """)


def downgrade():
    op.execute("DROP INDEX ix_work_response_command")
