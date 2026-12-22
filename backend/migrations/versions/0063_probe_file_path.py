"""按设备、启动实例和路径检索文件对象链的替换反证。"""

from alembic import op

revision = "0063_probe_file_path"
down_revision = "0062_probe_command_pair"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        CREATE INDEX ix_probe_file_path ON behavior_observation
        (source_tenant_id, connector_id,
         (coalesce(nullif(normalized_attributes->>'boot_id',''),
                   normalized_attributes#>>'{attributes,boot_id}')),
         (left(coalesce(normalized_attributes->>'file_path',
                        normalized_attributes#>>'{attributes,file_path}'),512)), observed_at)
        WHERE left(coalesce(normalized_attributes->>'file_path',
                            normalized_attributes#>>'{attributes,file_path}'),512) IS NOT NULL
    """)


def downgrade():
    op.drop_index("ix_probe_file_path", table_name="behavior_observation")
