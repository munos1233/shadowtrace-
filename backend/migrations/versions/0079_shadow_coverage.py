"""影子规则的失败窗口和弱线索引用分开保存。"""

from alembic import op

revision = "0079_shadow_coverage"
down_revision = "0078_probe_file_activity"
branch_labels = None
depends_on = None


def upgrade():
    op.execute("""
        ALTER TABLE detection_rule_runtime_error
        ADD COLUMN shadow_cursor_id varchar,
        ADD COLUMN retry_at timestamptz, ADD COLUMN resolved_at timestamptz
    """)
    op.execute("""
        CREATE INDEX ix_shadow_gap_due ON detection_rule_runtime_error
        (source_tenant_id, shadow_cursor_id, package_id, retry_at) WHERE resolved_at IS NULL
    """)
    # 旧错误没有冻结输入，保留人工待核，禁止按同名规则的当前水位自动销账。
    op.execute("""
        UPDATE detection_rule_runtime_error SET shadow_cursor_id='legacy'
        WHERE detail->>'reason'='incomplete_window'
          AND error_category='observation_scan_limit'
    """)
    op.execute(
        "ALTER TABLE sequence_shadow_cursor ADD COLUMN last_success jsonb, "
        "ADD COLUMN weak_windows jsonb"
    )
    op.execute("""
        CREATE TABLE sequence_weak_member (
          cursor_id varchar NOT NULL, note_id varchar NOT NULL,
          observation_id varchar NOT NULL, observed_at timestamptz NOT NULL,
          user_key varchar, PRIMARY KEY(cursor_id, note_id, observation_id)
        )
    """)
    op.execute(
        "CREATE INDEX ix_weak_page ON sequence_weak_member (note_id, observed_at, observation_id)"
    )
    op.execute("CREATE INDEX ix_weak_changed ON sequence_weak_member (cursor_id, observation_id)")
    op.execute("""
        ALTER TABLE sequence_weak_context ADD COLUMN reference_count bigint NOT NULL DEFAULT 0,
        ADD COLUMN first_seen timestamptz, ADD COLUMN last_seen timestamptz
    """)
    # 旧表是每次追加的前缀副本。保留原始观察、候选和人工结论，重新派生弱摘要。
    op.execute("DELETE FROM sequence_weak_context")
    op.execute("""
        UPDATE sequence_shadow_cursor SET consumed_ingested_at=NULL, consumed_observation_id=NULL,
        event_watermark=NULL, late_watermark=NULL
    """)


def downgrade():
    op.execute("DROP TABLE sequence_weak_member")
    op.execute("""
        ALTER TABLE sequence_weak_context DROP COLUMN reference_count,
        DROP COLUMN first_seen, DROP COLUMN last_seen
    """)
    op.execute(
        "ALTER TABLE sequence_shadow_cursor DROP COLUMN last_success, DROP COLUMN weak_windows"
    )
    op.execute("DROP INDEX ix_shadow_gap_due")
    op.execute("""
        ALTER TABLE detection_rule_runtime_error DROP COLUMN shadow_cursor_id,
        DROP COLUMN retry_at, DROP COLUMN resolved_at
    """)
