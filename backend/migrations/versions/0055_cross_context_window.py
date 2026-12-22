"""在观察引用上索引跨域时间窗和会话，兼容升级前的案件。"""

from alembic import op

revision = "0055_cross_context_window"
down_revision = "0054_incident_publication"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE correlation_entry ADD COLUMN observed_at timestamptz")
    op.execute("ALTER TABLE correlation_entry ADD COLUMN session_key varchar(64)")
    op.execute("""
        UPDATE correlation_entry e SET observed_at=b.observed_at,
            session_key=CASE
                WHEN jsonb_typeof(b.normalized_attributes->'account_session_id')='string'
                THEN encode(sha256(convert_to(
                    nullif(b.normalized_attributes->>'account_session_id',''), 'UTF8')), 'hex') END
        FROM behavior_observation b
        WHERE e.observation_id=b.observation_id AND e.device_key IS NOT NULL
    """)
    op.execute("""
        CREATE INDEX ix_context_window ON correlation_entry
        (source_tenant_id, device_key, observed_at, observation_id) WHERE device_key IS NOT NULL
    """)
    op.execute("""
        CREATE INDEX ix_context_session ON correlation_entry
        (source_tenant_id, device_key, session_key, observed_at) WHERE session_key IS NOT NULL
    """)
    # 旧版预览可能包含窗外行。仅清空派生缓存，引用、主版本和已冻结的历史均保留。
    op.execute(
        "UPDATE cross_domain_incident SET weak_context='[]' WHERE weak_context <> '[]'::jsonb"
    )


def downgrade() -> None:
    op.drop_index("ix_context_session", table_name="correlation_entry")
    op.drop_index("ix_context_window", table_name="correlation_entry")
    op.drop_column("correlation_entry", "session_key")
    op.drop_column("correlation_entry", "observed_at")
