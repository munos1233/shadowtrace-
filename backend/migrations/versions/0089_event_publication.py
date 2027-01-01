"""主来源发布与审批证据时钟。旧多主保留关系，等待复核，不猜测胜者。"""

from alembic import op

from app.db.investigation_schema import EVIDENCE_CLOCK, EVIDENCE_CLOCK_0089

revision = "0089_event_publication"
down_revision = "0088_probe_autonomy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE security_event
        ADD COLUMN published_source_version integer,
        ADD COLUMN evidence_digest varchar(64),
        ADD COLUMN primary_conflict boolean NOT NULL DEFAULT false
    """)
    op.execute("""
        ALTER TABLE investigation_intent
        ADD COLUMN admission_version bigint,
        ADD COLUMN admission_fingerprint varchar(64)
    """)
    op.execute(EVIDENCE_CLOCK_0089)
    op.execute("""
        CREATE INDEX ix_source_object_lookup ON source_object
            (source_product, source_tenant_id, source_object_id)
    """)
    op.execute("""
        CREATE INDEX ix_supporting_parent ON source_object
            (source_product, source_tenant_id, parent_source_object_id)
            WHERE parent_source_object_id IS NOT NULL
    """)
    # 迁移只隔离歧义。原主链接的身份、时间和晋升状态保留，后续预检可逐一列出。
    op.execute("""
        UPDATE security_event e SET primary_conflict = true
        FROM (
          SELECT event_id FROM source_event_link WHERE role='primary'
          GROUP BY event_id HAVING count(*) > 1
        ) m WHERE e.event_id=m.event_id
    """)
    op.execute("""
        UPDATE source_event_link l SET role='conflicting_primary'
        FROM security_event e WHERE l.event_id=e.event_id AND e.primary_conflict
          AND l.role='primary'
    """)
    op.execute("""
        CREATE UNIQUE INDEX uq_current_primary ON source_event_link (event_id)
        WHERE role='primary'
    """)


def downgrade() -> None:
    # 只还原仍处于待复核状态的冲突关系，不逆转人工处理结果。
    op.drop_index("ix_source_object_lookup", table_name="source_object")
    op.drop_index("ix_supporting_parent", table_name="source_object")
    op.drop_index("uq_current_primary", table_name="source_event_link")
    op.execute("""
        UPDATE source_event_link l SET role='primary'
        FROM security_event e WHERE l.event_id=e.event_id AND e.primary_conflict
          AND l.role='conflicting_primary'
    """)
    op.execute(EVIDENCE_CLOCK)
    op.drop_column("investigation_intent", "admission_fingerprint")
    op.drop_column("investigation_intent", "admission_version")
    op.drop_column("security_event", "primary_conflict")
    op.drop_column("security_event", "evidence_digest")
    op.drop_column("security_event", "published_source_version")
