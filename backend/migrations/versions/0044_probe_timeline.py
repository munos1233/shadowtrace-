"""Add bounded probe timeline lookups over existing immutable source payloads."""

from alembic import op
from sqlalchemy import text

revision = "0044_probe_timeline"
down_revision = "0043_probe_dispatch_outbox"
branch_labels = None
depends_on = None

_SCOPE = "source_tenant_id, connector_id, (left(coalesce(raw_payload->>'bootId', ''), 37))"
_TIME = "source_updated_at DESC, source_record_id DESC"
_SUBJECT = (
    "(left(raw_payload#>>'{subject,pid}', 11)), (left(raw_payload#>>'{subject,startTicks}', 20))"
)
_INDEXES = {
    "ix_probe_timeline_boot": f"{_SCOPE}, {_TIME}",
    "ix_probe_timeline_process": f"{_SCOPE}, {_SUBJECT}, {_TIME}",
    "ix_probe_timeline_exec": (
        f"{_SCOPE}, {_SUBJECT}, (left(raw_payload->>'processObserverId', 32)), "
        f"(left(raw_payload#>>'{{subject,execGen}}', 20)), {_TIME}"
    ),
    "ix_probe_timeline_parent": (
        f"{_SCOPE}, (left(raw_payload#>>'{{subject,ppid}}', 11)), "
        f"(left(raw_payload#>>'{{subject,parentStartTicks}}', 20)), {_TIME}"
    ),
}


def upgrade() -> None:
    # 在线建索引，历史来源记录直接进入索引，无需回填或重写原始事件。
    context = op.get_context()
    with context.autocommit_block():
        for name, keys in _INDEXES.items():
            if not context.as_sql:
                invalid = op.get_bind().scalar(
                    text(
                        "SELECT NOT i.indisvalid FROM pg_index i "
                        "JOIN pg_class c ON c.oid = i.indexrelid "
                        "WHERE i.indrelid = 'source_object'::regclass AND c.relname = :name"
                    ),
                    {"name": name},
                )
                if invalid:
                    # PostgreSQL 取消并发建索引后可能留下不可用索引。重试时重建该索引。
                    op.execute(f"DROP INDEX CONCURRENTLY {name}")
            op.execute(
                f"CREATE INDEX CONCURRENTLY IF NOT EXISTS {name} ON source_object ({keys}) "
                "WHERE source_kind = 'alert' AND source_product IN ('ohos_edr_probe', 'ohos_probe')"
            )


def downgrade() -> None:
    with op.get_context().autocommit_block():
        for name in reversed(_INDEXES):
            op.execute(f"DROP INDEX CONCURRENTLY IF EXISTS {name}")
