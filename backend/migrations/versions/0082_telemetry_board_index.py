"""为遥测看板补上可按授权范围和时间检索的来源索引。"""

import sqlalchemy as sa
from alembic import op

revision = "0082_telemetry_board_index"
down_revision = "0081_readonly_review"
branch_labels = None
depends_on = None

INDEX_NAME = "ix_probe_telemetry_board"


def upgrade() -> None:
    op.create_index(
        INDEX_NAME,
        "source_object",
        [
            "source_tenant_id",
            "connector_id",
            "source_product",
            sa.text("(COALESCE(source_updated_at, ingested_at, created_at))"),
        ],
        postgresql_where=sa.text(
            "source_product IN ('ohos_edr_probe', 'ohos_probe')"
        ),
    )


def downgrade() -> None:
    op.drop_index(INDEX_NAME, table_name="source_object")
