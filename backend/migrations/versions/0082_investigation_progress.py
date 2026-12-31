"""保留调查任务受理时的运行模式和组织。旧记录不能由当前配置倒推。"""

from alembic import op

revision = "0082_investigation_progress"
down_revision = "0081_auto_admission"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE investigation_intent
          ADD COLUMN task_mode varchar(16),
          ADD COLUMN requested_tenant_id varchar,
          ADD CONSTRAINT ck_investigation_task_mode
          CHECK (task_mode IS NULL OR task_mode IN ('background','celery'))
    """)


def downgrade() -> None:
    op.execute("LOCK TABLE investigation_intent IN ACCESS EXCLUSIVE MODE")
    op.execute("""
        DO $$ BEGIN
          IF EXISTS (SELECT FROM investigation_intent
                     WHERE task_mode IS NOT NULL OR requested_tenant_id IS NOT NULL) THEN
            RAISE EXCEPTION 'investigation_intent contains dispatch identity';
          END IF;
        END $$
    """)
    op.execute("""
        ALTER TABLE investigation_intent DROP CONSTRAINT ck_investigation_task_mode,
            DROP COLUMN task_mode, DROP COLUMN requested_tenant_id
    """)
