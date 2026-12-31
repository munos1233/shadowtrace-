"""Alembic async migration environment.

The database URL is taken from application settings so migrations and the app
always target the same database. Import the ORM models so ``Base.metadata`` is
fully populated for autogenerate.
"""

from __future__ import annotations

import asyncio
from logging.config import fileConfig

from alembic import context
from sqlalchemy import pool, text
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import async_engine_from_config

import app.db.models  # noqa: F401  (populate Base.metadata)
from app.core.config import get_settings
from app.db.base import Base

config = context.config

if config.config_file_name is not None:
    fileConfig(config.config_file_name)

config.set_main_option("sqlalchemy.url", get_settings().database_url.replace("%", "%%"))

target_metadata = Base.metadata


def run_migrations_offline() -> None:
    """Run migrations in 'offline' mode (emit SQL without a DBAPI connection)."""
    url = config.get_main_option("sqlalchemy.url")
    context.configure(
        url=url,
        target_metadata=target_metadata,
        literal_binds=True,
        dialect_opts={"paramstyle": "named"},
        compare_type=True,
    )
    with context.begin_transaction():
        context.run_migrations()


def do_run_migrations(connection: Connection) -> None:
    context.configure(
        connection=connection,
        target_metadata=target_metadata,
        compare_type=True,
    )
    target = config.attributes.get("release_target")
    with context.begin_transaction():
        if target:
            # 0044 含并发索引和自动提交段。使用会话锁跨越提交点，NullPool 关闭连接时释放。
            if not connection.scalar(text("SELECT pg_try_advisory_lock(3599, 69)")):
                raise RuntimeError("已有发行迁移正在执行")
            heads = context.get_context().get_current_heads()
            if len(heads) > 1:
                raise RuntimeError(f"数据库存在多个迁移头 {heads}")
        context.run_migrations()
        if target:
            from app.db.release_migration import verify_schema

            verify_schema(connection, context.get_context().get_current_heads(), target)
            config.attributes["release_verified"] = True


async def run_migrations_online() -> None:
    """Run migrations in 'online' mode using an async engine."""
    connectable = async_engine_from_config(
        config.get_section(config.config_ini_section, {}),
        prefix="sqlalchemy.",
        poolclass=pool.NullPool,
    )
    async with connectable.connect() as connection:
        await connection.run_sync(do_run_migrations)
    await connectable.dispose()


if context.is_offline_mode():
    run_migrations_offline()
else:
    asyncio.run(run_migrations_online())
