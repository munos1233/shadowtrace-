"""为编排与 Celery 集成测试提供显式隔离的服务连接。"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

import pytest_asyncio
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.redis_client import RedisClient
from tests.unit.core_db_fixtures import validate_test_database_url


def require_test_database() -> str:
    return validate_test_database_url(os.environ["DATABASE_URL"])


@pytest_asyncio.fixture
async def session_factory() -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(require_test_database(), poolclass=NullPool)
    try:
        yield async_sessionmaker(engine, expire_on_commit=False, autoflush=False)
    finally:
        await engine.dispose()


@pytest_asyncio.fixture
async def redis_client() -> AsyncIterator[RedisClient]:
    client = RedisClient(url=os.environ["REDIS_URL"])
    try:
        assert await client.ping()
        yield client
    finally:
        await client.aclose()
