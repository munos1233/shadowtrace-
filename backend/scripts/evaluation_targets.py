"""评测只接受显式的本机独立服务，参数错误时不回显连接串。"""

from __future__ import annotations

import argparse
from urllib.parse import urlsplit

from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def evaluation_database_url(value: str) -> str:
    try:
        url = make_url(value)
        if (
            url.drivername == "postgresql+asyncpg"
            and url.database in {"ci_test", "shadowtrace_ci"}
            and url.host in _LOOPBACK
            and url.port is not None
            and 0 < url.port < 65536
            and url.port != 5432
            and not url.query
        ):
            return value
    except (ArgumentError, ValueError):
        pass
    raise argparse.ArgumentTypeError("需要本机独立测试端口的 ci_test 或 shadowtrace_ci 数据库")


def evaluation_redis_url(value: str) -> str:
    try:
        url = urlsplit(value)
        if (
            url.scheme == "redis"
            and url.hostname in _LOOPBACK
            and url.port is not None
            and url.port != 6379
            and url.port > 0
            and url.path == "/0"
            and not url.query
            and not url.fragment
        ):
            return value
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("需要本机独立测试端口的 Redis")
