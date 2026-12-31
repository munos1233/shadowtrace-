# ---------------------------------------------------------------------------
# ShadowTrace backend — multi-stage production image (ISSUE-088, ISSUE-112)
#
# Build context: project root (scripts/, data/, contracts/ accessible).
#   docker build -f backend/Dockerfile .
#
# Runtime layout matches main (/app flat app tree + /contracts) so Socket.IO
# schema resolution and alembic entrypoint stay compatible with ISSUE-077.
# Nested /app/backend/ is also present for bootstrap CLI scripts.
# Dependencies are installed from the committed uv.lock (frozen sync).
# ---------------------------------------------------------------------------

ARG PYTHON_VERSION=3.11

FROM python:${PYTHON_VERSION}-slim AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv@sha256:63f073253f2826c7776cfd6072c08003422c4ada0ed87c7edc734ad2358f2c7f /uv /usr/local/bin/uv

ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    PATH="/app/.venv/bin:$PATH"

COPY backend/pyproject.toml backend/uv.lock ./
RUN uv sync --frozen --no-dev --no-install-project

COPY backend/app ./app
COPY backend/migrations ./migrations
COPY backend/alembic.ini ./alembic.ini
COPY backend/docker-entrypoint.sh /docker-entrypoint.sh
COPY contracts /contracts
# Nested tree for entrypoint `python -m scripts.load_playbook_release` (ISSUE-245).
# Do not COPY backend/tests or host .venv — .dockerignore + selective COPY (ISSUE-278).
COPY backend/scripts ./backend/scripts
COPY backend/.python-version ./backend/.python-version
COPY scripts/ ./scripts/
COPY data/ ./data/

RUN uv sync --frozen --no-dev \
    && chmod +x /docker-entrypoint.sh

# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------

FROM python:${PYTHON_VERSION}-slim

ARG PYTHON_VERSION

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=builder /app /app
COPY LICENSE NOTICE THIRD_PARTY_NOTICES.md /usr/share/doc/shadowtrace/
COPY LICENSES/MITRE-ATTACK.txt /usr/share/doc/shadowtrace/LICENSES/
# Entrypoint lives at the image root (ISSUE-088/ISSUE-077 contract). The builder
# stage chmod +x it; COPY --from preserves the executable bit. Without this the
# runtime stage only copies /app and `ENTRYPOINT ["/docker-entrypoint.sh"]`
# fails with "no such file or directory" (ISSUE-142 regression from ISSUE-112).
COPY --from=builder /docker-entrypoint.sh /docker-entrypoint.sh
# Canonical contracts tree for Socket.IO schema resolution (ISSUE-297).
# Builder copies repo-root contracts/; runtime must ship the same path layout
# expected by app.core.socketio_manager._SCHEMA_PATH (/contracts/...).
COPY --from=builder /contracts /contracts

ENV PATH="/app/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1

# 固定运行身份，便于对挂载的只读签发者目录授予最小读取权限。
# 程序和契约归 root。演示仅写数据目录，评测产物由运行方在镜像外保留。
RUN groupadd --gid 10001 shadowtrace \
    && useradd --uid 10001 --gid 10001 --no-create-home shadowtrace \
    && chown -R shadowtrace:shadowtrace /app/data
USER shadowtrace

EXPOSE 8000

ENTRYPOINT ["/docker-entrypoint.sh"]
CMD ["python", "-m", "uvicorn", "app.main:socket_app", "--host", "0.0.0.0", "--port", "8000", "--workers", "2", "--log-level", "info"]
