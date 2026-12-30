# ShadowTrace — OpenHarmony EDR Probe 安全运营中控（SOC）

ShadowTrace 是面向 OpenHarmony EDR 探针的安全审计、关联研判与受控处置中控平台。核心服务包含：

- **HTTP / Socket.IO API（`:8000`）**：FastAPI + PostgreSQL 16 (`pgvector`) + Redis + Celery 异步 worker。
- **内嵌单活探针网关（`:9527`）**：TCP TLS/mTLS + NDJSON + HMAC-SHA256 双向认证、幂等补传与 `UPLINK_ACK`、乱序观测游标、命令下发与回执共识校验。
- **前端运营控制台（`:3000`）**：React + Vite，覆盖设备健康与采集覆盖、原始来源与时间桶遥测、文件活动与终端行为链案件、只读研判与审批处置工作台。

> **单 Worker 约束**：当 `OHOS_PROBE_ENABLED=true` 时，内嵌 `:9527` 探针网关必须保持单活（`UVICORN_WORKERS=1`）。容器默认配置为 `--workers "${UVICORN_WORKERS:-1}"`，后端启动时若检测到 `UVICORN_WORKERS > 1`、`WEB_CONCURRENCY > 1` 或 CLI `--workers > 1` 将拒绝启动。

---

## 一、环境准备与依赖安装

需要 **Python 3.11**（由 `backend/.python-version` 与 `backend/uv.lock` 锁定）、`uv`、Node.js / `pnpm`（前端）以及 Docker 24+。

```bash
# 安装后端锁定依赖（含开发与测试工具）
cd backend && uv sync --frozen --extra dev

# （可选）前端依赖安装
cd ../frontend && pnpm install --frozen-lockfile
```

---

## 二、快速启动

### 1. Docker Compose 本地开发栈

```bash
# 拉起 PostgreSQL(pgvector) + Redis + backend(:8000/:9527) + frontend(:3000)
make up
# 如需启用 Celery investigation / ingestion worker：
# make up WORKER=1

# 健康检查
curl -fsS http://127.0.0.1:8000/api/v1/health

# 停止并清理
make down
# 连同数据卷一并清理
make down-v
```

> 默认 `infra/docker-compose.yml` 保持安全默认值 `OHOS_PROBE_TLS_MODE=tls`（需通过挂载提供 `OHOS_PROBE_TLS_CERT` 与 `OHOS_PROBE_TLS_KEY`）。本地无证书回环联调时，可显式设置 `OHOS_PROBE_TLS_MODE=loopback-plain`（仅允许绑定 `127.0.0.1`，非回环地址与生产环境均 fail-closed 拒绝）。

### 2. openEuler 24.03 LTS 兼容构建与 SELinux 覆盖

```bash
# 使用独立的 backend/Dockerfile.openeuler 构建，并为只读卷挂载补充 :ro,Z SELinux 标签
docker compose \
  -f infra/docker-compose.yml \
  -f infra/docker-compose.openeuler.override.yml \
  up -d --build
```

多容器共享只读文件（如生产环境多服务共享的 `SOC_ACCESS_POLICY`）请参考 [infra/docker-compose.openeuler.override.yml](infra/docker-compose.openeuler.override.yml) 中关于 `:ro,Z` 与 `:ro,z` 的说明。生产部署与发行验收请见 [infra/production.md](infra/production.md)。

---

## 三、本地模拟 OHOS 探针全链路联调

仓库提供 [scripts/seed_probe_demo.py](scripts/seed_probe_demo.py) 与 `make demo-probe-loop`，通过真实 TCP/TLS NDJSON 协议模拟 OHOS 探针上报 `HEARTBEAT`、`FILE_CLOSE_WRITE → PROC_EXEC → TCP_CONNECTION` 行为链以及高危 `DSOFTBUS_AUTH_FAIL` 告警，验证 **探针建连/上报 → `UPLINK_ACK(committed)` → `BehaviorObservation` 入库 → `CorrelationWorker` 关联成案 → 控制台 REST API 可见**。

### 预览生成的校准 NDJSON 帧（无需启动服务）

```bash
cd backend && uv run --frozen python ../scripts/seed_probe_demo.py --dump-frames
```

### 本地回环启动后端并执行 `make demo-probe-loop`

```bash
# 1. 确保 PostgreSQL(pgvector) 与 Redis 运行后应用迁移
cd backend
DATABASE_URL=postgresql+asyncpg://shadowtrace:shadowtrace@127.0.0.1:5432/shadowtrace \
  uv run --frozen python -m alembic upgrade head

# 2. 启动单 worker 后端（回环开发模式）
DATABASE_URL=postgresql+asyncpg://shadowtrace:shadowtrace@127.0.0.1:5432/shadowtrace \
REDIS_URL=redis://127.0.0.1:6379/0 \
OHOS_PROBE_ENABLED=true \
OHOS_PROBE_BIND_HOST=127.0.0.1 \
OHOS_PROBE_BIND_PORT=9527 \
OHOS_PROBE_TLS_MODE=loopback-plain \
DEV_AUTH_TOKENS='{"bootstrap-token":{"subject":"bootstrap","roles":["analyst","admin","approver","disposition_operator"],"tenant_id":"ohos"}}' \
UVICORN_WORKERS=1 \
  uv run --frozen python -m uvicorn app.main:socket_app --host 127.0.0.1 --port 8000 --workers 1

# 3. 另开终端执行全链路联调
make demo-probe-loop
```

启用 TLS + HMAC 凭据联调示例：

```bash
OHOS_PROBE_TLS_MODE=tls \
DEMO_CA_CERT=/path/to/root.pem \
DEMO_PROBE_TOKEN="$OHOS_PROBE_TOKEN" \
DEMO_DEVICE_SECRET="$DEMO_DEVICE_SECRET" \
  make demo-probe-loop
```

---

## 四、测试、静态检查与迁移门禁

```bash
# 1. 静态检查（Ruff + Mypy）
cd backend && uv run --frozen ruff check app tests ../scripts/seed_probe_demo.py
cd backend && uv run --frozen mypy app

# 2. 核心单元测试（探针协议/TLS、单 worker 启动防御、联调脚本帧构造与入库）
make test
cd backend && uv run --frozen pytest tests/unit/test_ohos_probe_adapter.py tests/unit/test_ohos_probe_tls.py tests/unit/test_receipt_consensus.py -v

# 3. 迁移与发行基线门禁
cd backend && uv run --frozen python ../scripts/check_migration_revisions.py
cd backend && uv run --frozen python -m app.db.release_migration --check
python3 scripts/release_baseline.py --candidate

# 4. 构建上下文检查
python3 scripts/check_docker_build_context.py --validate-dockerignore
python3 scripts/check_docker_build_context.py --context backend-root --seed-dirty

# 5. 前端测试与构建
cd frontend && pnpm test && pnpm build
```

---

## 五、目录结构

| 目录 | 说明 |
| --- | --- |
| `backend/app/` | FastAPI 后端、OHOS 探针网关（`adapters/ohos_probe/`）、摄入投影（`ingestion/`）、关联/研判/处置服务（`services/`）、多 Agent 编排（`agents/`、`orchestration/`）、数据库模型（`db/`） |
| `backend/migrations/` | Alembic 迁移脚本与审核头 `release-head` |
| `backend/Dockerfile` | Debian slim 生产镜像（默认 `UVICORN_WORKERS=1`） |
| `backend/Dockerfile.openeuler` | openEuler 24.03 LTS 兼容镜像 |
| `backend/tests/unit/` | 后端单元与回归测试集 |
| `frontend/` | React + TypeScript 运营控制台 |
| `infra/` | Docker Compose 开发/生产/openEuler 覆写配置、Nginx 模板与发行基线锁 |
| `scripts/` | 本地探针联调脚本（`seed_probe_demo.py`）、迁移与发行检查脚本 |
| `contracts/` | OpenAPI、JSON Schema 与 Socket.IO 事件契约 |
| `data/` | 知识库、治理策略与变更窗口静态基线 |
