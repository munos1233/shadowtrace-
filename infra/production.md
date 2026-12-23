# ShadowTrace 中控生产部署

此配置运行单组织、单活探针网关。PostgreSQL 和 Redis 只接入数据网。业务 Web 入口绑定宿主机回环地址，由站点的 HTTPS 入口代理。RK3568 的 TLS 入口单独发布到受管网地址。

## 身份与设备配置

从 `.env.production.example` 建立站点配置文件。创建 `SOC_RUNTIME_ENV` 指定的运行时配置，按站点设置真实 `LLM_MODE`、`EMBEDDING_MODE` 及对应端点和凭据。保留框架生产模式校验。启用处置时在运行时设置 `ALLOW_XDR_WRITEBACK=true` 和 `BLOCK_LIVE_ACTION_EXECUTION=false`。默认配置停用自动研判和自动处置。发布变更时重启网关与任务进程，使所有进程加载同一份授权清单。

将 `SOC_AUTH_VERIFY_URL` 指向实际认证服务的 HTTPS 校验端点。`SOC_PUBLIC_ORIGIN` 使用浏览器实际访问的 HTTPS origin。校验服务应根据用户会话或 bearer token 返回 2xx，并在响应头返回可信的 `X-Auth-Subject`、`X-Auth-Roles` 和 `X-Auth-Tenant-Id`。未认证请求返回 401，已认证但未授权请求返回 403。站点 HTTPS 入口负责登录流程。生产 Nginx 从校验响应写入身份头，浏览器请求中的同名头不会进入应用。诊断接口 `/api/v1/ops/health` 需要管理员角色和全设备运维授权。

授权清单格式如下。设备凭据注册表使用同一批设备 ID，每台设备配置独立凭据。探针按 TLS 或 mTLS 模式安装站点 CA。挂载证书和清单前确认中控容器运行账户具备读取权限。

```json
{
  "tenant_id": "ohos",
  "devices": ["rk3568-a", "rk3568-b"],
  "subjects": {
    "analyst-a": {"read": ["rk3568-a"]},
    "approver-a": {"read": ["rk3568-a"], "respond": ["rk3568-a"], "evidence": ["rk3568-a"]},
    "ops-a": {"read": ["rk3568-a", "rk3568-b"], "ops": true}
  }
}
```

旧探针事件的来源组织是 `ohos`。沿用此组织 ID 可继续查看该组织的存量记录。采用新组织 ID 时，先在隔离环境核对旧记录归属，再迁移可信来源数据。此配置关闭跨设备全局搜索、聚合统计和广播。

## 锁定发行输入

每次发布先在 `soc/` 执行下面的检查。准备 Git、Python 3.11 的后端开发依赖、Node 和 Docker，本机需已有 `pgvector/pgvector:pg16`。测试用的 Python 默认在 `backend/.venv/bin/python`，也可设置 `SOC_TEST_PYTHON` 为绝对路径。双树联合验收先将环境变量 `SOC_PEER` 设为另一工作树的 `soc/` 绝对路径，镜像脚本会在冻结前和验收后比较文件内容、执行位及两边的发行锁。单树发行可不设。

```bash
set -e
python3 scripts/check_migration_revisions.py
python3 scripts/release_baseline.py
bash scripts/check_release_image.sh --build
SOC_IMAGE_TAG=$(python3 scripts/release_baseline.py)
export SOC_IMAGE_TAG
cd infra
```

只有出现 `SOC_IMAGE_PASS` 才使用本次构建。记录摘要和前后端镜像 ID。验收脚本对冻结目录执行契约检查，构建两张镜像，直接按镜像 ID 校验后端文件、迁移、跨组件回放和前端产物。重复验收已构建镜像时省略 `--build`。现场目录保留的 `local` 标签只用于兼容旧流程。发行时显式指定摘要标签，禁止重新构建或在验收后改标。迁移、网关、worker、beat 共用一张后端镜像。

摘要纳入源码、依赖锁、测试、契约、生产与审计配置模板、八份静态资源，覆盖 Git 未跟踪且未忽略的发行文件。现场配置、密钥、运行状态和评测产物另行管理。发布前检查新增文件均已纳入交付。预期的源码变更经审查后，用 `python3 scripts/release_baseline.py --candidate` 得到待审核值，更新 `infra/release-baseline.sha256` 并重新验收。不要用更新摘要处理未查明的差异。摘要表示输入版本，部署时还需核对实测镜像 ID。

## 迁移门禁

唯一审核目标保存在 [release-head](../backend/migrations/release-head)。新增迁移时先审查迁移和数据回填范围，再一并更新目标、读回检查及回归夹具，最后冻结摘要。禁止从当前库反写目标、绕过校验直接盖章，或以首个迁移头作为目标。

- 源码门禁按实际发行文件检查编号长度、重复编号、缺失祖先、环和唯一头。镜像门禁分别从冻结源码和后端镜像解析 Alembic 迁移图，要求唯一头与审核目标一致。
- 生产 Compose 的 `migrate` 运行 `python -m app.db.release_migration --upgrade`。只允许单个迁移者。完成时在提交前检查数据库版本、调查工作日志、身份和评分字段以及历史索引。失败时后端依赖条件不成立。0044 含自动提交的并发索引，整条历史迁移不可假设为单次原子操作。
- 在 `soc/infra` 可用下列命令离线读取已验收镜像的目标，不连接现场数据库。

```bash
docker run --pull=never --rm --network none --entrypoint python \
  "shadowtrace-core-backend:${SOC_IMAGE_TAG:?}" -B -m app.db.release_migration --check
```

## 启动已验收的版本

以下命令在 `soc/infra` 运行。

```bash
: "${SOC_IMAGE_TAG:?先完成发行校验并导出镜像标签}"
docker compose --env-file .env.production -f docker-compose.production.yml config --quiet
docker compose --env-file .env.production -f docker-compose.production.yml up -d --no-build --pull never
```

配置校验后应看到数据库迁移服务成功退出，后端就绪接口返回 `{"status":"ok"}`。在站点认证完成后核对至少两个只授权各自设备的操作者。在设备列表、事件列表、审批和证据下载上分别校验。切换证书或认证服务后再次重复上述验证。

## 备份恢复演练

从旧库升级到已审核的发行目标前，保存上一版前后端镜像 ID 和站点配置，冻结写入与处置，备份数据库和状态卷。先在副本升级，待关联队列排空后确认旧案可查修订，设备授权范围、证据和待处置数量符合预期。若需回退，停止新版本全部写入进程，使用同一时点的旧库、卷和旧镜像恢复。单独降级表结构不能反向合并已重算的案件。切换后新增的记录需要另行核对并按业务 ID 补传，禁止重放未知结果的处置。

0065 按当前探针案件引用的执行观察入队。0066 至 0069 按租户、账号和会话为历史审计安排重算，补齐设备身份范围、风险投影、人工工作日志和历史索引，并重置影子消费游标。迁移成功后仍需等待业务重算完成。迁移前停止旧版写入进程，迁移后只启动新版本的关联消费者。后端进程启动时会启动 `CorrelationWorker`。未重算的旧案暂不作为现行证据，历史研判按原案件版本保留。保持业务写入和处置冻结，在数据库副本上检查下列结果，再对正式升级核对相同指标。

```sql
SELECT version_num FROM alembic_version;
SELECT count(*) FILTER (WHERE ready_at IS NOT NULL) AS pending,
       count(*) FILTER (WHERE ready_at IS NOT NULL AND attempts > 0) AS retrying
FROM correlation_entry;
SELECT count(*) AS unchecked
FROM probe_incident
WHERE NOT (timeline @> '[{"relation_code":"execution","execution_status":"observed"}]'::jsonb);
```

版本查询必须只返回一行，且等于已验收镜像的 `--check` 输出。冻结写入且重算完成后，`pending`、`retrying`、`unchecked` 均为 0。队列有退避时不能把单次无就绪项视作完成。如果 `unchecked` 不归零，按租户、设备和观察 ID 核对原证据与投影失败记录。缺失观察需先从受信备份恢复，不能直接删案或补写可信标记。见[本批升级验收](../docs/SOC_P0_1_2_CHAIN_VERDICT_2026-12-20.md)。

应用数据的权威来源是 PostgreSQL。IOC 等网关本地状态还使用 `probe_state` 卷。将数据库转储、该卷和站点配置备份分别加密保管。证书私钥与设备凭据使用站点密钥管理流程。演练期间通过已建立的 HTTPS 运维通道访问；恢复目标使用独立实例，保持处置冻结。

```bash
umask 077
docker compose --env-file .env.production -f docker-compose.production.yml \
  exec -T postgres pg_dump -U soc -d soc -Fc > soc-backup.dump
pg_restore --exit-on-error --single-transaction --no-owner --no-privileges \
  --dbname="$SOC_RESTORE_TEST_URL" soc-backup.dump
```

对比恢复前后的迁移版本、设备观测、处置 outbox 与回执行数。至少抽查一条超过 64 项的完整清单、一条带证据 SHA-256 的回执和一条结果未知的命令。恢复后使用只读账号验证设备授权，并确认结果未知的处置没有再次发送。
