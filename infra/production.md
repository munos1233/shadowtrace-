# ShadowTrace SOC Core 生产部署

部署前请核对[值班名册、工作台和来源断点](../docs/SOC_CORE_B7_B8_B9.md)及[生产补证与业务授权](../docs/SOC_CORE_B4_B5.md)。前后端、worker、Beat 和适配包应同步升级。代理须透传 X-SOC-Scope，设备授权变更后需替换旧进程。

适用于一套独立的单站点 Core。入口是站点 HTTPS 网关，后接本机回环端口的前端 Nginx。浏览器走身份验证，业务审计单独验签。API、PostgreSQL 和 Redis 均不发布宿主端口。默认关闭外部处置、回写、模拟和演示凭据。开发演示用 `infra/docker-compose.yml`，请勿把它叠加进生产栈。

## 锁定输入并验收镜像

在受控构建机上使用 Python 3.11、锁定的后端开发依赖、Node、Docker Compose v2.24.4 以上和 OpenSSL。准备好 `pgvector/pgvector:pg16` 与 `redis:7`。从 Core 仓库根执行下列命令。

```bash
set -euo pipefail
PY=backend/.venv/bin/python
"$PY" -B scripts/release_baseline.py --verify-head
"$PY" -B scripts/check_migration_revisions.py
export SOC_IMAGE_TAG="$("$PY" -B scripts/release_baseline.py)"
bash scripts/check_release_image.sh --build
```

按[干净检出与交付清单](../docs/CORE_RELEASE.md)核对同一轮的 `SOC_RELEASE_RECORD` 和 `SOC_IMAGE_PASS`。单独出现元数据不能证明成功。归档本次验收日志、源码摘要、后端和前端镜像 ID、数据库与 Redis 镜像摘要，以及相同版本的 `infra/`。部署节点预先导入验收过的镜像并核对 ID。生产 Compose 按 `shadowtrace-core-backend` 和 `shadowtrace-core-frontend` 的同一摘要标签选取本地镜像，禁止现场重新构建。标签相同仍需比对验收报告中的镜像 ID。

单独复跑生产冒烟可用 `"$PY" -B scripts/check_core_production.py "$SOC_IMAGE_TAG"`。脚本创建独立随机项目、一次性卷、临时 TLS 身份校验器和签发者，全程不开放宿主端口。成功时输出 `SOC_PRODUCTION_OK` 并销毁该项目。此验证不接触站点身份提供方、外部模型和真实处置接口。

发行门禁还会执行 `"$PY" -B scripts/check_core_production.py --adapter "$SOC_IMAGE_TAG"`。它在另一个临时项目中离线安装仅供验收的 SDK 包，使用实际代理、生产配置、Beat、worker 和独立数据库，检查采集与去重、未知价格拒绝、租户隔离、白名单、审批轮次、重放及效果读回。成功后输出 `SOC_PRODUCTION_SDK_OK`。外部系统由测试包在内存中模拟。测试包仅装入临时派生镜像，不能用于站点部署。

## 站点配置

将 [站点变量](.env.production.example) 和 [运行配置](runtime.production.env.example) 分别复制到仓库外的 `/etc/shadowtrace/site.env` 和 `/etc/shadowtrace/runtime.env`，只允许部署账户读取。真实密钥、凭据、部署日志及 Compose 渲染结果均不得提交。用固定项目名称并确保宿主环境没有遗留同名站点变量。

- `SOC_POSTGRES_PASSWORD` 使用独立随机密码。`SOC_DATABASE_URL` 格式为 `postgresql+asyncpg://soc:<编码后的密码>@postgres:5432/soc`，必须指向本项目库。已初始化的 PostgreSQL 数据卷需通过数据库流程轮换密码。
- `SOC_PUBLIC_ORIGIN` 填浏览器的完整 HTTPS 源，含非默认端口，无尾斜杠。站点网关转发到 `127.0.0.1:3000`，支持长连接和 WebSocket，限制允许的 Origin，并落实 Cookie 安全属性与跨站请求防护。
- `SOC_AUTH_VERIFY_URL` 指向可由前端容器访问的 HTTPS 校验路径，`SOC_AUTH_SERVER_NAME` 必须与该地址的主机名及证书匹配。配置内网 CA 时将含所需系统根的完整 CA 包只读挂载到前端 `/etc/ssl/certs/ca-certificates.crt`。校验器从登录 Cookie 或 Bearer 凭据验证身份。未登录返回 401，未授权返回 403。成功返回 2xx 和 `X-Auth-Subject`、`X-Auth-Roles`、`X-Auth-Tenant-Id`，可附 `X-Auth-Display-Name`。角色以英文逗号分隔。浏览器 Socket.IO 使用同源会话 Cookie。仅校验器返回的身份头进入 API。
- 默认 `SOC_PROXY_SUBNET=172.29.73.0/24`、`SOC_PROXY_IP=172.29.73.10`。如有冲突，配套调整为独立网段及其中一个固定地址。后端信任列表只含该代理地址。限制 Docker 管理权限和非授权容器入网。
- 在运行配置中填写实际模型 ID、供应商密钥和端点。向量服务按示例设置基地址，客户端另加 `/v1/embeddings`。验证模型连通性、维度、知识和剧本发布状态前，不接受自动研判流量。演示数据回退和开发令牌保持关闭。
- 默认使用 `trusted_audit`、`live` 工具与 `disabled` 处置，保持只读。旧 HTTP 配置即使具备 HTTPS 地址与凭据，也不能凭此向研判、审批或操作目录声明处置能力。

## 可选的 SDK 接入

每套实例可选择一个经审查的 [Adapter SDK v1](../backend/app/adapters/sdk.py) 扩展，固定产品、组织与连接器。扩展代码在服务进程内运行，具备服务本身的权限。先在独立适配仓锁定扩展发行包及依赖摘要，基于已验收的 Core 后端镜像构建派生镜像。安装到镜像的 `/app/.venv`，保留 UID 10001、入口及 Core 文件。禁止在站点动态安装、挂载可执行脚本或由请求指定模块。

Core 原版不包含平台扩展。派生发行版必须另用唯一摘要标签与同版前端配套，保留原镜像，归档上游摘要、扩展摘要及两份镜像 ID。在隔离环境复跑 Core 门禁和扩展契约测试，使用派生版的 `SOC_IMAGE_TAG` 启动同一套 Compose。迁移、API、worker 和 beat 共用一个后端镜像。构造函数不得访问网络，健康回调只能读取本地缓存，跨进程的观测同步由适配仓实现。不得仅因 worker 能连通就向 API 报告在线。

以下为只读接入示例。将选项写入站点的 `site.env`。示例要求镜像已安装发行包 `shadowtrace-adapter-portlab==1.0.0`，且 `shadowtrace.adapters.v1` 组仅有一个名为 `portlab` 的入口点。替换成实际发行名、精确版本和授权范围。入口点重复、缺失或版本不符应停止启动。

```dotenv
SOC_SOURCE_MODE=adapter
SOC_ADAPTER_NAME=portlab
SOC_ADAPTER_VERSION=1.0.0
SOC_ADAPTER_TENANT=org-a
SOC_ADAPTER_CONNECTOR=portlab-main
SOC_INGESTION_SCHEDULER_ENABLED=true
SOC_ADAPTER_OPERATIONS=
SOC_DISPOSITION_MODE=disabled
SOC_DISPOSITION_ADAPTER_KIND=disabled
SOC_ALLOW_LIVE_SIDE_EFFECTS=false
SOC_ALLOW_XDR_WRITEBACK=false
SOC_BLOCK_LIVE_ACTION_EXECUTION=true
```

beat 默认每 60 秒向 `ingestion` 队列派发 `shadowtrace.poll_sources`，间隔可在 `runtime.env` 中用 `INGESTION_POLL_INTERVAL_S` 调整。worker 按已声明的对象类型拉取，每页 50 条。使用本组织账号检查 `GET /api/v1/connectors`，回放同一页确认游标与事件去重，再检查 `GET /api/v1/events/{event_id}/investigation-capability`。只读模式的 `response_operations` 应为空。其他组织不能看到该连接器。

自动调查默认关闭。启用前确认接入范围、模型服务、主备价格和预算策略，在站点环境文件中设置 `SOC_AUTO_INVESTIGATE_ENABLED=true`，并同步重建 API、worker 与 beat。Compose 显式传入此开关，仅修改 runtime.env 中的 AUTO_INVESTIGATE_ENABLED 不会生效。核验入库审计中记录的准入或跳过原因，未知价格必须跳过。此开关不启用自动处置，保留人工审批。

站点授权真实处置前，须在隔离环境核验人工审批、同范围绑定、幂等查单及独立读回。部署时成对指定 `SOC_DISPOSITION_MODE=live_xdr` 和 `SOC_DISPOSITION_ADAPTER_KIND=adapter`，在 `SOC_ADAPTER_OPERATIONS` 中逐项列出批准的操作码，用英文逗号分隔。仅在放行时同时设置 `SOC_ALLOW_LIVE_SIDE_EFFECTS=true`、`SOC_ALLOW_XDR_WRITEBACK=true` 和 `SOC_BLOCK_LIVE_ACTION_EXECUTION=false`。来源保持只读，自动处置保持关闭。验证未授权操作、健康过期、读回缺失都不能变成已确认。核对 `investigation` 队列的 outbox 定时任务，默认每 5 秒调度。升级或撤销权限前冻结新下发，逐一核实在途任务与迟到回执。

## 接入业务审计

使用 `docker-compose.audit.yml` 叠加时，`SOC_AUDIT_DIRECTORY` 指向只包含 `issuers.json` 的目录。仅后端进程只读挂载，UID/GID 均为 10001。可将目录设置为管理员所有、组 10001、权限 0750，文件 0640。按 [Authority](../backend/app/audit_export/contract.py) 为每个真实签发者分配独立的 32 字节随机密钥，使用 64 位十六进制编码。下面的占位文本故意不能直接启用。

```json
{
  "erp": {
    "tenant_id": "org-a",
    "key_hex": "<由站点安全生成和分发>",
    "products": ["account_audit", "business_audit"],
    "devices": ["terminal-01"]
  }
}
```

只授权实际签发范围。仅在组织确认多个签发者复用相同账号空间后共享 `audit_realm`。通过 [签发端](../backend/app/audit_export/producer.py) 发送至 `POST /api/v1/ingestion/trusted-audit`，校准两端时钟。未挂载注册表时此入口保持不可用。正常提交返回 202，重复提交应返回相同的 `source_record_id` 和 `duplicate=true`。注册表更换用目录内原子替换。

授权签发进程会话绑定时，签发者必须有 `account_audit` 和 `bind_sessions=true`。新站点按真实授权设置非空的 `identity_namespaces` 列表，仅允许相应命名空间的 v2 身份。已有绑定授权但未配置命名空间的签发者沿用 v1。迁移期间需双收时显式设置 `accept_legacy_bindings=true`，完成后移除该选项并保留命名空间。

## 迁移、启动和恢复

**禁止将 Core 迁移直接用于其他发行分支的库。** `0070_drop_probe_adaptation` 删除专用表、列和索引且禁止直接降级。新站点使用空库。升级仅面向已核实的独立 Core 数据卷，先在隔离环境验证恢复并升级。迁移读回不通过时停止发布，保留现场，禁止手工改写版本号。

从仓库根或同版发行包运行。下例使用原版 Core 并启用签名业务审计。使用 SDK 派生版时将第一条 `export` 改为对应的已验收派生摘要。无签发者的站点移除最后一个 `-f` 选项。

```bash
set -euo pipefail
export SOC_IMAGE_TAG="$(cat infra/release-baseline.sha256)"
stack=(docker compose --env-file /etc/shadowtrace/site.env
       -p shadowtrace-core -f infra/docker-compose.production.yml
       -f infra/docker-compose.audit.yml)
"${stack[@]}" config --quiet
"${stack[@]}" up -d --no-build --pull never --wait --wait-timeout 240
"${stack[@]}" ps -a
"${stack[@]}" exec -T backend curl -fsS http://127.0.0.1:8000/api/v1/ready
"${stack[@]}" exec -T worker python -m celery -A app.core.celery_app inspect active_queues
```

验收时 `migrate` 应以 0 退出，API 就绪返回 `{"status":"ok"}`，worker 监听 `investigation` 和 `ingestion`，beat 持续运行。外部 `/health` 仅表示前端存活。用站点登录验证 `/api/v1/ops/correlation` 未登录、只读用户、管理员依次返回 401、403、200，再核验签名审计入库和检测结果。API、worker、beat 更新时同步切换版本，避免旧 worker 处理新任务。

升级前关闭入口并排空任务，停止旧 beat、API、worker，备份数据库和停写后的 Redis 数据卷。加密保留旧配置、发行物及验收记录。使用独立项目和新建空库演练备份恢复，示例中的 `restore` 数组指向仅用于恢复演练的隔离 Compose 项目。

```bash
umask 077
"${stack[@]}" exec -T postgres pg_dump -U soc -Fc soc > "$BACKUP_DIR/core.dump"
"${restore[@]}" exec -T postgres pg_restore -U soc -d soc --exit-on-error --single-transaction < "$BACKUP_DIR/core.dump"
"${restore[@]}" run --rm --no-deps migrate
```

遇到 `CORE_LEGACY_EVIDENCE` 时停止升级。含设备证据或未完成设备命令的旧库需要先用原系统完成核账、归档和数据转换，保留原库。发行验证仅在一次性恢复副本中删除测试自己注入的模拟回执。请勿在站点数据库复用该操作。

复核迁移头、记录计数、案件历史、未完成任务和处置回执。升级失败时用旧发行物及同一时间点的数据库、Redis 快照恢复到独立卷，核对一致性后切换入口。对外部处置先读回真实状态，禁止盲目重发。不要删除旧卷来尝试修复迁移错误。
