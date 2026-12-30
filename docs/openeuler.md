# ShadowTrace 在 openEuler 24.03 LTS 上的生产部署

分支 `openeuler` 从主线 `2f21a614` 分出。源码锁与主线分别维护。本文组合 `infra/docker-compose.production.yml` 和 `infra/docker-compose.openeuler.override.yml`，不要把此生产覆盖文件叠在开发 Compose 上。部署使用独立项目名 `shadowtrace-openeuler`，会创建新卷。已有业务数据的站点先看文末迁移步骤。

## 1. 交付物与主机

| 组件 | 镜像内运行环境 | 验收重点 |
|---|---|---|
| API、探针网关、迁移、两个 worker、beat | openEuler 24.03 LTS，Python 3.11，固定摘要的 uv 与 uv.lock | 单活 TCP 监听，后端 UID/GID 10001，独立队列 |
| 前端 | 同版 openEuler，Nginx、gettext，构建使用 Node 22 和 pnpm 9 | 限定模板替换字段，保留原生 Nginx 变量与 HTTPS 校验 |
| PostgreSQL | 同版 openEuler，源码编译 16.16 和 pgvector 0.8.7 | 应用账号无超级权限，首次启动校验卷状态，SCRAM 认证 |
| Redis | 同版 openEuler，发行更新仓 Redis 7 | 口令认证与 AOF，数据网隔离 |

使用 Docker Engine、BuildKit、Compose v2（建议 2.24.4 或更高）。站点主机需要 Git 工作树、Bash、Python 3.11+、gzip 和可用的 Docker Compose。不需要在生产机安装编译工具链或 Node。构建机另需 Node、OpenSSL 3、uv、Python 3.11 开发环境及相应发行依赖。分别在原生 x86_64、aarch64 构建机运行同一套检查和打包，不能互换两种架构的镜像包。验证前核对 `uname -m`、`docker info`、`docker compose version`、磁盘空间和时间同步。构建仅访问官方软件源，保持 RPM 签名校验。使用企业内部镜像时需自行维护来源与签名。

`SOC_CONTAINER_ENGINE` 默认取 docker。可指向提供等价 build、image inspect、run、compose、save、load 语义的兼容 CLI。Podman 需可用的 Compose provider，且须在该机重跑门禁。原生 iSulad 的独立 CLI 不等同于 Docker Compose，未通过同一门禁前只使用 Docker 方案。此分支不会在宿主安装引擎或更改防火墙。

## 2. 联网构建与验收

从仓库根目录执行。构建机在原生架构构建一次，即可把同一批验证过的镜像离线交付。正常部署不需要手工重算摘要。

```bash
git switch openeuler
(cd backend && uv sync --frozen --extra dev --python 3.11)
source backend/.venv/bin/activate
python scripts/check_migration_revisions.py
(cd backend && python -m app.db.release_migration --check)
python scripts/check_contract_drift.py
python scripts/check_release_consistency.py
bash scripts/openeuler.sh check
```

成功时应出现 `SOC_OE_STACK_PASS` 和 `SOC_IMAGE_PASS`，后者须与 `infra/release-baseline.sha256` 一致。检查冻结输入、构建并核对四类镜像、运行旧库迁移与回执修复测试，再用随机项目名、临时卷、回环端口、一次性证书启动生产配置。测试结束只删除本次项目。验收覆盖 pgvector 实际计算、Redis 拒绝匿名、AOF 与数据库重启、TLS 身份校验、未认证请求拒绝、双 HMAC、实时与压缩补传去重、双队列订阅和网关就绪。回环用例没有外部身份服务和模型，站点仍需验证这两项。

后端如需从本地 wheel 安装，可先在相同架构的联网构建机执行下列命令。导出目录 `backend/wheelhouse` 已忽略下载文件。只接收锁定版本和摘要匹配的 wheel，缺包即失败。此模式只替代 Python 包源，完全断网的部署使用下一节的成品镜像。

```bash
bash scripts/openeuler.sh wheels
OE_OFFLINE_WHEELS=1 bash scripts/openeuler.sh check
```

## 3. 离线转移

```bash
# 构建机
bash scripts/openeuler.sh pack /tmp/shadowtrace-oe.tar.gz
git rev-parse HEAD
# 在同一提交的目标机上执行，压缩包与 .sha256 文件须放在一起
bash scripts/openeuler.sh load /srv/release/shadowtrace-oe.tar.gz
```

通过可信发布渠道传送同一提交的 Git 工作树、镜像包及校验文件。站点凭据单独管理。SHA-256 用来核对内容一致性，包和摘要请通过受信渠道交付。装载后检查镜像平台与发行标签。启动命令禁止拉取与现场重建。

## 4. 站点配置

以 `infra/.env.production.example` 建立站点文件，如 `/etc/shadowtrace/site.env`。不要提交到 Git。站点路径全部用绝对路径。站点文件与运行时环境文件由部署账户持有并设置 0600。保持生产校验开启，避免开发令牌、模拟模式及固定身份。业务权限和认证协议见 [原生产说明](../infra/production.md)。

- 生成单独的 `SOC_REDIS_PASSWORD`，可用 `openssl rand -hex 32`，至少 32 位，由英文字母、数字、下划线或短横线组成。PostgreSQL 使用独立口令，`SOC_DATABASE_URL` 设为 `postgresql+asyncpg://soc:<编码后的口令>@postgres:5432/soc`。数据库口令变化须同步修改数据库角色，新环境变量不会覆盖旧卷账号。
- `SOC_RUNTIME_ENV` 指向生产运行时文件，按站点配置 `LLM_MODE=openai_compatible`、`LLM_API_BASE_URL`、`LLM_API_KEY`、`LLM_PRIMARY_MODEL`、`EMBEDDING_MODE=remote`、`EMBEDDING_API_BASE_URL`、`EMBEDDING_API_KEY`、`EMBEDDING_MODEL_ID`、`EMBEDDING_RELEASE_ID`。确认知识库版本、模型与向量维度匹配。不要在此共享文件写入探针密钥。
- `SOC_DEVICE_REGISTRY` 和 `SOC_ACCESS_POLICY` 的设备集合必须相同，使用单设备独立凭据和最小角色授权。`SOC_PROBE_TOKEN` 与探针配置一致。只读清单和证书在专用目录部署，容器 GID 10001 需要对目录具备遍历权限、对文件具备读权限。可使用 root:10001、目录 0750、文件 0640。共享的授权清单用 `:ro,z`，私有登记表、TLS 目录、Nginx 模板和初始化脚本用 `:ro,Z`。启用受信审计时设置 `SOC_ENABLE_AUDIT=1` 并在站点文件配置 `SOC_AUDIT_DIRECTORY`。禁止对系统目录整体重新标记。启用用户命名空间映射时按映射后的主机 GID 授权。
- `SOC_TLS_DIRECTORY` 内放 `server.pem` 完整链和 `server.key`。mTLS 另放 `ca.pem`，设置 `SOC_TLS_MODE=mtls` 和 `SOC_TLS_CLIENT_CA=/run/probe/tls/ca.pem`。核对有效期、用途、SAN 和设备信任链。按站点要求采用 ECDSA P-256 或 RSA 2048 位及以上证书，保留 TLS 1.2 及以上。不得关闭证书校验或降低 OpenSSL 安全级别。
- `SOC_AUTH_VERIFY_URL` 设置 HTTPS 验证端点，`SOC_AUTH_SERVER_NAME` 必须和上游证书匹配。`SOC_PUBLIC_ORIGIN` 为浏览器实际 HTTPS 来源。Nginx 启用上游证书验证。私有 CA 站点应单独挂载包含系统根和站点根的 PEM 信任包到 Nginx 模板引用的 CA 文件，验收良好身份及过期身份各一次。
- `SOC_PROBE_BIND` 指向受管网络地址，默认探针端口为 9527。Web 端口 3000 保持回环绑定，由受管 HTTPS 入口转发。数据库和 Redis 不对外发布。与现网地址冲突时同时调整 `SOC_PROXY_IP` 和 `SOC_PROXY_SUBNET`。保留 SELinux Enforcing，检查 `ls -Z`、`firewall-cmd --get-active-zones`、`ss -ltn`。仅在指定管理网段允许访问探针端口，并通过站点 HTTPS 入口提供页面。核验 Docker 发布端口的转发策略与实际来源，不能只看 firewalld 的本机端口列表。

## 5. 启动与回退

```bash
bash scripts/openeuler.sh config /etc/shadowtrace/site.env
bash scripts/openeuler.sh up /etc/shadowtrace/site.env
bash scripts/openeuler.sh ps /etc/shadowtrace/site.env
curl -fsS http://127.0.0.1:3000/api/v1/ready
```

预期迁移任务正常退出，其余七个服务运行，ready 返回 `{"status":"ok"}`。检查实际登录、未授权拒绝、模型与知识库就绪、worker 两个队列及 [RK3568 业务验收](RK3568_E2E_ACCEPTANCE.md)。站点检查完成前不开放自动处置。

旧站点迁移须先冻结写入，保存数据库逻辑备份、Redis 持久化数据、探针会话状态及配置，先在隔离环境验证恢复。新项目使用新卷，保留原项目与镜像。PG 初始化遇到陌生卷会退出，禁止直接复用旧 Debian 数据目录。旧业务须在新库初始化扩展之后、启动应用之前按站点恢复方案导入逻辑备份，核对业务表、角色、回执与队列，执行发行迁移。切换失败时用 `bash scripts/openeuler.sh stop /etc/shadowtrace/site.env` 停止新项目，在原版环境从已验证备份恢复后再切回。不要同时连接两套网关，也不要使用 `down -v` 清理生产卷。
