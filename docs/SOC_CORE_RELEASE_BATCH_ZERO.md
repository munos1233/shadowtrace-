# ShadowTrace SOC Core 第零批发行复核

本次以 `core` 工作树和 `cd7c625e` 上已有的本地修改为起点。最终发行身份由 [发行锁](../infra/release-baseline.sha256) 唯一标识。镜像同时检查标签、镜像 ID 与容器内文件内容，构建结束重新读回工作树摘要。运行说明见 [生产部署手册](../infra/production.md)。

## 测试环境偏差及影响

本次验证早期，我在检查旧评测入口时没有事先确认 CLI 是否使用环境里的测试库地址。委派的测试在指定临时 `DATABASE_URL` 的情况下启动了五组旧 CLI。旧参数默认值实际选择了本机 `127.0.0.1:5432/shadowtrace`，发生了评测写入。前四组完成，第五组在旧库缺少 `shadow_cursor_id` 时中止。五组样例数依次是 3、11、16、5、2，共 37 个。样例数不能换算为改动行数，部分记录按幂等键更新或复用。

已知影响范围包括评测真值、检测范围、行为观察、规则包、检测快照和候选记录。检测样例涉及 `tenant-det-late`、`tenant-det-dup`、`tenant-det-unknown`、`tenant-det-threat`、`tenant-det-benign`、`tenant-det-cold`、`tenant-det-resource` 等测试标识。它们只用于排查，不能当作批量删除条件。历史数据和本轮更新可能使用同一键。

发现后停止访问该库。没有在该库运行发行迁移、清表、回滚或下发处置。此后所有数据库实测使用独立临时实例。要核定准确影响，应在隔离环境对照事前备份和已有事务审计记录，逐行核实新增与更新。当前未确认有可用于精确还原的事前快照。

已移除旧 CLI 的业务库默认值。评测要求显式传入回环地址、独立端口和专用测试库，拒绝默认服务端口、站点库名和连接参数改写。Makefile 由新建项目读回动态分配的端口。独立 schema 夹具检查实际数据库、当前 schema 和表归属，防止 public 的同名表被意外复用。

## 原反例和处理结果

| 原反例 | 本次修复与校验 |
| --- | --- |
| 生产 Compose 的空挂载声明导致配置解析失败 | 生产 API、迁移、worker、beat 选择同一后端镜像。数据网络不发布数据库及 Redis，前端只绑定本机回环。启用审计叠加配置后再挂载只读注册表。 |
| 模拟身份和模拟能力可能被生产组件沿用 | 生产前端不使用开发构建参数。外部身份认证走 HTTPS 校验器，浏览器不能直接指定身份。业务审计独立验签。生产配置默认只读，HTTP 配置成功不能证明操作可执行。 |
| 旧门禁要求跨过不可逆的 0070 降级 | 临时 0065 库含两条行为观察、旧游标和旧回执。带证据升级被拒，事务回退并核对原回执。用 pg_dump 自定义格式备份，再独立恢复两次。只在恢复副本移除本测试注入的一行，验证重复升级、回退到 0077、再升级。单独禁用证据时钟或移除关键索引均须失败。 |
| 旧对象引用已删字段，非空事件列表校验失败 | 通过真实 PostgreSQL 执行 outbox 查询，对冲突回执保持阻断。非空列表使用 EventListView 投影，缺失评分和明确零分分别验证。 |
| 手工事件来源被固定为 file/local，列表与调查组织不同 | 保留来源身份，按组织、来源对象和载荷区分重放，保留人工来源标记。人工声明不提供签发凭据、写回定位或自动执行授权。 |
| 旧 OpenAPI 87 条路径，复审时运行接口 78 条 | 删除 14 条已不属于 Core 的文档路径，补齐 5 条现有接口和 1 条逐事件调查能力接口。同步 SecurityEvent。导出比较拒绝缺失、冗余、布尔值与数字混用、重复字段。 |
| 低等级事件首次补证后旧预览仍可继续 | 0079 更新所有等级的证据时钟，保留已有版本。预览带证据版本与策略摘要，接口和持锁事务各复核一次。旧预览返回 409，刷新后相同请求重复提交只创建一条意图。 |
| 事件关联在重试、晚到和撤回后可能出现重复 | 回放签名登录、读取、外发与撤回。同一案件依次为 69、77、44 分，发布版本 1、2、3，旧版依次归档，无额外处置和自动调查任务。 |
| 旧 CI 测试入口失效，演示仍访问公开健康详情和历史服务名 | 检查工作流与 Makefile 中的测试路径和节点，拒绝空报告、失败和跳过。保留严格类型、覆盖率、乱序、时序和失败样例检查。演示使用独立 Mock XDR、管理员健康接口和当前队列。剧本按 Core 的 8 类事件及真实工具注册表校验。 |
| 镜像误带空的 `/app/artifacts`，单独调用 CI 镜像检查才失败 | 去掉构建时的空目录，镜像不携带工作站产物。发行脚本也对镜像 ID 执行体积、禁入路径、非 root 身份及 Socket.IO 实际契约校验。保留原 900 MiB 上限。 |
| 在执行中修改脚本后，Bash 3.2 报尾部意外结束却返回 0 | 复现提前正常退出、脚本截断和显式返回 17。只有源码与镜像完成最终复核且清理成功后才输出放行标识。未完成的脚本返回失败，正常失败保留非零状态。 |
| 演示操作者与审批框显示不一致，审批后仅判断离开待审批 | 前端默认操作者与令牌登记主体一致。按审批 ID、动作 ID、决定 ID、作业 ID 分别校验。自动方案审批后必须进入合法后续状态，失败不通过。浏览器测试随推送和合并请求运行。 |

## 代码与验证入口

| 领域 | 核心入口 |
| --- | --- |
| 部署与接入 | [生产 Compose](../infra/docker-compose.production.yml)、[站点代理](../infra/nginx.core.production.conf.template)、[应用配置](../backend/app/core/config.py)、[生产回放](../scripts/check_core_production.py) |
| 迁移与发行 | [迁移读回](../backend/app/db/release_migration.py)、[0070 数据保护](../backend/migrations/versions/0070_drop_probe_adaptation.py)、[0079 预览时钟](../backend/migrations/versions/0079_preview_clock.py)、[发行输入](../scripts/release_baseline.py)、[镜像验收](../scripts/check_release_image.sh) |
| 契约与业务 | [契约比较](../scripts/contract_export_lib.py)、[调查能力](../backend/app/services/investigation_capability.py)、[事件接口](../backend/app/api/v1/events.py)、[事件列表](../frontend/src/pages/EventListPage.tsx)、[跨组件反例](../backend/tests/unit/test_core_release.py) |
| CI 与隔离 | [工作流](../.github/workflows/ci.yml)、[Makefile](../Makefile)、[检查器](../scripts/check_core_ci.py)、[评测目标](../backend/scripts/evaluation_targets.py)、[数据库夹具](../backend/tests/unit/core_db_fixtures.py)、[审批回放](../frontend/e2e/tests/approval.spec.ts) |

原有若干历史测试文件在 Core 工作树中缺失。这次移植了可用于 Core 的编排、工具、任务及评测测试。原先指向缺失的全链路脚本的工作流改为执行当前 Core 的处置、拒绝、回滚、核验、写回、案件回放及浏览器联测。不能将其解释为已逐项复原历史外部产品场景、完成真实处置或验证所有场景都自动关单。

## 复验入口

从仓库根执行。使用 Python 3.11、uv、Node、pnpm 9.15.9、Docker Compose 和 OpenSSL。本地执行发行验收前准备好 pgvector/pgvector:pg16 和 redis:7。生产部署前须另行配置真实站点密钥、身份校验器和模型服务。

```bash
set -euo pipefail
(cd backend && uv lock --check && uv sync --frozen --extra dev)
PY=backend/.venv/bin/python
"$PY" -B scripts/test_release_baseline.py
"$PY" -B scripts/check_core_ci.py
"$PY" -B scripts/check_contract_drift.py
"$PY" -B scripts/check_migration_revisions.py
"$PY" -B scripts/release_baseline.py
(cd backend && .venv/bin/ruff check app tests && .venv/bin/ruff format --check app tests && .venv/bin/mypy app)
(cd frontend && pnpm install --frozen-lockfile && pnpm lint && pnpm typecheck && pnpm test && pnpm build && pnpm verify:production-build)
make ci-test
bash scripts/check_release_image.sh --build
```

预期契约检查输出 `Contract drift check passed.`，迁移目标为 `0079_preview_clock`。镜像验证依次出现 `SOC_LEGACY_REFUSAL_OK`、两次 `SOC_RESTORE_OK`、`SOC_SCHEMA_REFUSAL_OK`、`SOC_PRODUCTION_OK` 和 `SOC_IMAGE_PASS`。只有最后一行携带的摘要与发行锁相同，才可把相应镜像视为通过本次验收。中途修改源码、部署模板、锁或镜像标签须重新验收，不能自动重写锁。

浏览器联测会创建事件、提交审批、推进模拟作业。按 CI 的 `frontend-e2e` 作业准备独立 Compose 项目和空卷，明确指定该项目的 `E2E_FRONTEND_URL`、`E2E_BACKEND_URL` 与演示身份后，在 `frontend` 运行 `pnpm exec playwright install chromium` 和 `CI=true pnpm test:e2e`。禁止将浏览器套件指向业务服务。

## 本机复验记录

本机按 Linux ARM64 镜像验证。以下 ID 仅标识本次实际构建和测试的镜像。不同平台、日期或工具链重新构建时应重新核对 ID。

| 对象 | SHA-256 |
| --- | --- |
| 1,342 个发行输入，含执行权限 | `227ec40b567bca5b380184e741507f5c43bec2a5132b585d1b6c53c68c4ba747` |
| Core 后端 | `c23387970ccc646aa88d8205bfb5398c588b993916570293ee3096448c16fbd8` |
| Core 前端 | `69d98afb76a56c8097e9b543c0fd65fbfbd86cc57f5218882341d352c0d5ac07` |
| PostgreSQL 与 pgvector | `1d533553fefe4f12e5d80c7b80622ba0c382abb5758856f52983d8789179f0fb` |
| Redis | `e9b2e45ecd47fbb69b877cf8d045d5cccaaaed52524b6e098b4abe8212994f73` |

| 检查 | 结果 |
| --- | --- |
| 发行输入 | 独立 Git 副本逐项一致。代理模板、迁移头、OpenAPI、工作流、发行锁分别被修改时全部拒绝。10 项发行脚本测试通过。 |
| 构建上下文 | 后端 9 个、前端 4 个工作站文件标记均被排除，体积不变。后端镜像 105 MiB，原上限 900 MiB。 |
| 镜像发行门禁 | 79 项镜像内测试通过。旧回执保护、两次备份恢复、两次故意破坏数据库结构后的拒绝、代理身份、Socket.IO、签名审计、幂等投影、队列和 beat 通过。清理临时项目后输出 `SOC_IMAGE_PASS`，摘要与上表一致。 |
| 契约与静态检查 | 79 个 API 路径，契约漂移检查通过。36 个 CI 测试路径引用通过，轻量测试 53 项通过，Ruff 格式检查 623 个文件，mypy 559 个源文件无报错。 |
| 全量后端 | 最终发行副本 `make ci-test` 运行 943 项，零失败、零跳过。编排与 SuperAgent 联合覆盖率 76%，门槛仍为 75%。整个后端覆盖率 38%，仍有大量路径未覆盖。保留一条 LangChain 依赖弃用预告。 |
| 重放与时序 | 150 项乱序复跑通过，3 条时序测试连续 3 轮通过。 |
| 评测 | 四组共 35 个样例的报告通过原评测门槛，另 2 个预期拒绝样例均被拒绝。五组基线比较通过。 |
| 前端 | ESLint、应用和浏览器测试类型检查通过。Vitest 42 个文件共 368 项通过。构建产物未内嵌开发令牌，含开发配置的生产构建被拒绝。 |
| 浏览器 | 最终一轮 19 项通过，零跳过、零重试。其中 9 项连接真实前后端和模拟提供方，8 项使用路由夹具，2 项校验 URL 契约。使用本机已缓存的 Chromium 1254 和 FFmpeg 1013，未在本机验证 Playwright 期望的 1234 和 1011。仓库没有更改锁定版本。 |
| 开发栈 | 全新隔离项目里 3 个样例均完成分析，同组织两个账号各见 3 条，其他组织见 0 条。任务回执、双队列、定时服务核验通过。另从干净副本构建开发前端，默认使用普通演示操作者。开发角色字典保留管理员映射，不能对外发布演示镜像。 |

**规则晋升仍被阻断。** `detection_shadow_v1` 中的 `unevaluable_partial_telemetry` 是刻意缺少遥测的样例。评测报告可通过基准比较，生产治理策略允许的不可评估样例数为 0。额外执行 `make detection-production-comparison-run` 时，晋升步骤明确拒绝了该报告，无法据此给出 Phase B 正向对比结论。保留原负样例、人工审批和治理门槛，未用空白评测记录替代。

## 验证范围

开发、演示和生产分开验证。生产冒烟使用临时 TLS 认证服务、独立签发者及隔离的 PostgreSQL 和 Redis。此次未触发远端 GitHub Actions。真实站点外部模型、企业身份系统、真实设备、第三方处置能力、可选监控栈和严格自动关单不在此回放中。一次演练不能替代站点备份、跨系统一致性和长期保留验证。按单站点独立部署验收，未据此认证整个服务具备共享多租户隔离能力。
