# SOC Core 第一批复审返工

## 交付范围

本批按《ShadowTrace Core cd7c625e 仓库分析》中的平台解耦项验收。Core 维护来源校验、通用关联和规则、案件修订、人工审批、审计和回执。适配仓维护各系统的监听、凭据、主体映射、授权和目标系统接口。没有改动 main 分支、系统探针或数据库迁移头。

| 复审样例 | 本批处理 | 核验位置 |
| --- | --- | --- |
| 轮询只能实例化模拟来源 | 调度器从明确选择的本机发行包发现类型、连接器及支持的流 | [SDK 回放](../backend/tests/unit/test_adapter_sdk.py) |
| 未配置的 HTTP 被列为可用，页面固定显示模拟连接器 | 分开报告已配置、模拟、可读、健康和可执行，按组织返回连接器 | [工厂](../backend/app/adapters/factory.py) · [连接器](../backend/app/api/v1/connectors.py) |
| 实际能力未注入响应、审批或人工草案 | 逐事件取目录，审批冻结来源、版本、操作与目标，worker 发送前重新取证 | [目录](../backend/app/adapters/catalog.py) · [审批](../backend/app/services/approval_engine.py) |
| 系统 UID 分段写入通用身份 | v1 历史兼容单独封装，v2 由适配器给出本地用户和进程代次 | [身份契约](../backend/app/audit_export/identity.py) · [身份回放](../backend/tests/unit/test_platform_identity.py) |
| 已受理、已读回、模拟结果容易混淆 | 实体动作与来源事件分别核验，读回缺失时不能自动判成功或关单 | [出站回归](../backend/tests/unit/test_sdk_outbound.py) · [页面回执](../frontend/src/utils/receiptEvidence.ts) |

## 接入一个新平台

本批每套实例选择一个外部 SDK 扩展，绑定产品、组织和连接器。独立签发的业务审计可同时接入。不同产品实例可各自部署，不支持把请求参数作为模块路径或热切换同一进程的插件。扩展具有所在进程的权限，应只安装审查过的代码。Core 内置模拟环境只供非生产测试。

适配仓创建 Python 包。下面的发行配置对应 [portlab 示例模块](../backend/tests/unit/fixtures/portlab.py)，可将该文件作为外部仓库的 portlab.py。它用内存模拟提供方，用途限于契约验收。真实适配器必须实现对目标系统的授权和读回。

```toml
[build-system]
requires = ["setuptools==84.2.1"]
build-backend = "setuptools.build_meta"

[project]
name = "shadowtrace-adapter-portlab"
version = "1.0.0"
requires-python = ">=3.11"

[project.entry-points."shadowtrace.adapters.v1"]
portlab = "portlab:register"

[tool.setuptools]
py-modules = ["portlab"]
```

适配器从 [app.adapters.sdk](../backend/app/adapters/sdk.py) 导入公开类型。入口函数接收 AdapterScope，返回 AdapterV1。发行名、精确版本、入口唯一性、SDK 版本和实例范围在服务启动时检查。包版本、SDK 版本、来源消息版本、进程身份版本和事件修订号各自独立。API、worker 和 Beat 使用同一派生发行版，站点开关见[生产部署指南](../infra/production.md)。[可机读的 v1 契约](../contracts/adapters/v1.json)随 Core 一起做漂移检查。

### 入站和身份

- 构造函数及能力查询不得联网。健康回调读取本地观测快照，时间须有时区并在过去 60 秒内。外部平台应为各服务实例提供可核实的健康观测。轮询调用异步健康检查，读写状态分开判断。
- 来源按 object_kinds 逐流返回 SourcePage，声明真实的 disposition policy。对象、关联引用、证据和分页都必须匹配固定范围。单页上限为请求的 limit，SDK 最大 1000，生产调度每批 50。保持来源对象 ID 稳定，使用带时区的更新时间和并发令牌。更正推进版本，重放不能倒退断点。
- 进程观测采用 LOG、adapter-observation-v2、schema_version 为字符串 2。带时区的 logged_at 必须与归一化发生时间一致。平台给出 device_id 和 platform_identity，包括身份版本 2、namespace、local_user_id、boot_id、观察者、PID、启动 ticks 及执行代次。缺失、冲突、跨租户、快照或 FD 候选不可直接当成内核强证据。
- 业务方通过 AuditExporter 发送已提交事实，校验入库确认后推进自己的 outbox。同一事件更正使用更大 revision，撤销使用 withdraw 并指明 previous_action。登录绑定须有明确签发授权，v2 的命名空间要求 identity_namespaces。未设命名空间的旧签发者延用旧绑定。迁移期间确需双收，显式配置 accept_legacy_bindings。旧报文的签名输入与进程键由兼容层保留。
- 详见 [SDK 日志和业务审计的联合回放](../backend/tests/unit/test_sdk_correlation.py)。它覆盖相同事件的更新、旧页重放、身份重新匹配、撤销与案件修订。普通来源接口不能冒用已注册来源和保留的观测类型。

### 出站和核验

1. 站点默认只读。开放写入需要显式选择扩展、操作清单、写入开关和人工审批。可执行目录取声明、Core 支持的操作与目标、当前健康及站点授权的交集。没有执行器仍可调查。SDK v1 人工实体草案只允许规范化目标和操作，额外参数会被拒绝。
2. 插件必须支持幂等和按幂等键查单。实体操作同时声明 ENTITY_ACTION_SUBMIT、submit_entity_action、具体操作和独立效果读回。来源事件写回还要单独声明 EVENT_STATUS_UPDATE、set_event_disposition 和独立确认。
3. 手工草案预览、确认、批准及派送均使用原始来源。变更产品版本、范围、证据或目标后，旧批准不得移交新命令。失联先查单。受理保留为 ACCEPTED。实体执行成功依赖与原作业、动作、目标、外部编号和观测版本相符的独立证据。事件写回查单即使返回 CONFIRMED 也须再次独立确认。实体效果不会直接关闭来源事件。
4. 撤销写权限时停止新下发，保留历史记录和未决任务。升级时先处理在途命令，再成套切换应用与适配器。不要把原连接器 ID 分配给不同租户。

## 复验命令

在独立测试环境执行。以下命令不要求业务库地址。先准备仓库锁定的依赖、Docker 与本地镜像缓存。数据库测试使用项目自建的临时实例，避免直接对带业务环境变量的后端运行裸 pytest。

```bash
git branch --show-current
backend/.venv/bin/python -B scripts/release_baseline.py
backend/.venv/bin/python -B scripts/check_core_ci.py
backend/.venv/bin/python -B scripts/check_contract_drift.py
(cd backend && .venv/bin/ruff check app tests && .venv/bin/ruff format --check app tests && .venv/bin/mypy app)
make ci-test
(cd frontend && pnpm typecheck && pnpm lint && pnpm test --maxWorkers=1 --minWorkers=1)
SOC_TEST_PYTHON="$PWD/backend/.venv/bin/python" bash scripts/check_release_image.sh --build
```

预期为 core 分支、摘要匹配、36 条 CI 路径验证、契约无漂移、无失败和跳过、编排覆盖率达到原 75% 门槛。镜像检查必须以 SOC_IMAGE_PASS 和同一摘要结束。不要用直接重写摘要掩盖来源变化。

## 本地验收记录

第一批以第零批未提交工作树的冻结快照为起点。对照运行时，同样的 portlab 注册配置在原快照抛出 ConfigurationError，新版只给出站点批准的 disable_account，插件同时声明的 force_logout 不进入目录。原报告中的未配置 HTTP 误报在第零批已经修复，两个快照实测均为 degraded、UNKNOWN、不可执行。原模拟环境仍可独立使用。

| 检查 | 本次结果 |
| --- | --- |
| 旧业务审计样例 | 同一案件三次发布，分值按 69 → 77 → 44 变化，去重、迟到补证和撤回均通过 |
| 后端全量 | 974 通过，0 跳过。JUnit 复核通过。编排和 SuperAgent 覆盖率 76%，原门槛 75%。全应用统计 41% |
| 前端 | 44 个文件共 395 项通过，最后涉及的动作和回执页面另复测 64 项。ESLint、TypeScript、E2E 类型检查与生产构建通过 |
| 静态及契约 | 566 个源文件通过 mypy，635 个文件通过格式检查。Ruff、36 条 CI 路径、10 项基线检查及契约漂移检查通过 |
| 镜像 | 从冻结输入构建前后端。110 项镜像测试通过。两次独立恢复、旧库拒绝、重复升级、缺少证据时钟及索引拒绝均通过 |
| 生产配置冒烟 | 独立 Compose 项目完成迁移、代理认证、Socket.IO、签名审计、重放、投影、任务队列和 Beat 检查，输出 SOC_PRODUCTION_OK 和 SOC_IMAGE_PASS |
| 仓外适配包 | 将示例与上述打包元数据复制到独立目录，用 uv 离线构建 wheel 并安装到临时路径。以只读方式挂入本次后端镜像，按生产配置执行 3 项重放。独立效果读回成功、缺失读回、签名审计更正与撤回均符合预期。没有连接真实业务平台或下发现实处置 |

本轮全量测试在无外部网络的独立 PostgreSQL、Redis 容器内进行。数据库使用临时存储和独立连接参数。镜像门禁另建临时库与独立生产冒烟项目。没有对业务库执行查询、写入、恢复或清理。未切换分支或改动探针。没有与真实厂商、外部账号或设备联调。前端验证未包含浏览器 E2E。

全量首次运行遇到 coverage 的纯 Python 追踪器内部栈异常。按 uv.lock 校验 Linux ARM64 对应包后恢复全量覆盖率采集。另修正了 Celery 事件测试替身缺少 closed_at 的问题。镜像脚本只挂载测试目录时会提示 unit 标记未注册。补挂仓库 backend/pyproject.toml 并用 --strict-markers 重跑同一镜像，110 项全部通过，只余 LangGraph 的上游弃用提示。

本批发行输入摘要为 `980a0bdf23fd13a1420cede21f2be2d7902520f5c635bfa3b5d9a1b8d793c6fc`。上批输入摘要为 `227ec40b567bca5b380184e741507f5c43bec2a5132b585d1b6c53c68c4ba747`。两批迁移头均为 `0079_preview_clock`。
