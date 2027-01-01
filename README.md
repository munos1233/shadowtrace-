# ShadowTrace

ShadowTrace 是为国产操作系统准备的开源可信 AI 审计系统。它把终端、账号和业务侧的审计记录收成可核查的安全事件，再由多 Agent 完成分诊、取证、风险评分、处置建议、人工审批、写回验证和调查报告。

当前检出的是 `core` 分支：这里是可独立部署的审计与调查核心。OpenHarmony 探针接入、设备会话和端侧处置在 `main` 分支，不在本分支。

## 发行与参与

项目自有代码采用 [MIT 许可证](LICENSE)，署名为 ShadowTrace Core contributors。第三方资料沿用各自的条款。

当前为单站点开发预览。完整调查、外部补证和真实写回需要分别验收。请先阅读[支持矩阵与 SDK 样例](docs/CORE_SUPPORT.md)、[版本变化](CHANGELOG.md)和[干净检出与验收流程](docs/CORE_RELEASE.md)。

- [源码许可](LICENSE) · [项目声明](NOTICE) · [第三方资料与分发范围](THIRD_PARTY_NOTICES.md)
- [贡献流程](CONTRIBUTING.md) · [行为规范](CODE_OF_CONDUCT.md) · [私下反馈](SECURITY.md)
- [逐文件发行清单](infra/release-manifest.json) · [发行摘要](infra/release-baseline.sha256)

## 这个分支做什么

`core` 保留调查闭环和可信审计能力，默认用 Mock 契约把本地演示跑通。

- 可通过 [Adapter SDK v1](docs/SOC_CORE_ADAPTER_BATCH_ONE.md) 接入外部平台。内置来源包括模拟 XDR、文件数据集和签名业务审计。
- 把账号审计、业务审计和上传审计关联成跨域案件，并保留人工调查队列。
- [研判准入与版本管理](docs/SOC_CORE_CASE_REVIEW_BATCH_TWO.md)说明哪些事件可自动调查、怎样人工复核案件，以及如何配置站点模型价格。
- [事件调查与关联队列](docs/SOC_CORE_INVESTIGATION_BATCH_THREE.md)说明后台和 Celery 的受理、重试、恢复及长会话压测。
- [独立适配器和回放验收](docs/SOC_CORE_REPLAY_BATCH_FOUR.md)说明身份反证、审批绑定、重启派送与效果核验。
- [持续负载与站点故障验收](docs/CORE_ENDURANCE.md)提供独立数据库、混合会话与事务中断回放，另有[只读 SQLite SDK 样例](examples/sqlite_audit/README.md)。
- [调查交接、工作台与来源断点](docs/SOC_CORE_B7_B8_B9.md)说明值班名册、分页刷新与适配器增量保证。
- [主动补证与统计授权](docs/SOC_CORE_B4_B5.md)说明可查数据域、证据不足时的行为及设备范围配置。
- [生产适配与审批验收](docs/SOC_CORE_PRODUCTION_BATCH_FIVE.md)说明如何启用只读自动调查、核对审批轮次，并用隔离环境验证生产配置。
- 用分诊、证据、图谱、检索、风险、处置、验证、报告和知识沉淀这些 Agent 完成一次调查。
- 处置动作要经过能力检查和审批。分析正文、报告、Prompt 和 `decision_trace` 不写回来源系统。
- 模型只通过 `LLMProvider` 调用。开发期可用 Mock，也可接 OpenAI 兼容接口。

本分支不包含 OpenHarmony 探针监听、设备授权清单和端侧命令目录。需要这些能力时使用 `main`。

## 快速开始

需要 Docker 24+。

```bash
make up
# 或：docker compose -f infra/docker-compose.yml up -d --build

curl http://localhost:8000/api/v1/health
```

浏览器打开 http://localhost:3000 。

开发栈包括 PostgreSQL（含 pgvector）、Redis、独立的 Mock XDR、backend 和 frontend。`make up` 默认使用进程内任务。需要独立 worker 时可以运行

```bash
make up WORKER=1
```

本地种子和冒烟：

```bash
make bootstrap
make smoke-bootstrap
```

后端依赖与检查：

```bash
(cd backend && uv sync --frozen --extra dev)
make test-ci-lite
# 隔离的 PostgreSQL 和 Redis，包含后端全量测试、覆盖率与零跳过校验
make ci-test
```

前端本地开发：

```bash
cd frontend && pnpm install && pnpm dev
```

默认配置见 `.env.example`。本分支默认：

- `SOURCE_MODE=mock_xdr`
- `DISPOSITION_MODE=mock_xdr`
- `DISPOSITION_ADAPTER_KIND=mock`
- `TOOL_MODE=mock`
- `SIMULATION_ENABLED=true`
- `ALLOW_LIVE_SIDE_EFFECTS`、`BLOCK_LIVE_ACTION_EXECUTION`、`ALLOW_XDR_WRITEBACK` 默认为 false

`infra/docker-compose.yml` 仅用于隔离的开发环境。开发前端从 `Dockerfile.demo` 构建，模拟处置由独立的 `mock-xdr` 服务执行和读回。分析完成、审批通过、执行成功与案件关闭分别判定。

生产部署使用 [Core 单站点部署手册](infra/production.md) 和经 [发行门禁](scripts/check_release_image.sh) 验证的两份镜像。生产接入要求通过身份校验及审计验签，默认禁用对外处置和写回。开发演示详见 [开发部署指南](docs/deployment.md)。

## 一、项目定位

ShadowTrace 面向国产操作系统上的可信审计，而不是绑定某一家 XDR 或某一个模型品牌。

1. 普通来源记录经准入后可进入内部 `SecurityEvent`。签名业务审计走观察与案件链路。来源对象可以保存原始载荷，但厂商字段停在适配层，不进入 Agent 业务代码。
2. 可信审计入口接收 `account_audit`、`business_audit`、`upload_audit`。记录需要通过封闭字段和签名校验，才能进入后续关联。
3. 跨域案件按账号和会话聚合。端侧探针案件属于 `main` 分支的适配能力，本分支的案件列表展示跨域案件。
4. 大模型只提供辅助研判。没有模型时，规则和模板路径仍要能给出可检查的结果。
5. 开发与演示默认走 Mock。Mock 回执必须能区分模拟成功和真实回读，不能把本地写状态后立刻读回当成外部系统已经确认。

系统按事件类型工作，并允许通过场景包、适配器和处置模板扩展：

1. `account_anomaly`（账号异常）
2. `host_compromise`（主机失陷）
3. `data_exfiltration`（数据外泄）
4. `insider_threat`（内部威胁）
5. `malicious_process`（恶意进程）
6. `suspicious_domain`（可疑域名访问）
7. `lateral_movement`（横向移动）
8. `other`（其他 / 未分类）

演示数据集只用于演示和测试。场景包之外的代码不得硬编码具体人物或实体名。

## 二、核心闭环

1. 数据接入：已注册的来源适配器、文件摄入等入口提供事件来源对象，归一化后由 `EventService` 创建 `SecurityEvent`。来源可读不等于可写。
2. 分诊：`TriageAgent` 解析告警、抽取实体、判定事件类型和初始严重度。
3. 证据采集：`EvidenceAgent` 通过查询工具聚合证据，并记录证据冲突。
4. 风险评分：`RiskAgent` 输出 `risk_score`、`severity` 和置信度。
5. 处置建议：`ResponseAgent` 按当前能力清单生成 L0–L5 处置计划，审批引擎决定自动执行还是人工审批。
6. 执行、写回与验证：默认由 Mock Provider 模拟执行。`DispositionSyncService` 把获批处置写到选定来源对象并保存回执。`VerifyAgent` 先核验动作效果，再核验写回状态。
7. 报告：`ReportAgent` 生成结构化调查报告。

闭环由 `SuperAgent` 驱动状态机。`decision_trace`、事件状态审计和工具调用审计用于回溯。对 `disposition_policy=required` 的事件，当前周期必须有且仅有一条终态 `EVENT_STATUS_UPDATE` 达到 `CONFIRMED`，才能进入 `CLOSED`。报告生成不等于结案。

## 三、技术边界

1. 开发模拟使用 `mock_xdr` 或 `mock`。生产 `SOURCE_MODE` 选择 `trusted_audit` 或 `adapter`，默认禁用处置。SDK 站点需要独立安装、固定版本并审批启用操作。
2. 来源轮询、主动补证和处置回读分别注册。适配器在线不保证主动查询工具已安装。`TOOL_MODE=live` 时，真实调用失败必须失败或转人工，不能静默退回 Mock 后报成功。
3. LLM 模式为 `mock`、`openai_compatible`、`custom`。依赖模型的 Agent 需要不依赖模型的降级路径。
4. 默认存储是 PostgreSQL + pgvector 和 Redis。P0 把 Redis 视为硬依赖。
5. Neo4j、OpenSearch、消息总线和 SOC 大屏是可选增强，不是默认启动前提。
6. 界面为中文、面向浏览器。来源里的 tenant 字段用于隔离和追溯，不是完整多租户权限系统。
7. 生产启用真实副作用或写回前，必须完成权限、目标、幂等和审批校验。Mock 只允许在非生产且 `SIMULATION_ENABLED=true` 时运行，回执标记 `simulated=true`。

## 四、全局统一命名约束

后续改动继续遵守本节。同一概念只保留一个主名；外部同义字段只在适配层映射。

### 4.1 目录与包名

1. 仓库根目录：`backend/`、`frontend/`、`contracts/`、`infra/`、`scripts/`、`data/`、`docs/`。
2. 后端包根为 `backend/app/`。本分支的适配器在 `backend/app/adapters/`，Mock XDR 在 `backend/app/mock_xdr/`，可信审计在 `backend/app/ingestion/trusted_audit.py` 和 `backend/app/audit_export/`。
3. 后端测试在 `backend/tests/`。前端源码在 `frontend/src/`。契约在 `contracts/schemas/` 与 `contracts/openapi/`。

### 4.2 API 与实时通道

1. REST 前缀为 `/api/v1`。
2. 事件、审批、来源、处置、写回和平台接口沿用既有路径。跨域案件使用 `/api/v1/cross-domain-incidents/{incident_id}`，调查操作使用 `/api/v1/incidents/{incident_id}/work`。
3. 错误响应字段为 `error_code`、`error_message`、`details`。分页字段为 `total`、`page`、`page_size`、`items`。
4. Socket 事件信封不携带秘密或未脱敏的 `raw_result`。

### 4.3 核心数据模型主名

1. `SecurityEvent` 是内部调查事件主模型，不等同于外部 incident。
2. 外部来源模型为 `SourceIncident`、`SourceAlert`、`SourceAsset`、`SourceLog`、`SourceConnector`、`SourceReference`。
3. `EntitySet` 包含账号、主机、IP、域名、进程、文件。
4. 字段名使用 snake_case。`risk_score` 为 0–100，`confidence` 为 0–1。

### 4.4 Agent 名称

`SuperAgent`、`PlannerAgent`、`TriageAgent`、`EvidenceAgent`、`GraphAgent`、`RAGAgent`、`RiskAgent`、`ResponseAgent`、`VerifyAgent`、`ReportAgent`、`MemoryAgent`、`ToolAgent`。

所有 Agent 继承 `BaseAgent`，执行轨迹写入 `agent_trace`。

### 4.5 工具名称与能力目录

1. 查询：`query_account_login`、`query_edr_process`、`query_file_access`、`query_network_flow`、`query_dns`、`query_asset_info`、`query_vuln_info`、`query_threat_intel`、`query_history_cases`。
2. 处置：`block_ip`、`block_domain`、`isolate_host`、`quarantine_file`、`block_process`、`scan_host_for_virus`、`disable_account`、`force_logout`、`reset_password`、`revoke_token`、`create_ticket`、`notify_security_team`、`update_source_event_disposition`。
3. 验证：`check_ip_block_status`、`check_domain_block_status`、`check_host_isolation_status`、`check_file_quarantine_status`、`check_process_block_status`、`check_virus_scan_status`、`check_account_status`、`check_new_alerts`、`check_traffic_drop`。
4. 回滚：`unblock_ip`、`unblock_domain`、`restore_account`、`cancel_host_isolation`、`restore_file`、`close_false_positive_ticket`。
5. `generate_report` 只记录本地报告轨迹，不写回来源系统。
6. `ResponseAgent` 只能生成当前能力清单中可用的工具。来源要求写回而 DispositionAdapter 不可用时，禁止自动执行。
7. `FinalVerdict=false_positive` 和内部 `CLOSED` 都是本地语义，不自动映射成外部系统的忽略或完成。

### 4.6 状态与等级

1. `EventStatus`：`NEW`、`TRIAGING`、`COLLECTING_EVIDENCE`、`ANALYZING`、`SCORING`、`PLANNING_RESPONSE`、`WAITING_APPROVAL`、`EXECUTING_RESPONSE`、`VERIFYING`、`REPLANNING`、`CONTAINED`、`FAILED`、`REPORTING`、`CLOSED`。
2. `FinalVerdict`：`none`、`possible_false_positive`、`false_positive`、`confirmed_threat`。
3. `Severity`：`low`、`medium`、`high`、`critical`。
4. `ActionLevel`：L0、L1 可自动；L2 需要 `confidence>=0.8`；L3 需要 high/critical 且 `confidence>=0.85`；L4、L5 不自动批准。
5. `WritebackStatus`：`PENDING`、`SENDING`、`ACCEPTED`、`CONFIRMED`、`PARTIAL`、`FAILED`、`CONFLICT`、`UNKNOWN`。`CONFIRMED` 必须能展示证据等级。Mock 的 `readback_verified` 且 `simulated=true` 不能和真实回读画成同一档。

### 4.7 运行常量

工作流常量在 `backend/app/models/workflow.py`，包括 `MAX_REPLAN_COUNT=3`、`MAX_AGENT_RETRIES=2`、`APPROVAL_TIMEOUT_MINUTES=30`。异常基类是 `ShadowTraceError`，错误码登记在 `ERROR_CODE_REGISTRY`。

预算、工作记忆字段归属、收敛上限和输出护栏仍以代码中的现值为准。超预算时生成预算耗尽报告；仍有未完成处置或写回时，不得伪造成功结案。
