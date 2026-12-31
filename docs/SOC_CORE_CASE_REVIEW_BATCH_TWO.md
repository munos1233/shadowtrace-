# SOC Core 第二批返工 · 案件复核与事件自动调查

## 本批边界

复审依据为《ShadowTrace-Core-cd7c625e.md》第 3 节和第 4 节的研判断点。基于第一批 Adapter SDK 工作树增量修改。案件与事件各有准入路径。跨域案件继续由分析员确认是否调用只读模型。事件可在已注册且健康的适配器入库后自动调查。两条路径均不增加真实处置权限。

## 回放对照

| 验收项 | 第一批冻结工作树 | 本批行为 |
| --- | --- | --- |
| 已签发的 92 分案件 | 预览返回 `not_strong_case` | 校验证据和模型配置，展示送审预览。仅在人工确认后调用 |
| 乱序、重传、迟到、撤回 | 69 → 77 → 44 分，未形成可保存的模型建议 | 保留原分值和 1 → 2 → 3 发布版本。只在第 2 版可委托，补传复用，撤回在重算前即停用旧建议。历史版可见旧结论和模拟标记 |
| 来源自相矛盾 | 事件与创建记录均声明外部来源，仅传入 Mock 即放行 | 来源、连接器、租户、当前主链接和原始快照须能对应。冲突留事件和拒绝原因 |
| 自动任务复核 | 旧复核函数即使事件缺失或开关关闭也返回通过 | 入库、派发和 worker 共用判断，证据或授权变化停止旧任务。旧轮次消息不能执行新轮次 |
| 过窗临时告警 | 过窗任务可直接按主来源评估 | 按事件和链接写入时间双重计时，未提升时保留临时身份。按最久未检查顺序轮转。已提升时使用正式主引用 |
| 站点模型 | 内置价目表仅含模拟与测试型号 | 主备型号分开登记，按同一价格准入、预留和结算。未知价格不派发 |

原样例按业务时间依次是异常登录、20 秒后读取 850 行、40 秒后上传 100,000,000 字节并收到接收方回执。回放先送上传、登录、重复上传，再补读取并撤回上传。92 分样例使用 2,000 行受限数据和相同任务标识。调查优先级、业务因果与处置权限分开。整个案件回放不生成 SecurityEvent、InvestigationIntent、Action 或 DispositionOutbox。

## 案件操作与审计

在调查案件详情中打开研判卡片。GET `/api/v1/incidents/{incident_id}/model-review` 不调用模型。实际评分至少 75 且等级为 high 或 critical 才进入证据核验。人工提级、单独事件、影子候选、弱上下文本身不具备资格。需要本租户内的登录、权限、读取或传输等有序事实，且与已发布的规则、签发来源及当前有效版本一致。有未完成的关联、更正、撤销、身份冲突或计分证据超过 64 步时，保留人工调查，不把截取的片段当成完整链。

分析员或管理员核对脱敏步骤，填写审阅理由并确认。同路径 POST 需提交 `confirm=true`、`case_version`、`fingerprint` 和 `reason`。理由最长 500 字符，至少含 4 个字母、汉字或数字。拒绝已知凭据模式。审批员可查看其有权读取的结果。已解决、由其他人负责或上报后不满足领取规则的案件不能新建委托。

模型只接收步骤序号、类别、相对秒数和已知证据缺口。原始日志、账号、路径、目标、操作者和审阅理由留在本地。模型只能返回约定枚举和可核验的步骤引用。界面由固定模板解释结论、其他可能性和下一步核查项。建议不改变评分、领取、审批、响应或结案状态。

同一租户、案件、发布版本、证据和模型配置只允许一条进行中或成功记录。Redis 短锁配合 PostgreSQL 部分唯一索引。调用期间不占用案件行锁。返回后重新校验证据、归属、调查修订和当前委托。冲突返回 409，刷新后重新核对。模型异常只留下失败记录，先查询再决定是否重试。进程失联时等待 140 秒租约过期后才能人工重试。服务中断时外部供应商可能已计费，服务端只复用成功落库的结果。

## 事件操作与审计

- `AUTO_INVESTIGATE_ENABLED` 控制自动调查。保留默认最低 medium、可选 `AUTO_INVESTIGATE_EVENT_TYPES`、默认临时告警窗口 300 秒。无效等级配置不会回退到较宽松等级。
- 真实来源须为 SDK 注册并通过范围、对象种类和 LOG_INGESTION 健康核验的 Incident 或 Alert。连接器读取与处置权限分开，未启用写入也可调查。模拟只在允许模拟的非生产环境可用。签名业务审计走关联案件路径，不能因高分直接生成事件任务。
- 明确的普通遥测、非告警、候选归因、缺失证明、冲突和撤回信号不自动派发。站点自定义事实需要适配器规范化，Core 无法从任意原始文本推断因果。准入或拒绝理由可从事件审计日志的 `AutoInvestigatePolicyService` 查看。
- 自动意图与事件同事务创建，重复补传不重复排队。人工调查优先。任务以意图编号和轮次确定消息编号。执行前比对事件、消息编号、编排模式、报告和响应标志。兼容补发函数要求 `intent_id` 与 `revision`，不接受调用者自称持有租约。
- 已排队的旧版自动意图没有证据指纹，升级后拒绝执行并记录原因。来源修订后若尚无匹配的新事件快照，保留记录供人工复核。不要直接把旧任务重新标成有效。

## 配置与升级

先备份并演练恢复。迁移目标从 `0079_preview_clock` 经 `0080_case_model_review` 到 `0081_auto_admission`。先暂停旧 worker 和派发，再统一升级 API、worker、调度与前端。若已有委托或自动准入历史，降级脚本拒绝删除对应字段或表。此时使用成套备份恢复。不要直接改版本号。

生产模型使用 `LLM_MODE=openai_compatible`，填写实际模型部署名、地址和密钥。通过 `LLM_MODEL_PRICES` 给主模型和每个备用模型设置每千输入、输出 token 的美元价格。以下是配置格式示例，数字仅用于本地测试。

```dotenv
LLM_PRIMARY_MODEL=site-model
LLM_MODEL_PRICES={"site-model":{"price_version":"lab-v1","prompt_per_1k":0.1,"completion_per_1k":0.2}}
```

配置由 API 和 worker 共同读取。默认空表不授权未知价格。必须使用正数，最多 64 个部署名。禁止用模拟别名替代正式定价。预算存储不可用时停止受保护的模型请求。切换模型、端点或价格后重新预览。

## 独立复验

仓库根目录运行，准备好锁定的开发依赖和本地 Docker 镜像。数据库测试仅使用专用临时实例，禁止在业务库上直接运行裸 pytest。

```bash
git branch --show-current
backend/.venv/bin/python -B scripts/check_core_ci.py
backend/.venv/bin/python -B scripts/check_migration_revisions.py
backend/.venv/bin/python -B scripts/check_contract_drift.py
(cd backend && .venv/bin/ruff check app tests && .venv/bin/ruff format --check app tests && .venv/bin/mypy app)
make ci-test
(cd frontend && pnpm typecheck && pnpm lint && pnpm test --maxWorkers=1 --minWorkers=1)
SOC_TEST_PYTHON="$PWD/backend/.venv/bin/python" bash scripts/check_release_image.sh --build
```

重点用例在 `test_incident_review.py`、`test_review_evidence.py`、`test_review_assessment.py`、`test_auto_admission.py`、`test_sdk_correlation.py`、`test_investigation_tasks.py`、`test_celery_redelivery_matrix.py` 和 `IncidentModelReview.test.tsx`。模型测试用本地模拟与 OpenAI 兼容客户端的受控响应，未访问外部模型。签发、入库、证据关联、Redis 与 PostgreSQL 状态使用本地真实组件。

## 本机验证结果

第一批冻结输入 `980a0bdf23fd13a1420cede21f2be2d7902520f5c635bfa3b5d9a1b8d793c6fc`。第二批通过发行门禁的输入为 `f76375031560be5f19ce31911459690f2148295d6895508a16284f5eb34c494f`。发行锁对应当前未提交工作树，不能用 Git HEAD 代替。

| 检查 | 实测 |
| --- | --- |
| 后端全量 | 1,048 通过，零跳过，耗时 220.84 秒。含上列 8 个后端文件的 177 项定向回放 |
| 覆盖率 | 编排和 SuperAgent 门禁 76%，要求至少 75%。全后端统计 43% |
| 前端 | 45 个文件，409 项通过。包含 14 项案件研判测试。应用及 E2E 类型检查、ESLint 通过 |
| 静态与契约 | 642 个文件格式一致，569 个文件通过 mypy，Ruff、OpenAPI、迁移版本和 CI 入口检查通过 |
| 发行镜像 | 发行输入自测 10 项、镜像单测 164 项通过。两次独立备份恢复、空表降级再升级、非空研判历史降级拒绝、同名非唯一索引拒绝均通过 |
| 独立生产配置冒烟 | 迁移、认证、Socket.IO、签名审计、回放、投影、队列与调度通过，输出 `SOC_REVIEW_HISTORY_OK`、`SOC_SCHEMA_REFUSAL_OK`、`SOC_PRODUCTION_OK` 和 `SOC_IMAGE_PASS` |

本次全量回放使用独立 PostgreSQL `core_test` 和 Redis。数据库以 Docker `network=none`、内存盘运行，测试进程共享该网络，只有本地回环可用。发行再独立新建迁移、恢复与镜像单测库，生产配置冒烟使用另一个临时项目。全量回放后只增加了发行脚本的历史降级拒绝断言，随后对最终发行输入实际运行该脚本。镜像单测和定向用例与全量测试有重叠，不应相加。前端首次并行测试有旧页面超时，按原超时值单进程复跑全过。后端保留一项 LangGraph 上游弃用预警。

## 修改入口

- 复核服务和接口见 [incident_model_review.py](../backend/app/services/incident_model_review.py)、[incident_review_evidence.py](../backend/app/services/incident_review_evidence.py)、[incident_assessment.py](../backend/app/services/incident_assessment.py) 与 [incident_reviews.py](../backend/app/api/v1/incident_reviews.py)。
- 自动调查见 [auto_investigate_policy.py](../backend/app/services/auto_investigate_policy.py)、[investigation_intent_service.py](../backend/app/services/investigation_intent_service.py) 和 [investigation_tasks.py](../backend/app/tasks/investigation_tasks.py)。公共判断与计量见 [analysis_admission.py](../backend/app/services/analysis_admission.py) 及 [budget_service.py](../backend/app/services/budget_service.py)。
- 页面见 [IncidentModelReviewPanel.tsx](../frontend/src/components/IncidentModelReviewPanel.tsx)，接口见 [OpenAPI](../contracts/openapi/openapi.json)。
- 迁移见 [0080](../backend/migrations/versions/0080_case_model_review.py) 和 [0081](../backend/migrations/versions/0081_auto_admission.py)。发行门禁见 [check_release_image.sh](../scripts/check_release_image.sh)。
