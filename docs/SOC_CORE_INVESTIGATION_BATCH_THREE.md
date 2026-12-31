# SOC Core 第三批返工 · 事件调查与关联队列

## 范围和验收

复审依据为《ShadowTrace-Core-cd7c625e.md》第 3～5 节。原报告未按批次编号，本批承接事件调查入口、后台与 Celery 状态闭环，并按补充要求测量持续入队和长会话。基准为第三批开始时的本地 `core` 工作树，包含前两批尚未提交的修改。测试使用独立 PostgreSQL 16、pgvector、Redis 7 和一次性 schema。探针、业务数据库和 `main` 不参与。

| 验收 | 原反例或风险 | 当前判断依据 |
| --- | --- | --- |
| 普通分析员入口 | 从只有 status 的公共健康响应取模式 | 列表、分组、详情、重分类读取同一事件的能力。延迟、失败、身份变化期间禁止沿用其他事件的授权。普通分析员访问运维诊断仍为 403 |
| 执行状态 | 账本已终态，缺少 Celery 结果时仍显示 PENDING，同一任务在另一个租户可读 | 相同历史任务在所有者组织返回 200、SUCCESS、terminal、reporting，在另一个组织返回 404。任务和意图接口均不依赖 broker 结果缓存 |
| 模式和轮次 | 按当前页面配置推测受理模式，重试后仍盯旧任务号 | 以受理响应冻结的模式、事件、意图、任务号和轮次为准。Celery 重试沿意图跟进，过期任务号不可读取。后台任务不轮询 Celery。撤权或对象不匹配停止跟踪 |
| 真实执行 | HTTP 202 后，低风险免报告路径在两个编排器中尝试从 triaging 直接进入 reporting | 正常经过取证、分析、评分。短路关单仍受原低风险或误报、处置策略和报告约束。任务已执行与事件已关闭分开呈现 |
| 排队和恢复 | 持租冲突、进程退出、重复执行、配置切换 | 后台轮询按游标每轮最多 10 条。按事件租约、任务号、更新时间、证据与策略复核。已开跑但失联的结果保留未知原因，不自动再执行。旧后台任务不交给 Celery 接管 |
| 关联完整性 | 同一会话跨批重复组装，指纹刷新逐条往返 | 保持每批 64 项、逐项确认、失败隔离、影子处理和发布时钟。用完整时间线、候选引用、跨租户隔离和旧案撤回验收 |

## 接口与部署

- 公开 `GET /api/v1/health` 只返回存活状态。分析员使用 `GET /api/v1/events/{event_id}/investigation-capability`，提交时回传 `evidence_version` 与 `policy_version`。服务端持锁后重新核对。是否能提议响应还取决于真实目标操作。模拟的自动响应提示另核对正式来源和准入。
- `POST /api/v1/events/{event_id}/investigate` 受理后按 `GET /api/v1/investigation-intents/{intent_id}` 跟踪。兼容 `GET /api/v1/tasks/{task_id}` 查询当前轮。跨组织和不存在返回相同 404。历史未记录模式返回 null。客户端必须处理缺失模式和过期响应。
- 生产继续要求 Celery。真实来源使用 `ORCHESTRATION_MODE=graph`，只读请求保持 `include_response_execution=false`。原 `analysis_only` 模拟管线对来源、处置模式和副作用的限制继续生效，不满足条件时在派单前解释原因。模型配置和价格检查不证明远端模型当前可用。
- 先备份，再随新版本升级到 `0083_session_coverage`。0082 保留受理模式和组织，存在这些新字段的业务记录时拒绝破坏性回退。0083 新增在线会话发布轮次和后台恢复索引。发布时协调切换 API 与 worker，避免混用不同版本契约。使用旧版时通过备份恢复原数据库和匹配镜像。

## 关联队列与长会话

在线组装按账号和会话排序流读。独立会话按 256 条的分页目标拆开，单一会话保持完整。撤回最后一条也要发布空范围。一次最多预看后续 512 个排队标识，只对当前事务已实际纳入组装的首版观察写覆盖轮次。尚未消费的输入仍留在队列，影子计算照常接收。账号时钟前移、重建、退避重试、迟到更正重新核对。关联范围仍包含旧主体、新主体、受影响历史窗口和绑定。进度记录 `last_batch.session_load` 提供当批会话读取量、已覆盖输入数、分页数和最大页行数。

基线按账号分块，窗口仍保留各类最近 32 个指纹。第 33 项在撤回后可以补位。64 账号各 2 个指纹的相同用例，SQL 驱动调用数由 644 降至 7，门禁为不超过 8 次。另以 11,000 个三元键检查语句分块。

### 独立实测

每个租户使用相同账号和会话名。每轮加入成对的异常登录和上传，同时加入两个短会话。逐批核对待处理数，最终核对全部观察标识、时间线顺序、候选集合、无影子重试和零处置。所有数字是本机容器单次回放，用于相对比较。见[逐批原始测量](SOC_CORE_CORRELATION_BATCH_THREE.csv)，P95 取排序后向上取整的第 95 百分位。

| 负载 | 累计消费时间 | 观察数/秒 | 批次 P95 | SQL 调用 | 测试进程峰值 RSS | 案件 / 候选 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 1,088 条，逐轮排空，修改前 | 11.71 s | 92.9 | 958 ms | 1,508 | 147.30 MiB | 34 / 544 |
| 同样输入，修改后 | 5.48 s | 198.5 | 667 ms | 1,116 | 146.81 MiB | 34 / 544 |
| 3,168 条，持续入队，修改前 | 91.06 s | 34.8 | 2,558 ms | 3,070 | 174.29 MiB | 50 / 1,584 |
| 同样输入，修改后 | 20.75 s | 152.7 | 1,679 ms | 1,883 | 171.97 MiB | 50 / 1,584 |

持续模式每轮每租户追加 64 对长会话观察和 2 个短会话，消费一批后继续追加，12 轮后排空。峰值积压 2,464 项，最终 0 项。单个长会话达到 1,536 条。每轮排空模式下，短会话最慢一轮等待的累计消费时间由 2.07 秒降至 0.95 秒。

计时仅累加 `drain_once`，不含造数和验收查询。RSS 为单次 pytest 进程高水位，不含 PostgreSQL、Redis 和宿主机。固定批数与页目标都不能证明无限长单会话存在固定内存上限。极长单会话仍需物化完整的证据、候选和时间线。应跟踪最大页、队列年龄和 RSS，不能据此承诺生产吞吐。

## 复验

在仓库根目录运行。发行验收使用临时隔离网络和库，CI 服务宏自行创建独立项目与动态端口。不要向测试传入业务连接。

```bash
make ci-test
(cd frontend && pnpm typecheck && pnpm lint && pnpm run test --maxWorkers=1 --minWorkers=1)
SOC_TEST_PYTHON="$PWD/backend/.venv/bin/python" bash scripts/check_release_image.sh --build
```

要单独复现两档容量，可在已安装开发依赖的仓库根目录执行以下命令。两次启动独立的 pytest 进程。

```bash
make -f Makefile -f - capacity-check <<'MAKE'
.PHONY: capacity-check
capacity-check:
	@$(START_CORE_CI_SERVICES); \
	export CORRELATION_TENANTS=2 CORRELATION_SHORT=2; \
	CORRELATION_CONTINUOUS=0 CORRELATION_ROUNDS=8 CORRELATION_PAIRS=32 \
	$(PYTHON) -m pytest -o addopts= -q -s tests/unit/test_correlation_capacity.py; \
	CORRELATION_CONTINUOUS=1 CORRELATION_ROUNDS=12 CORRELATION_PAIRS=64 \
	$(PYTHON) -m pytest -o addopts= -q -s tests/unit/test_correlation_capacity.py
MAKE
```

预期两次均输出 `correlation_capacity` 和 `1 passed`，最后一批 `after=0`，案件与候选数见表。发行冒烟应打印两个工作流标记，每种都含 `SOC_BACKGROUND_INVESTIGATION_OK` 和 `SOC_CELERY_INVESTIGATION_OK`。门禁另查四种组合的终态记录和零处置。前端契约测试直接回放独立库 ASGI 接口响应，另用真实进程验证 API、消息派发、worker 和持久化。

## 本次验收记录

- 运行范围为本地 `core` 工作树，分支基点 `cd7c625e`。发行输入冻结值为 `fdec66d20fc4d8134fe3c8208c64bf264635a5799a01f4f8bad249dc3b36528b`。报告与 CSV 不参与发行哈希。
- 事件进度和授权变更主要在 `backend/app/services/investigation_progress.py`、`investigation_intent_service.py`、`investigation_capability.py`、`backend/app/api/v1/events.py` 与 `execution_jobs.py`。前端入口和跟踪逻辑见 `frontend/src/hooks/useCeleryInvestigationTasks.ts` 和 `frontend/src/utils/investigationTaskTracking.ts`。
- 关联消费和基线批处理见 `backend/app/services/correlation_worker.py` 和 `cross_domain_case.py`。回归见 `test_session_coverage.py`、`test_correlation_capacity.py` 和 `test_baseline_batch.py`。保留原有 69 → 77 → 44 分的重复、迟到、撤回样例，以及 92 分人工研判准入和失效回放。
- 发行镜像内通过 193 项测试、双副本备份恢复、旧数据与缺失结构拒绝、任务模式矩阵和零处置断言。独立生产配置冒烟含认证、Socket.IO、签名业务审计重放、单次投影、worker 队列及 beat，输出 `SOC_PRODUCTION_OK` 与 `SOC_IMAGE_PASS`。
- 额外在一次性库启用生成报告选项，后台和 Celery 在两个编排器中都通过报告接口回读。另对两种 Celery 运行结果重启 API，切换到后台模式与空 Redis 分区，原租户按任务和意图查询仍得到原模式和终态，另一租户两个入口均返回 404。
- 最终冻结快照后端全量 1,084 项通过，零跳过。编排与 SuperAgent 覆盖率 76%，原门槛 75%。全应用覆盖率 43%，本批通过不能代表所有代码路径已覆盖。保留 LangChain 依赖弃用预警。临时库及发行冒烟项目已清理。
- 前端 typecheck、lint、46 个文件共 418 项用例通过。后端 Ruff、格式检查、mypy、OpenAPI 漂移检查、迁移图和 CI 清单通过。发行基线脚本自测 10 项、Celery 反例脚本自测 8 项通过。
- 模型和外部平台用本地模拟实现。验证覆盖真实 HTTP 服务、队列、worker、关系库和前端组件回放，未使用外部付费模型、真实端侧操作或站点业务数据，未在浏览器执行完整人工流程。
