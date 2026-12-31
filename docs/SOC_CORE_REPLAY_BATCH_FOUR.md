# SOC Core 第四批返工 · 独立适配器与重启回放

## 范围与边界

对照《ShadowTrace-Core-cd7c625e.md》第 3、4、6 节及前三批交付，本批按确认的范围验收进程身份兼容、接入与撤回、审批后派送、失败读回、重启幂等和评测回放。沿用 [SDK v1](SOC_CORE_ADAPTER_BATCH_ONE.md) 和迁移头 `0083_session_coverage`。不要求更改平台适配器接口、应用数据库结构或默认分支。

验收把三种版本分开。适配器发行版本控制哪份程序可以处理批准的命令。来源记录的修订号控制新旧事实及撤回。身份格式版本定义账号、设备、本地用户和进程代次如何绑定。测试里的 PortLab 是只依赖公开 SDK 的测试适配器，两个 wheel 使用同一份实现与不同发行版本，出站效果留在测试替身中。

## 原反例与验收

| 核对项 | 返工前观察 | 返工后的判据 |
| --- | --- | --- |
| 原报告乱序、重复、迟到、撤回 | 原用例通过 | 先上传再登录，重放上传仍为 69 分。迟到的敏感读取使同案变为 77 分。上传撤回后为 44 分，保留两条历史修订以及仍有依据的关联。无额外派单或下发 |
| 身份反证 | `identity_conflict=true` 后旧观测仍被算作强证据 | 顶层和嵌套冲突、不完整策略证据、候选和事后归属撤出强证据。保留允许展示的弱背景。该样例下降 4 分，更新的独立证据恢复后可恢复评分。来源撤回时连背景也撤出，旧帧不能复活 |
| 兼容性 | 原有 SDK 测试直接写入安装元数据 | 离线构造带 RECORD 的独立 wheel，实际安装后由入口发现。消息格式 1 → 2 → 1 仅一份来源和事件。身份 v1 需显式兼容许可，v2 匹配命名空间、设备和代次。包 1.0.0 切换到 1.1.0 后，旧审批不能授权新版本派送 |
| 派送与效果 | 停用 SDK 后旧出站命令通过绑定检查 | 停用或版本漂移不得沿用旧批准。核对动作、作业、来源、批准轮次、目标、幂等键和独立证据。受理不等于生效，未证实效果时不能把动作标成功或关闭事件 |
| 作业恢复 | 首轮 17 项恢复用例中有 11 项失败。未知结果可能重回待派送，前 20 条阻塞项可能挡住后续可回收作业 | 在限制条数前先过滤身份不匹配、有冲突、待发、暂停、已受理等待读回项。锁住动作和作业后再查回执，跳过其他 worker 持有的锁。保留 UNKNOWN 及原绑定。区分最后一次重试、重试耗尽和失去批准依据 |
| 演示回放 | 脚本清空所有同步进度，外部游标从 `continue` 变为空值。多次 seed 会重置先前的 Mock 服务对象 | 三场景一次装载，按来源五元组、主记录和当前事件核对。16 个对象对应 3 个事件，重复回放无新增，原三组对象均可读回。其他连接器的游标、水位、版本保持不变。8 个事件类型逐个独立重放 |
| 演示审批 | 旧脚本未传 approval_id，按列表位置生成幂等键，首次离线复现 29 个失败子用例 | 先核对模拟来源、操作者权限及调查版本。冻结审批对象、计划和轮次，复查后提交。列表变化、来源变更、能力撤销或响应不一致均需停止。误报样例不得自动批准处置 |

### 运维约束

- 发现版本变化，应先核查待派送和待查单的动作。未发送的旧批准不能授权新包。已受理但效果未知的作业保留证据，需用原身份核实外部结果，禁止将其改成新的待发送命令。
- `bootstrap` 只面向独立演示环境。已有正确快照时重入会保留模拟服务内的回执。若存在其他场景，默认拒绝覆盖。`FORCE_BOOTSTRAP=true` 会替换模拟服务内存中的场景和回执，不能用于保留现场。单场景动态评测要求新的场景实例，不能用其他事件补数。
- 只有例行增量轮询使用持久同步进度。演示快照独立按页读取，先核对对象及遥测再调用共用入库、行为和证据投影器。分页不完整、连接器归属冲突、证据不符或部分入库失败时，脚本中止，不把事件交给后续脚本审批。入库仍为逐对象事务，保留成功部分，支持幂等复查。
- 评测集里的 `echo_truth_stub` 和 `slice_adapter_stub` 检查流程和产物。真实厂商检测率、生产模型质量或规则晋升需要单独验证。检测影子运行中的不可评估样本、故障样本和现有治理门槛均保留。

## 代码与复验

- 身份与证据见 [evidence_signals.py](../backend/app/services/evidence_signals.py)、[analysis_admission.py](../backend/app/services/analysis_admission.py)、[cross_context.py](../backend/app/services/cross_context.py)。重放见 [test_sdk_correlation.py](../backend/tests/unit/test_sdk_correlation.py) 和 [test_platform_identity.py](../backend/tests/unit/test_platform_identity.py)。
- 处置见 [action_execution_service.py](../backend/app/services/action_execution_service.py) 和 [disposition_sync_service.py](../backend/app/services/disposition_sync_service.py)。回归见 [test_adapter_sdk.py](../backend/tests/unit/test_adapter_sdk.py)、[test_sdk_outbound.py](../backend/tests/unit/test_sdk_outbound.py) 和 [test_execution_recovery.py](../backend/tests/unit/test_execution_recovery.py)。
- 演示见 [source_ingester.py](../backend/app/ingestion/source_ingester.py)、[seed_mock_xdr_and_ingest.py](../scripts/seed_mock_xdr_and_ingest.py)、[bootstrap.sh](../scripts/bootstrap.sh)、[bootstrap_events.py](../scripts/bootstrap_events.py)、[dynamic_eval_approve.py](../scripts/dynamic_eval_approve.py) 和 [dynamic_eval_full_loop.py](../scripts/dynamic_eval_full_loop.py)。验收见 [test_demo_seed.py](../backend/tests/unit/test_demo_seed.py) 和 [test_dynamic_eval_approve.py](../scripts/test_dynamic_eval_approve.py)。
- [CI](../.github/workflows/ci.yml)、[路径检查](../scripts/check_core_ci.py)、[发行清单](../scripts/release_baseline.py)与[镜像门禁](../scripts/check_release_image.sh)共同覆盖新增用例。测试环境需有 pip 或 Python 标准库附带的 ensurepip 安装包，测试时禁止访问包索引。

在仓库根目录运行以下检查。依赖包含已锁定的后端开发环境、pnpm 和本机 Docker。请按顺序运行，避免编译和浏览器组件测试争用资源。不要导入业务服务配置。

```bash
backend/.venv/bin/python -B scripts/check_core_ci.py
backend/.venv/bin/python -B scripts/test_dynamic_eval_approve.py
backend/.venv/bin/python -B scripts/check_contract_drift.py
make ci-test
(cd frontend && pnpm typecheck && pnpm lint && pnpm run test --maxWorkers=1 --minWorkers=1)
SOC_TEST_PYTHON="$PWD/backend/.venv/bin/python" bash scripts/check_release_image.sh --build
```

只跑本批定向数据库回归时，可使用仓库的临时服务宏。它自行建立独立 PostgreSQL 和 Redis。

```bash
make -f Makefile -f - replay-check <<'MAKE'
.PHONY: replay-check
replay-check:
	@$(START_CORE_CI_SERVICES); \
	$(PYTHON) -m pytest -o addopts= -q --tb=short \
	  tests/unit/test_core_release.py tests/unit/test_platform_identity.py \
	  tests/unit/test_sdk_correlation.py tests/unit/test_adapter_sdk.py \
	  tests/unit/test_sdk_outbound.py tests/unit/test_execution_recovery.py \
	  tests/unit/test_demo_seed.py tests/unit/test_incident_review.py
MAKE
```

## 本轮本地验证记录

- 在修改前冻结工作树。独立 PostgreSQL 16 与 Redis 在临时容器网络中运行，无对外数据库端口。应用回归、评测、独立进程重启分别使用 `core_test`、`ci_test` 和 `ci_restart`。评测程序按预期拒绝了初次提供的非许可库名，之后在同一临时实例新建专用评测库，未更改其连接限制。发行和生产冒烟另起项目。未访问业务库。
- 定向 75 项覆盖原反例及上述变更，另有 15 组离线演示审批测试。首次定向联测暴露出回执存在性查询额外依赖 `outbox_id`，改为仅使用原临时表已有的动作 ID 后，原 SQL 反例恢复通过。未更改旧反例表或断言。
- 将同一适配器安装到三个独立容器进程。第一个进程完成预览、人工申请与审批后退出，第二个处理就绪发件箱两次，第三个重启后再次复核和派送两次。每个进程都重新加载适配器，使用同一个专用临时库，断言全程只有一项动作、一条作业、一条出站命令，事件未自动关闭。

| 阶段 | 发件箱 | 动作 / 作业 | 该进程派送 / 独立读回 |
| --- | --- | --- | --- |
| 审批完成 | ready | executing / running | 0 / 0 |
| 首次重启 | delivered | success / success | 1 / 1 |
| 再次重启 | delivered | success / success | 0 / 0 |

- 评测按 CI 使用 seed 42。演示 3 例、安全与知识 11 例、智能体与协作 16 例、影子检测 5 例均通过原基准比较。另 2 条故障样例被拒绝，输出 `Core CI: fail_closed verified`。影子评测的通过不改变原先治理策略对不完整样本的限制。
- 镜像内 229 项通过。两份备份恢复、缺失结构拒绝、后台和 Celery 各两种工作流全部通过，四种组合均终结，未产生处置动作。生产配置的认证、Socket.IO、签名审计重放、投影、队列与定时任务通过，输出 `SOC_PRODUCTION_OK` 和 `SOC_IMAGE_PASS`。
- 发行输入摘要为 `20b3f70fea39ca225b065291800549d53075f30c3fef346cd1d79e352e04c981`，上批为 `fdec66d20fc4d8134fe3c8208c64bf264635a5799a01f4f8bad249dc3b36528b`。未切换分支、接触探针、调用真实外部执行器或外部模型。
- 静态门禁检查 42 个 CI 入口。Ruff、mypy、契约、迁移、发行清单、前端类型检查与 ESLint 通过。后端全量串行复跑 1120 项通过，JUnit 无失败、跳过或错误。编排与 SuperAgent 联合覆盖率 76%，要求 75%，全应用覆盖率 44%。LangChain 的依赖弃用预警仍存在。
- 首次并行运行镜像、后端和前端时，跨进程 Checkpoint 用例有一个子进程未在 15 秒内退出，前端有 8 项超时或元素等待失败。改为串行后使用相同源码和原超时复测，跨进程用例和前端 46 个文件共 418 项均通过。未修改相关测试或门槛。前端保留 React Router 和 Ant Design 的警告，本次未跑浏览器 E2E。
- 复核当前工作树与测试快照，除按候选摘要生成的发行锁外，全部冻结输入逐文件一致。已清理本轮临时 PostgreSQL、Redis 和生产冒烟项目。
