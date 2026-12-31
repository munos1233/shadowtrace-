# SOC Core 第五批返工与验收

## 复审范围

《ShadowTrace-Core-cd7c625e.md》没有给第五批单独编号。本轮对照第 3 节原始回放和第 4 节的八项断点，核对当前工作树中第零至第四批的实际实现。延续已有调查、人工审批和任务恢复能力，保持迁移头 `0083_session_coverage`，没有更换分支或改动探针。

| 原报告验收点 | 已有实现 | 本轮复核重点 |
|---|---|---|
| 生产配置和就绪 | 第零批拆出生产只读栈，第四批接入 SDK 站点变量 | 除只读冒烟外，新增安装独立 wheel 的生产栈冒烟。真实 Beat 拉取、worker 入库、代理认证、人工审批、派送、读回均运行在临时项目内 |
| 过期任务恢复 | 已移除旧平台派送字段，按 outbox、作业和回执恢复 | 切换执行方、缺失审批、等级不符、读回并发更新、替代命令、截断大回执 |
| 适配器状态和操作 | 第一批统一来源注册，第四批绑定适配器版本和读回 | 同租户 SDK 和签名来源并存，其他租户不可见。事件操作只开放站点批准的子集。分别核对审批结果、命令受理与效果 |
| 升级与发行 | 第零批采用备份恢复并检查迁移边界 | 在独立卷复跑跨 0070 恢复、拒绝异常结构、镜像校验和生产双配置 |
| 案件与自动调查 | 第二批绑定案件修订、证据和价格，第四批兼容身份 | 原登录、读取、上传及撤回回放，保留低风险证据。检查嵌套反证、消费时变化、重投和生产开关 |
| 逐事件调查和任务状态 | 第三批按事件获取能力，分别跟踪后台任务和 Celery | 保留两种任务模式及只分析和编排两条路径。修复审批列表和详情页错误成功提示、过期轮次及刷新竞态 |
| 进程身份 | 第一批、第四批隔离平台解释器、兼容版本和强弱绑定 | 重放身份冲突、撤回、迟到和跨作用域数据。保持弱证据不升级 |
| 评测、演示与 CI | 前四批恢复评测入口、模拟服务、回放和契约门禁 | 加入自动研判及站点配置专项回归，冻结独立包构造器、审批 UI 测试和生产适配验收入口 |

## 复现和判定

- [生产配置](../infra/production.md)之前用常量覆盖站点配置。在 `site.env` 显式设置 `SOC_AUTO_INVESTIGATE_ENABLED=true` 后，API、worker、beat、迁移服务应读到一致的选择。默认关闭，自动处置始终关闭。未知价格跳过并记录原因，已配置价格且满足策略时只生成一份不含处置权的调查意图。见[站点测试](../backend/tests/unit/test_production_adapter.py)。
- [自动准入](../backend/app/services/auto_investigate_policy.py)原先会用 `reason` 覆盖 `evidence_reason`，还漏读 `normalized.attributes`。两种原因可同时存在，任何明确反证均保留。在[入库、消费与重投测试](../backend/tests/unit/test_auto_admission.py)中，反证阻止派单或消费，仍可回看原事件。
- [审批](../backend/app/services/approval_engine.py)和[作业恢复](../backend/app/services/action_execution_service.py)以持久化执行方识别历史动作。将 SDK 切换到 disabled、mock、http 时，原动作不能变成本地可重试任务。派送绑定动作、事件、计划、等级、来源和同轮人工决定。已有结果不明的动作应由原执行方查单。
- [读回](../backend/app/services/disposition_sync_service.py)期间，原反例追加了新回执，旧观察仍把动作标为成功。现在带回观察时的序号，在事务内重新锁定和核对当前命令、作业及回执。相同外部编号的新回执可重新读回，冲突编号不沿用旧结论。提交通知自称完成也要独立验证。受理载荷过长时[作业投影](../backend/app/services/receipt_projection.py)优先保留脱敏读回键，原大小限制不变。
- [审批中心](../frontend/src/pages/ApprovalPage.tsx)和[事件详情](../frontend/src/pages/EventDetailPage.tsx)在提交前核对审阅快照，缺轮次或对象已变时要求重新确认。[审批状态](../frontend/src/stores/approvalStore.ts)仅在 HTTP 200、动作、决定 ID、批准或拒绝方向和响应结构均匹配后移除对应轮次。断网或矛盾回包只提示尚未确认。收到旧通知不能抹去新一轮审批。[页面提示](../frontend/src/hooks/useApprovalFeedback.ts)跟随页面和轮次失效，旧消息的关闭回调也不能关闭新提示。

## 本地复验

以下命令在仓库根目录运行。后端测试使用 Makefile 的专用临时服务，镜像验收使用独立项目、容器网络和数据卷。不要把已有站点配置导入测试进程。

```bash
backend/.venv/bin/python -B scripts/check_core_ci.py
backend/.venv/bin/python -B scripts/check_contract_drift.py
make -f Makefile -f - batch-five-check <<'MAKE'
.PHONY: batch-five-check
batch-five-check:
	@$(START_CORE_CI_SERVICES); \
	$(PYTHON) -m pytest -o addopts= -q --tb=short \
	  tests/unit/test_core_release.py tests/unit/test_incident_review.py \
	  tests/unit/test_production_adapter.py tests/unit/test_auto_admission.py \
	  tests/unit/test_core_deployment.py tests/unit/test_adapter_sdk.py \
	  tests/unit/test_sdk_outbound.py tests/unit/test_execution_recovery.py
MAKE
make ci-test
(cd frontend && pnpm typecheck && pnpm lint && pnpm run test --maxWorkers=1 --minWorkers=1)
SOC_TEST_PYTHON="$PWD/backend/.venv/bin/python" bash scripts/check_release_image.sh --build
```

预期无失败或跳过。原回放保持同一案号，重复上传不重复计分，补充敏感读取后从 69 升到 77，撤回上传后回落到 44，留两份历史修订，自动处置数为零。生产验收分别输出 `SOC_PRODUCTION_OK`、`SOC_PRODUCTION_SDK_OK` 和 `SOC_IMAGE_PASS`。测试扩展只随临时派生镜像运行。上线前仍需用实际扩展和供应商沙箱校验外部效果、真实身份和价格合同。

## 第五批实测记录

在 `core` 现有工作树上先冻结修改前快照。旧版分别复现 10 个证据准入失败、10 个生产配置和派送约束失败、1 个读回竞态。前端旧版在审批状态与页面回放中分别出现 10 和 5 个失败用例。复现数量包括参数化组合，不能据此推算线上故障率。

| 验证 | 结果 |
|---|---|
| 后端 | PostgreSQL 16、pgvector 和 Redis 均使用本轮新建实例，容器网络只有 loopback。全量 1,146 项通过，JUnit 0 跳过。全应用覆盖 45%，编排与 SuperAgent 合并 76%，要求 75%。主机使用同一份 Linux 覆盖率数据，将容器路径对应到测试时的冻结源码 |
| 前端 | 完整运行 47 个文件、441 项，全部通过。使用默认 5 秒用例上限，单 worker，未启用自动重试。另有 React Router、Ant Design 和 React 的测试提示及打包体积提示 |
| 浏览器 | Chromium 1234 单 worker、0 次重试，19 项全部通过。使用新版镜像的运行环境，在临时副本挂载本轮后端、代理、演示构建及测试。新建项目先核验 PostgreSQL 空库、Redis 空库、内部网络及随机回环端口。包含真实 API 审批、恢复、调查、下载及部分预设响应的页面交互。验收结束已移除临时卷 |
| 发行镜像 | 镜像内 255 项通过。两次恢复演练、异常结构拒绝、后台与 Celery 的四组调查均通过。只读栈通过签名审计回放。SDK 栈拒绝未批准操作、修改预览目标、错误角色和旧轮次，重放后仅一条动作、一条派送，独立读回成功，未自动关单。两个项目均未发布主机端口，已清理 |
| 静态检查 | Ruff、mypy、TypeScript、ESLint、OpenAPI 与事件契约、迁移图均通过。44 个 CI 测试路径有效。生产前端产物中未检测到开发令牌 |

前端首轮全量有 13 项触及超时，复验三个完整文件时发现上一轮“已批准”可与新一轮“结果尚未确认”同时出现。已把审批消息绑定到页面、动作与轮次，页面卸载和轮次替换时撤下旧提示，迟到回包不能重建旧提示。增加切换标签与迟到响应回放，重跑前端全量、浏览器和发行门禁。后端全量所用源码与最终后端目录逐文件比对一致。最初预跑的浏览器版本不符，最终使用项目锁定的 Chromium 1234。

本轮没有变更 `main` 或探针，没有向远端发送提交。未测试外部模型、真实终端和实网吞吐。正式接入需保留按站点隔离的授权、版本、价格与业务验收记录。

### 发行记录

| 内容 | 摘要 |
|---|---|
| 开工前发行输入 | `20b3f70fea39ca225b065291800549d53075f30c3fef346cd1d79e352e04c981` |
| 本轮 SOC_IMAGE_PASS | `d4c9c468ba0cb02bace08049deb52edf8eab06f5574eb5822567dd962c862b60` |
| 本机构建后端镜像 ID | `sha256:a473ec10e86b5b1877461538bd5ac988268a4555d00d92bb5058783b906001c8` |
| 本机构建前端镜像 ID | `sha256:03d3b3ada746f66dc8e40ddd26478921a4e41bac4d51c6f3b339d4470991dc07` |

输入摘要覆盖实际文件和未跟踪的发行输入。镜像 ID 为本次构建记录，重新构建时应重新验收。后续提交时需要保留所有新增文件。
