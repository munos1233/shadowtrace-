# 参与 ShadowTrace Core

通用事件、案件、研判、审批、回执和发行工具的变更以 `core` 为目标分支。特定操作系统的采集、凭据、主体映射与外部调用放在独立适配包。先查阅[支持范围和 SDK 入门](docs/CORE_SUPPORT.md)及[社区行为规范](CODE_OF_CONDUCT.md)。

## 反馈与提案

在项目托管页的 Issues 中搜索现有讨论。普通问题可以新建 Issue，说明以下内容。

- 检出提交、部署模式、适配器和数据库迁移版本。涉及前端的补充浏览器及构建版本。
- 最小合成样本、操作顺序和重试或重启的时间点。
- 预期和实际结果。请分开记录来源确认、入库、关联成案、调查、外部受理与效果读回。
- 已运行的检查、脱敏后的错误和影响范围。

涉及敏感信息的反馈请走[私下报告流程](SECURITY.md)。涉及公共契约或迁移的提案应说明旧客户端的行为、数据转换和恢复办法。

## 建立开发环境

使用独立检出与全新的开发环境。不要加载站点配置，不要复用业务数据库、Redis、队列、外部模型或处置账号。以下命令从仓库根目录运行。参数与[持续集成](.github/workflows/ci.yml)对齐，使用 Python 3.11、uv、Node.js 20、pnpm 9.15.9、Docker 与 Compose。镜像验收的其他依赖见[部署手册](infra/production.md)。

```bash
set -eu
(cd backend && uv lock --check && uv sync --frozen --extra dev)
(cd frontend && pnpm install --frozen-lockfile)
make test-ci-lite
```

## 验证改动

先提供会暴露原问题的用例，再验证正常路径、缺少证据、重复投递、顺序变化和权限范围。涉及持久化的变更还要验证重启和迟到修订。保留已有的失败门禁，不用调低覆盖率或跳过测试使变更通过。

```bash
set -eu
make ci-test
(
  cd frontend
  pnpm lint
  pnpm typecheck
  pnpm run test --maxWorkers=1 --minWorkers=1
  pnpm run build
  pnpm run verify:production-build
)
```

[后端全量入口](Makefile)创建独立的临时 Compose 项目、PostgreSQL 数据库和 Redis，执行迁移和测试，再清理该项目。核对 JUnit 无失败、无跳过，编排及 SuperAgent 覆盖率达到现有门槛。并行跑关联回放时使用不同数据库。单独分开 schema 仍会竞争数据库级消费锁。

修改 API、SDK、事件字段或消息格式时，先检查是否需要版本兼容。按需运行 `make update-contracts`，逐项检查差异后再运行 `make check-contract-drift`。修改评测数据时写明预期判定和误报、漏报影响，不自动覆盖旧基准。

## 提交与发行复验

1. 明确列出变更文件。新依赖、迁移、验收脚本、前端夹具和新增模板均需纳入版本控制。不要提交本地打包目录、站点配置、生产事件、数据库快照、令牌或测试缓存。新增第三方资料请说明来源、版本、授权范围与所做修改。
2. 对照[发行清单脚本](scripts/release_baseline.py)和输入差异核对发行锁。不要为消除摘要不一致直接覆盖锁。创建候选提交后，在另一空目录检出该提交并准备上述依赖，使用下列命令验证。首次产生的镜像不能代替从提交重建。

   ```bash
   set -eu
   backend/.venv/bin/python -B scripts/release_baseline.py --verify-head
   SOC_TEST_PYTHON="$PWD/backend/.venv/bin/python" bash scripts/check_release_image.sh --build
   ```

3. 复核 `SOC_PRODUCTION_OK`、`SOC_PRODUCTION_SDK_OK` 和 `SOC_IMAGE_PASS`。保留提交号、发行摘要、镜像 ID、迁移头、恢复演练记录和未验证的外部依赖。不要公开敏感日志。
4. 向 `core` 发起合并请求，注明所解决的问题、复现样本、行为变化、测试结果、兼容与恢复计划。列出尚未执行的验收，明确哪些结果来自模拟提供方。
