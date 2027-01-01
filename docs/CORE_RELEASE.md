# 从 Git 提交重建 ShadowTrace Core

适用范围为单站点开发预览。先读[本版变更](../CHANGELOG.md)和[已知限制](CORE_SUPPORT.md)。验收在独立构建机和单独检出中进行，禁止加载业务库连接、生产配置或现场凭据。

稳定发行前，按[持续负载与站点故障验收](CORE_ENDURANCE.md)执行完整 24 小时档，并归档同一提交和摘要的完整记录。短测通过只表示故障演练成功。

## 交付物清单

| 交付物 | 验收要求 |
|---|---|
| 提交与来源 | 记录完整提交号。候选提交包含 SDK、契约、迁移、后端与前端、工作流、文档、测试样本和站点模板 |
| [输入清单](../infra/release-manifest.json)与[锁](../infra/release-baseline.sha256) | 每条含相对路径、SHA-256、文件模式和用途。锁取完整路径到内容与模式映射的规范序列化摘要。两个派生文件不自引用，另按 Git 对象和重算结果校验 |
| 构建与站点 | 后端和前端使用同一摘要标签。记录两份镜像 ID、OCI 提交标签、临时 PostgreSQL 与 Redis 镜像 ID、SDK 契约版本、验收适配包版本、迁移头。部署用同一提交的 infra 目录 |
| 演示与回放 | 清单中 test_data 包含约定的模拟数据和场景，含浏览器[测试入口](../frontend/e2e/fixtures/seed.ts)使用的[样例](../data/mock/insider_data_exfiltration.scenario.json)。构建生产镜像前移出这两组数据，验证镜像中不存在对应目录。保留既有评测和运行时知识资料 |
| 许可与资料 | [MIT 许可文件](../LICENSE)、[声明](../NOTICE)、[外部资料说明](../THIRD_PARTY_NOTICES.md)及[MITRE 声明](../LICENSES/MITRE-ATTACK.txt)与源码配套。发行镜像逐字节核对后端 /usr/share/doc/shadowtrace 和前端 /usr/share/nginx/html/shadowtrace-notices 下的副本 |
| 验收归档 | 保存同一次验收输出的 SOC_RELEASE_RECORD、SOC_IMAGE_PASS、清单、摘要、JUnit、覆盖率、浏览器结果、恢复演练及未验证项。CI 的 core-release 工件只存清单、摘要及镜像元数据，其余结果按对应作业单独归档 |
| 对外发布 | 由维护者确认授权与第三方材料，按实际镜像补齐组件版本和许可证，分别记载站点适配器和模型服务验收。不要发布开发令牌、站点文件、测试库、个人档案、交付压缩包或原始日志 |

## 维护者更新候选

1. 从仓库根运行下列命令审阅候选。核对新增、删除、文件模式变化与迁移图。仅将审核过的每项输入按路径加入暂存区。不要整体加入桌面目录。

   ```bash
   git status --short
   python3 -B scripts/release_baseline.py --candidate
   git diff --cached --stat
   ```

2. 审核暂存内容后生成两个派生文件。脚本拒绝未暂存的发行文件、未纳入索引的新增模块、符号链接和缺失的必需项。它不会自行提交或推送。

   ```bash
   set -eu
   python3 -B scripts/release_baseline.py --write-lock
   git diff -- infra/release-baseline.sha256 infra/release-manifest.json
   git add -- infra/release-baseline.sha256 infra/release-manifest.json
   git diff --cached --check
   ```

3. 审核后创建本地候选提交，重新检出。若输入变化，重新从第一步开始。仅在工作树生成新锁不具备发行资格。锁定文件范围由[脚本](../scripts/release_baseline.py)明确定义，项目外的业务输入不能借此进入镜像。

## 独立检出与验收

从包含候选提交的 core 本地仓库运行。要求 Python 3.11、uv、pnpm 9.15.9、Node、Docker、Compose、OpenSSL 与本机可用的 pgvector/pgvector:pg16 和 redis:7。需要浏览器时按[CI 配置](../.github/workflows/ci.yml)安装锁定的 Playwright Chromium。以下流程保留临时目录供验收后归档。

```bash
set -euo pipefail
test "$(git branch --show-current)" = core
revision=$(git rev-parse --verify HEAD)
root=$(mktemp -d)
git clone --no-local --no-tags --single-branch --branch core . "$root/src"
cd "$root/src"
test "$(git rev-parse HEAD)" = "$revision"
test -z "$(git status --porcelain)"
python3 -B scripts/release_baseline.py --verify-head
(cd backend && uv lock --check && uv sync --frozen --extra dev)
(cd frontend && pnpm install --frozen-lockfile)
backend/.venv/bin/python -B scripts/check_core_ci.py
backend/.venv/bin/python -B scripts/check_contract_drift.py
make ci-test
(cd frontend && pnpm lint && pnpm typecheck && pnpm run test --maxWorkers=1 --minWorkers=1 && pnpm build && pnpm verify:production-build)
bash scripts/check_release_image.sh --build | tee "$root/gate.log"
grep '^SOC_IMAGE_PASS ' "$root/gate.log"
grep '^SOC_RELEASE_RECORD ' "$root/gate.log" | cut -d' ' -f2- > "$root/release-record.json"
python3 -B scripts/release_baseline.py --verify-head
```

在专用 CI 环境另跑浏览器作业。每个运行实例必须独占数据库和 Redis，使用独立 Compose 项目和独立卷。仅分 schema 仍会竞争数据库级关联锁。浏览器样例直接读取当前提交里的数据，禁止从其他工作树补文件。

## 结果解释

默认校验和冻结模式都核对发行范围内的提交与暂存区。显式 --verify-head 还拒绝范围外的已跟踪变更。--candidate 仅供审阅。按提交核验字节和执行位，即便文件设置为忽略工作树变化，也不能让错误内容成为候选输入。

构建可复现指由相同提交得到一致的发行输入并通过相同门禁。基础镜像与系统包更新可能改变镜像 ID，现场导入时应与该轮验收记录核对。测试扩展是 PortLab，不能据此推定任一外部执行方或模型已获生产验收。备份恢复和现场升级按[生产手册](../infra/production.md)执行。
