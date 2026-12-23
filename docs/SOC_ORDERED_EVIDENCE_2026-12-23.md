# SOC 第一批返工 · 有序选证、会话基线与历史还原

本机 2026-12-23。按《SOC 业务离线复审》末表第 1 批验收。以第零批 555443c4… 统一基线为起点。只改中控，两树同步。无实板、无现场升级，无远端操作。报告中的数据来自隔离库和本地合成审计。

## 结果对照

| 回放输入 | 改动前 | 本批 |
|---|---|---|
| 异常登录、受限读取 50,000 项、向新目的地成功上传 100,000,000 字节 | 90，紧急 | 90，紧急 |
| 强链之前多 2 字节成功上传 | 83，高，60 分钟 | 90，紧急，15 分钟 |
| 再在大量读取前多读 1 项敏感数据 | 68，中，240 分钟 | 90，紧急，15 分钟。时间线 5 步，评分 3 步 |
| 成案后再迟到同一对弱记录 | 在线选 1 项和 2 字节，影子选 50,000 项和 100,000,000 字节，全量重建仍有分歧 | 两侧均选强链。重建和再次追赶保持一致，增量追赶新增 0 |
| 上述迟到样例的旧版 3 个候选 | 在线表能解析 0 个 | 可解析 3 个。另有撤销测试证明离开在线表后也可从修订快照独立还原 |
| 同号不同实例的 3 条已签发历史读取 | 0 样本，90 分 | 3 样本，中位数 12，97 分。撤回 1 条后为 2 样本，90 分 |
| 大额上传被真实撤回，仍有有效小额上传 | 本轮新增 | 90 降至 83，移除大额上传理由。更高来源修订恢复后回到 90，旧版仍可追溯 |
| 大额上传发生在大量读取之前 | 本轮新增 | 83，不能组合成 90。失败上传对照只保留读取规则，59 分 |
| 较早的微量新目的地上传与后续非信任目的地大额上传 | 本轮新增 | 仍为 78，不虚构新目的地读后上传 |
| 两个包同时引用相同冻结规则 | 本批开发时额外复现候选幂等冲突 | 共享游标只推进一次。切换活动包后同证据沿用第一次来源，新证据可以替换，撤回触发步骤会刷新证明 |

时限按现有 [SLA 映射](../backend/app/services/incident_work.py) 换算，未调整分数线、超时或时限。迟到样例的发布版本仍从 1 变为 2。背景提交与办案状态分离、稳定案号及分页属于下一批。本批没有把有序成功上传解释为读取对象已被外传，也没有触发自动处置。

## 实现和自检

1. [序列算子](../backend/app/detection/operators/event_sequence.py)保留旧有独立触发链，跨页只带选证需要的字段。[有序选证](../backend/app/detection/sequences/selection.py)按可信分区、规则和可达时间分量选取完整路径。保留严格先后、相邻间隔和总窗。最早触发与实际命中的来源修订分开记录。执行策略 v3 进入策略摘要，冻结规则内容摘要保持原值。
2. [风险计算](../backend/app/detection/sequences/risk.py)在单一有效链上计分。[案件发布](../backend/app/services/case_risk.py)使用同一评分函数。两条短规则联合评分要再验证共同登录、读取和上传的先后顺序。签发域、设备、账号和会话实例不得混用。对于同一个会话号，只有双方实例都明确且不同才可成为历史样本。查询仍限 30 天、32 条，不借用其他设备、失败、撤销、例外及未来记录。
3. 当前八条冻结规则中，登录与权限变化只影响路径是否可达。对每个末步或读取步骤二分找到可达前缀，对每类上传取第一个可达终点。每种基础分保留能取得历史加分的最大读取量代表，再按 7 分历史上限筛选。该假设随规则结构和评分因素变化必须复审。排序和路径查找为 O(n log n)，轻量索引与独立触发记录为 O(n)，没有枚举所有步骤组合。单页正文仍受包级扫描上限限制，长会话的索引随候选量增长。未做生产规模容量承诺。
4. [影子追赶](../backend/app/services/sequence_shadow_follow.py)覆盖变更前后的会话和更正链，按有序证据幂等键核对差集。通过历史游标的迟提交记录由持久队列补唤醒。已签发的未来事实推迟到发生时刻处理。没有降低例外过滤、成功判定、授权和来源限制。
5. [案件修订](../backend/app/services/incident_publication.py)先冻结候选证明，随后在同一事务刷新候选与回收旧索引。[历史接口](../backend/app/api/v1/incidents.py)按旧版本观察引用重新鉴权，返回来源版本、选中步骤、初始触发、策略、评分理由和末次调查记录。原始凭据、原文和可下发参数未加入证据快照。既往版本若从未保存且候选已清除，返回 unavailable_candidate_ids，明确无法恢复。前端区分本版评分证据与历史只读依据。
6. [0070 迁移](../backend/migrations/versions/0070_ordered_evidence.py)重置影子游标，按租户、账号和会话将历史审计重新入队，时钟偏差范围内的未来记录单独调度。升级、重试和降级演练均在副本完成。实际上线按[生产手册](../infra/production.md)先备份并冻结业务，再验收队列清空、重试数和旧评分策略数均为 0。迁移本身只安排重算，不能代替后端消费者。
7. [新增测试](../backend/tests/unit/test_ordered_evidence.py)覆盖三种到达顺序、重复投递、跨页、销毁连接池后重建、真实更正、冷启动、旧库回填、授权过滤和多包交接。八条规则各 32 组固定种子小样本，每组 3 种基线与穷举路径比较。其余测试使用模拟认证的真实入库链路。原反例另走签发接口和 HTTP 查询。

## 本地复验

从仓库根目录执行，Python 使用已安装中控开发依赖的 3.11 环境。SOC_PEER 指向另一树的 soc 目录。原复审脚本与夹具从复审工作树的 docs/release 读取。下面的 PG 实例为一次性测试专用，不能换成使用中的数据库。

```bash
(
set -eu
: "${SOC_TEST_PYTHON:?设置已安装中控测试依赖的解释器路径}"
: "${SOC_PEER:?设置另一工作树的 soc 绝对路径}"
export SOC_TEST_PYTHON SOC_PEER
root=$PWD
fixture=${SOC_REVIEW_FIXTURES:-$root/docs/release}
python3 -B soc/scripts/release_baseline.py --peer "$SOC_PEER"
python3 -B soc/scripts/check_migration_revisions.py
bash soc/scripts/check_release_image.sh --build
(
  cd soc/frontend
  pnpm typecheck
  pnpm exec vitest run --minWorkers=1 --maxWorkers=2
  VITE_PROBE_SCOPED=true VITE_EVENT_CHAT_ENABLED=false VITE_DEV_AUTH_TOKEN= pnpm build
  pnpm verify:production-build
)
pg=$(docker run --pull=never --rm -d --tmpfs /var/lib/postgresql/data \
  -e POSTGRES_PASSWORD=localtest -p 127.0.0.1::5432 pgvector/pgvector:pg16)
trap 'docker stop -t 2 "$pg" >/dev/null' EXIT
until docker exec "$pg" pg_isready -h 127.0.0.1 -U postgres >/dev/null; do sleep .25; done
docker exec "$pg" createdb -U postgres post5_fixture
docker exec "$pg" psql -U postgres -d post5_fixture -c 'CREATE EXTENSION vector'
port=$(docker port "$pg" 5432/tcp | cut -d: -f2)
cd soc/backend
export DATABASE_URL="postgresql+asyncpg://postgres:localtest@127.0.0.1:$port/post5_fixture"
export EDR_PROBE_TIMELINE_PG_URL="$DATABASE_URL" EDR_OBSERVATION_PG_URL="$DATABASE_URL"
export EDR_PROBE_DISPATCH_PG_URL="$DATABASE_URL" EDR_P0_3_PG_URL="$DATABASE_URL"
export PYTHONPATH=".:tests/unit:$fixture" PYTHONDONTWRITEBYTECODE=1
export EDR_RK_RECHECK_PRIVATE=temp-pg EDR_FLEET_FIXTURES="$fixture" SOC_AUDIT_STRICT=1
SOC_DEC22_STRICT=1 "$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -qs --tb=short \
  "$fixture/recheck_soc_business_20261222.py" \
  -k 'priority_matrix or late_predecessor or reused_session_baseline'
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q --tb=short tests/unit/test_ordered_evidence.py
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q --tb=short \
  "$fixture/recheck_rk3568_round2.py" "$fixture/recheck_rk3568_round3.py" \
  -k 'cut_at_scan_limit or future_and_ready_mix or prefix_capacity or late_login_does_not_duplicate_access or noise_invariance or future_with_full_timestamp or repeated_starts or two_disjoint_pairs'
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q --tb=short \
  "$fixture/recheck_soc_field_audit_20261220.py" \
  "$fixture/recheck_soc_business_20261219.py::test_disjoint_visibility" \
  tests/unit/test_p1_3_sequence_shadow.py tests/unit/test_p2_cross_domain.py \
  tests/unit/test_cross_session_regression.py tests/unit/test_p1_4_case_workbench.py \
  tests/unit/test_soc_unified_release.py tests/unit/test_p1_4_incidents.py \
  tests/unit/test_probe_chain_verdict.py "$fixture/recheck_rk3568_trusted_audit.py"
)
```

## 验收记录及预期输出

各组交叉覆盖，结果不累加。第零批两树共同的 1,210 项输入变为 1,214 项，新增两个选证和评分模块、一个迁移、一个测试文件。[22 个变更路径与前后 SHA-256](SOC_ORDERED_EVIDENCE_2026-12-23_files.tsv)包含发行锁、生产手册，不含本说明和清单本身。

| 组别 | 最终结果 |
|---|---|
| 12 月 22 日原反例的本批严格断言 | 统一基线 3 失败。修复后两份树分别 3 通过，另 9 项不属于此筛选。逐项对照 21 份场景输出 |
| 上轮跨组件严格回归 | 99 通过，0 跳过 |
| 早期边界回放 | 16 通过，覆盖扫描上限、混合时钟、大量前缀、迟到登录、重复起点和多页独立命中 |
| 本次新测试 | 17 通过，含共享规则切包回放 |
| 全后端单元目录 | 桌面树 401 通过，48 项依赖外部帧或客户端而跳过，排除会运行端侧构建的投递参数 1 项 |
| 前端 | 50 文件，422 通过。应用与 e2e 类型检查、生产构建、开发令牌扫描通过 |
| 发行门禁 | 基线自测 6 通过，迁移预检和接口契约通过。实际镜像 146 通过，0 跳过，排除端侧清单和文件审计实帧用例 2 项 |
| 迁移 | 0063 装入种子后升至 0064、0065、0069，设置旧游标和搁置任务，升级到 0070 后重复升级，降至 0063 再升至 0070。各轮保留 2 条观察和原回执，待重算 1，动作和处置发件箱为 0 |

全目录另用独立 PostgreSQL 16 与 Redis 7 临时容器。按上例将临时 PG 口令改为测试约定值 `board_test_only`，连接串同步更新，另建 `board_test` 库，令 `ALERT_GROUP_TEST_PORT` 指向该临时端口，`EDR_REVIEW_FIXTURE_REDIS` 指向临时 Redis 的回环地址和动态端口。在同一后端目录运行以下命令。

```bash
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q --tb=short -rs tests/unit \
  '--deselect=tests/unit/test_ohos_probe_dispatch.py::test_manual_draft_approval_outbox_tls[delivery]'
```

最终镜像和基线实测输出如下。

```text
SOC_BASELINE=de97a5c84d5b5f0da4c5431476bd21ec5d6bf22515e383fe220182d4faaecdbc backend=sha256:3e2e8e655173a01097bedfde8bd691acfec01c2b823ad2220df9437d27964870 frontend=sha256:9d62c722b2e911e144dcf0eb2db6661cba96c8bdba45a8950846253e0aab8087
SOC_MIGRATION_OK 0070_ordered_evidence
SOC_MIGRATION_OK 0070_ordered_evidence
SOC_MIGRATION_OK 0070_ordered_evidence
146 passed, 2 deselected, 1 warning in 32.59s
SOC_IMAGE_PASS de97a5c84d5b5f0da4c5431476bd21ec5d6bf22515e383fe220182d4faaecdbc
```

保留现有 LangGraph 弃用、前端大分包与 Docker 开发参数名称提示。生产令牌扫描通过。前端模拟测试有部分 React 测试环境警告。没有提交、推送或替换现场服务，未改动探针，未编译端侧。本批结果覆盖离线合成回放，不代表实板链路、现场负载或完整产品的检出率。
