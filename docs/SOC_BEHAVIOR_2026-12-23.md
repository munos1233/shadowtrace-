# SOC 第三批返工 · 行为监测与检测覆盖

按《SOC_BUSINESS_OFFLINE_2026-12-22.md》第 3 节和末表第 3 批复核。仅改动 SOC。两个本地工作树的 1,222 项发行输入逐项一致，新增 5 项。见[40 个发行及配套文件的前后摘要](SOC_BEHAVIOR_2026-12-23_files.tsv)。这份报告、摘要表和[复审脚本](recheck_behavior_20261223.py)独立于发行输入。

起始摘要 `97d576b04538b2b8b236d0f312630de511d8ada8c237734d2aec895b459a775d`

交付摘要 `cd7fd48d4fbc685f2141772ce79cd2cbaa7709f23f5d777ef3285bd579d62117`

## 同一批原例的前后对照

以本机 PostgreSQL 16、Redis 7、原报告合成签发记录及网关夹具回放，未改写原报告脚本。原脚本部分场景只打印观测，原版执行成功也存在漏案。本批另用[跨组件断言](../backend/tests/unit/test_behavior_coverage.py)和[受权接口回放](recheck_behavior_20261223.py)检验结果。分数代表调查优先级，无法单独证明泄露、提权或入侵。

| 输入 | 统一基线 | 最终结果 |
|---|---|---|
| 新设备登录、受限读取 5 万项、向新目标上传 100 MB | 80 | 80，仍需人工复核 |
| 只改为明确不受信目标 | 0 案 | 82，独立规则 |
| 异常登录后向不受信目标上传 | 78 | 92，明确标出信任依据 |
| 同一资源 600 项两次再上传 | 0 案 | 80，4 条评分证据、2 笔累计 1,200 项、1 个资源别名，可能重复 |
| 已知设备普通登录、大量受限读取、大额上传至新目标 | 0 案 | 74，独立待核链 |
| 普通登录、权限变更方向未知、批量读取、上传 | 86 | 78，仍为高风险四步，变更仅加 4 分 |
| 上一行改成异常登录 | 90，四步消失 | 94，四步命中并保留异常事实 |
| 仅在读取、上传分别附 VPN 标签 | 67、59 | 均 90，标明动作不符 |
| 已获准升级、明确拒绝上传 | 均 59 | 均 59，不计上传成功 |
| 早到小量、迟到小量、同一会话号不同实例历史 | 90、90、97 | 90、90、97，保留原有强链和历史偏离 |
| 已办案新增 40 次失败、旧会话补普通登录 | 主线第 1 版 | 主线仍为第 1 版，不丢负责人和时限。不改变命中时只更新背景 |
| 主机 7 组写入、执行、连接共 21 条观察 | 4 案 | 7 案，补齐应用目录、存储目录及 61 秒强对象链 |
| 连接已建立，非全局地址，方向未知或明确出站 | 均 75 | 70、76。测试地址 192.0.2.8 仍为非全局 |
| 仅 SYN_SENT、跨写者对象链无摘要 | 30、55 | 30、55。后者保留独立案件，未放开模型准入 |
| 同应用同规则跨启动、跨代次告警 | 1 组 2 条 | 保留 1 组 2 条，增加 2 次启动、2 个代次、未关闭数和最高风险代表事件 |

## 规则、证据和接入边界

- [规则目录与执行策略](../backend/app/detection/sequences/releases.py)保留原 8 个序列包的标识与摘要，新增 5 个可单独回放的规则。执行策略为第 4 版，案件评分为第 3 版。新增链按组织、账号、会话、签发者或受信域、会话实例和设备指纹隔离。签发来源必须有明确成功结果，时间严格递增，缺失、拒绝、微量和部分成功不计作成功上传。受信业务观察与仅有进程、地址等上下文分开。
- [窗口计算](../backend/app/detection/sequences/transfers.py)使用发生时间排序、二分、前缀和与单调队列。按观察 ID 去重并排除已替代版本，同一对象的不同真实读取可计多次。三步总窗最多 24 小时。累计规则取上传前 30 分钟内、登录后、每笔 1 至 999 项的受限读取，累计达到 1,000 项。单笔至少 1,000 项走独立规则。计数单位是签发源报告的项，资源别名只表示资源。每份证明最多列出最近 1,000 笔，有截断时显式标下界。分档合并重复触发，原始时间线保留有效记录。未将累计量直接与单笔基线比较。
- [基线](../backend/app/services/case_risk.py)只使用本案前 30 天同账号、同域、同设备的其他会话。最近 32 个会话实例各取最后一笔有效读，至少 3 个样本再计算中位数。33 笔集中在单会话的反例只计 1 个样本。签发端登录样本量独立显示。
- 大额上传采用 1 MiB 门槛。已知设备向新目标和信任未知目标的大额传输分别待核。未知目标对照为 62 分。明确不受信目标独立加 14 分，首次目的地加 12 分。二者可由 `destination_trust` 与 `destination_new` 分别声明。显式受信目标不触发上述新增传输规则，原有异常登录关联仍可保留。异地、新设备和位置例外分别解释。
- [签发契约](../backend/app/audit_export/contract.py)与[生产端适配](../backend/app/audit_export/producer.py)增加可选权限方向和级别。普通及异常登录均可形成权限变化、批量读取、成功传输链。收回和降低不参与加分。授予或提升加 12 分，管理级再加 5 分。方向未知仅计变更。四步规则允许相邻间隔一天、总跨度两天。单条权限变化不会触发处置。
- [例外归因](../backend/app/ingestion/audit_sources.py)沿用签发方授权清单。位置例外只解释登录异常，共享设备只解释设备新颖度，仍可按数据行为调查。导出需声明 `authorized_export`、`task_id` 及 `exception_scope` 中的审批、任务、动作、目标、起止时间，左闭右开且最长一天。新任务的备份和升级同样匹配。兼容已获准旧源无任务字段的单条签发备份与升级，标记 `signed_record`，不扩散到整个会话。审批真实性依赖签发方，SOC 未另接外部审批库。
- [旧投影解释](../backend/app/services/audit_interpretation.py)按批核对保留的来源、版本与身份，只改内存副本。缺失原始受信来源时无法恢复原投影遗漏的语义。累计候选冻结贡献观察 ID 与修订，支持在消费者重算前识别失效引用。旧版只增加别名和解释字段时保留人工结论。关键依据变更仍归档旧版、转复核。
- [主机组案](../backend/app/services/probe_incident_assembler.py)保留临时目录 60 秒快速路径。新增 [OH 路径分类](../backend/app/adapters/ohos_probe/file_scope.py)，对应用和存储目录、延迟执行要求完整对象与版本、相同启动和观察者、执行快照，写入到执行最多 5 分钟。实际连接仍限定 60 秒。按路径和对象检查迟到替换、删除、改名反证。实测 300 秒成立，301 秒、版本冲突、仅同名均不成立。跨写者还须内核写者、独立代次、双侧版本绑定摘要一致和已证实连接，才准入受限模型复核。模型只见脱敏证据，写者与执行者不能据此合并。
- [案件详情](../frontend/src/pages/IncidentDetailPage.tsx)展示计数、信任、权限方向及例外理由。资源和目的地按组织与签发域生成别名，沿用设备授权。实测两个别名各查到 1 案，原文检索为 0。撤权后两者均为 0，详情返回 404。未授权导出例外返回 403。告警分组只统计已保存的完整身份，历史快照缺字段不猜测代次，分组不能整组处置。

## 上线与测试结论

[迁移 0072](../backend/migrations/versions/0072_behavior_coverage.py)安排历史审计会话及主机执行观察重算，重置影子游标，沿用已有持久队列。先在数据库副本估算队列体量，按[生产升级说明](../infra/production.md)冻结写入与处置、备份、迁移和排空，核对旧风险版本、待处理、重试、未复核执行均归零。旧候选、案件历史和回执需保留。此处只验证一次性本地数据库，未部署或变更业务库，未操作探针或远端。

| 验证组 | 结果 |
|---|---|
| 本批与前两批联合断言 | 38 通过 |
| 原报告场景 | 9 通过，另 3 项未选。交接与搜索另跑 |
| 受信签名、授权、权限修订、容量和原交接搜索 | 4 通过。999 项不成案，1,000 项成案，1,500 笔显示下界。倒序加整批重复得到相同证据 |
| 既有跨组件回放、旧轮次反例 | 99 通过、16 通过 |
| 后端全目录 | 422 通过，48 项缺端侧或 Linux 夹具跳过，1 个依赖探针交互程序的 delivery 场景排除 |
| 前端 | 50 个文件、425 项通过，类型检查、生产构建和开发令牌检查通过 |
| 本机发行镜像 | 167 通过，排除 2 个需端侧夹具的测试。旧库升级、重复升级、回退到 0063 后再升级均通过 |
| 发行核对 | 两树逐文件摘要与执行位、迁移单头、OpenAPI 漂移和 Git 空白检查通过 |

各组有重叠，不合计。合成回放只能验证列出的输入。没有统计真实用户误报率、实际泄露检出率或生产吞吐。原有前端分包大小、Docker 参数名与 LangGraph 弃用警告仍在。Ruff 对两份历史事件模块仍有 20 处行宽提示，修改前为 23 处。未把探针夹具相关项计作通过。

## 本地复验

从仓库根目录执行，Python 使用已安装中控开发依赖的 3.11 环境。SOC_PEER 指向另一树的 soc 目录。原复审脚本与夹具从复审工作树的 docs/release 读取。在没有这些夹具的桌面树执行时，将 SOC_REVIEW_FIXTURES 指向含有原脚本的绝对目录。下面的 PG 实例为一次性测试专用，不能换成使用中的数据库。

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
export SOC_DEC22_SCALE=1
SOC_DEC22_STRICT=1 "$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -qs --tb=short \
  "$fixture/recheck_soc_business_20261222.py" \
  -k 'late_anchor or extra_context or queue_coverage or queue_paging_change or late_predecessor or host_story or process_alert_grouping or priority_matrix or reused_session_baseline'
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q --tb=short tests/unit/test_behavior_coverage.py tests/unit/test_case_continuity.py tests/unit/test_ordered_evidence.py
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q --tb=short \
  ../docs/recheck_behavior_20261223.py "$fixture/recheck_soc_business_20261222.py::test_handoff_clock_and_search"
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

全目录测试用另一组一次性 PostgreSQL 16 与 Redis 7 容器。在仓库根目录执行。

```bash
(
root=$PWD
fixture=${SOC_REVIEW_FIXTURES:-$root/docs/release}
set -eu
cid=$(docker run --pull=never --rm -d --tmpfs /var/lib/postgresql/data -e POSTGRES_PASSWORD=board_test_only -p 127.0.0.1::5432 pgvector/pgvector:pg16)
trap 'docker stop -t 2 "$cid" >/dev/null' EXIT
rid=$(docker run --pull=never --rm -d --tmpfs /data -p 127.0.0.1::6379 redis:7)
trap 'docker stop -t 2 "$cid" "$rid" >/dev/null' EXIT
until docker exec "$cid" pg_isready -h 127.0.0.1 -U postgres >/dev/null; do sleep .3; done
docker exec "$cid" createdb -U postgres board_test
docker exec "$cid" createdb -U postgres post5_fixture
docker exec "$cid" psql -U postgres -d post5_fixture -c 'CREATE EXTENSION vector'
port=$(docker port "$cid" 5432/tcp | cut -d: -f2)
export ALERT_GROUP_TEST_PORT=$port EDR_REVIEW_FIXTURE_REDIS=redis://127.0.0.1:$(docker port "$rid" 6379/tcp | cut -d: -f2)/0
export SOC_TEST_PYTHON
cd "$root/soc/backend"
export PYTHONPATH=".:tests/unit:$fixture" PYTHONDONTWRITEBYTECODE=1
export DATABASE_URL="postgresql+asyncpg://postgres:board_test_only@127.0.0.1:$port/post5_fixture"
export EDR_PROBE_TIMELINE_PG_URL="$DATABASE_URL" EDR_OBSERVATION_PG_URL="$DATABASE_URL"
export EDR_PROBE_DISPATCH_PG_URL="$DATABASE_URL" EDR_P0_3_PG_URL="$DATABASE_URL"
export EDR_RK_RECHECK_PRIVATE=temp-pg EDR_FLEET_FIXTURES="$fixture"
export SOC_AUDIT_STRICT=1 SOC_DEC22_SCALE=1
unset SOC_DEC22_STRICT
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q --tb=short -rs tests/unit \
  '--deselect=tests/unit/test_ohos_probe_dispatch.py::test_manual_draft_approval_outbox_tls[delivery]'
)
```

### 镜像验收实测

重建时镜像 ID 与耗时可以变化，发行输入摘要和迁移版本应一致。

```text
SOC_BASELINE=cd7fd48d4fbc685f2141772ce79cd2cbaa7709f23f5d777ef3285bd579d62117 backend=sha256:fcf9e2d3810447ab8db5630d86ba64fcf985cd20c844495575fd4b250f49bb4a frontend=sha256:24bef2cda676223ceac4c830e4d3d34f4f4c692b25d8b358557b88282434d688
SOC_MIGRATION_OK 0063_probe_file_path
SOC_MIGRATION_OK 0064_cross_session
SOC_MIGRATION_OK 0065_probe_chain_verdict
SOC_MIGRATION_OK 0069_investigation_queue
SOC_MIGRATION_OK 0070_ordered_evidence
SOC_MIGRATION_OK 0071_case_continuity
SOC_MIGRATION_OK 0072_behavior_coverage
SOC_MIGRATION_OK 0072_behavior_coverage
SOC_MIGRATION_OK 0063_probe_file_path
SOC_MIGRATION_OK 0072_behavior_coverage
167 passed, 2 deselected, 1 warning in 47.60s
SOC_IMAGE_PASS cd7fd48d4fbc685f2141772ce79cd2cbaa7709f23f5d777ef3285bd579d62117
```
