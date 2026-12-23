# SOC 第四批返工与本地验收

依据《SOC_BUSINESS_OFFLINE_2026-12-22.md》第 4、5 节和第四批验收项。使用当前工作树和本地桌面树，单组织、单活网关，PostgreSQL 16、Redis 7。仅改中控及中控回放。现场服务、真实设备和探针构建均未参与。

两树起点为 `cd7fd48d4fbc685f2141772ce79cd2cbaa7709f23f5d777ef3285bd579d62117`，共 1,222 项。交付为 `1b348aa97a78559b9446622116044d9ac1f30c7bbebfbbb058af0d01ccc946f8`，共 1,229 项。[37 个发行及配套文件的前后摘要](SOC_OPERATIONS_2026-12-23_files.tsv)包含生产说明和发行锁。报告、摘要表、复审树中两份外部回放脚本独立于发行输入。

## 原反例

| 验证场景 | 返工前 | 返工后 |
|---|---|---|
| 允许读取 board，网关会话缓存为空，库中有历史命令 | 0 台 | 1 台离线，显示最近存档时间。另测仅注册、无可见历史的设备显示未接入 |
| 150 个命令，断开后重新建数据库连接 | 只能列 128 个，最早一条只能按编号查 | 默认 128 + 22，完整顺序断言通过。待执行和已归档记录按同一命令去重 |
| 同设备同命令的重复投递与迟到冲突 | 一页以外无法连续核对 | 重复不增总数，冲突为未知，按命令、按事件与列表的核验一致。翻页期间插入反证，首页和下一页旧游标均返回 409 |
| 已领取后升级，原人马上领回 | 200 | 409。可指定其他具备全部涉案设备调查权的人员，撤权后不能领取。交接不延后期限 |
| 复核、办结理由均只写句点 | 200、200 | 两次均为 422。接手人使用完整依据可以办结。旧版仍能分页查询原调查人，撤权后历史不可读 |
| 后续读回相对回执早 15 秒、晚 1 秒、晚 50 秒，展示时刻为回执后 2 秒 | 三个均认定有效 | 只有晚 1 秒有效。等时、时间缺失、时钟异常、离线及冲突也不能证明持续生效 |
| 批量影子推进、孤立故障和重启 | 主要依靠直接查询数据库，晚到项可能落在旧游标之前 | 影子失败保留观察 ID。强制每轮 1 个增量起点、线上与影子各故障一次，重建连接后补齐候选、游标推进、待办和重试清零 |
| 原案件列表 3,000 案，预热后 5 次请求中位数 | 60.39 ms | 60.39 ms。较早两次分别为 59.67、63.38 ms。未证明性能显著改善 |

3,000 案使用同一授权账号、首页 20 项。最终版本单独运行的五次耗时为 [59.72, 60.39, 59.23, 66.79, 61.41] ms。在镜像门禁和全目录测试也运行时，中位数 75.69 ms，单次最大 373.46 ms。该组有同机资源竞争，不能据此推断生产 P95。

[定向回归](../backend/tests/unit/test_soc_operations.py)中混入另一设备 3,000 个命令，以及两台设备各自的采集缺口。授权设备 150 个不同命令，含同一时刻排序、重复和冲突投递。每页 17 个，9 页无重复、遗漏或越权，读出授权设备的 Audit 丢失 7 条。工作树各页用时为 13.64、12.15、14.34、8.38、6.04、4.62、4.32、4.10、6.38 ms。用时包含 Python 服务与本地 PostgreSQL，未包含公网、浏览器与真实设备。7 条是合成输入中的内核缺口，分页遗漏为 0。结果仅适用于本地样本。

## 实现与边界

- [设备及回执](../backend/app/api/v1/connectors.py)从授权注册设备补齐缺席的会话，按设备和来源索引读最近收件，保留表内快照和回执的时间依据。无存档不能证明设备从未连接过。没有实时连接时不从历史数据恢复下发资格。旧表按设备 ID 存储，沿用单组织部署，不能跨组织复用设备 ID。
- [命令分页](../backend/app/services/receipt_page.py)以最新回执提交时间、命令 ID 倒序，同一命令无回执时采用待执行记录创建时间。每页同一数据库快照，先选命令，再取本页全部交付记录。浏览器每页 20，接口 1 至 128。first、next 绑定设备、组织、操作者和归档版本，每次请求重新授权。版本冲突要求刷新。总数和版本计算仍需聚合同设备历史元数据，单个命令的交付数也影响查询成本。大库需另测执行计划和翻页时延。
- [交接与办结](../backend/app/services/incident_work.py)沿用案件锁、证据版本、工作修订号和设备调查范围。无负责人时的优先级升级允许首次领取。已分派升级禁止原负责人直接领回。除领取外依据至少 4 个文字或数字，只能过滤空洞格式，不能替代业务审核。页面要求选择无需处置、风险接受或要求处置。兼容旧客户端文字复核并标记 legacy。启用 independent_review 时高危、紧急案由另一位调查员办结，默认关闭。
- 处置引用必须能从当前版本主证据关联到同一设备的事件、outbox、动作和审批轮次。要求处置类在办结时重查审批绑定、已领取、确认写回、冲突及后续效果。释放换人不能静默取消处置要求。交付前追加交接反例，复现同名 UPDATE_WATCH_DIRS 可将新增改成移除。现用已审批参数归一化后与出站内容核对，交接沿用方向和目录摘要。反向、换目录均返回 409，重新审批相同方向和目录可继续复核。仅对主机隔离、解除及监听调整校验持续效果。普通查询、取证和 inbox 副本操作只可作为记录。取证状态按权限显示，不自动下发指令、不自动关闭事件。历史记录展示当时摘要，最新状态从关联回执重新读取。
- [读回判断](../backend/app/adapters/ohos_probe/receipt_view.py)区分原执行结果、后续复核、证据和事件状态。设备缺执行时钟时不使用 SOC 接收时间补造。现有协议没有可靠的独立复核序号，展示序号缺失。按原命令或绑定目标、严格后继时间、实时连接和新鲜心跳校验。此判断只能证明收到更晚的样本，无法证明独立复核次数。历史版本已用收件时间填补且缺少标记的记录无法追溯还原。
- [积压诊断](../backend/app/services/correlation_health.py)按组织读收件、成功投影、线上关联和当前留存案件的最近更新时间，各自给出距快照年龄。各阶段没有一一对应关系，时钟差不能推算丢失量。区分就绪、退避、定时、迁移存量、投影重试、死信和影子积压。设备页手动读取，管理员还需全设备读权和 ops。公开存活检查不暴露运营数据。
- [消费与补算](../backend/app/services/correlation_worker.py)保留线上每批 64、事务互斥、失效检查、二分隔离和重试。工作线程每条规则每轮最多取 256 个连续增量起点，另核对本轮就绪和最多 64 个影子重试 ID。额外召回不推进连续游标。完整关联窗口与迟到更正链保持原样，因此增量条数预算不等同于固定时间上限。重试表按观察 ID 去重，随观察回收。长期故障时应监控待补量及留存期限。
- [迁移 0073](../backend/migrations/versions/0073_soc_operations.py)保留原案件、日志、队列和命令。升级前存量按迁移时刻开始计龄，无法还原精确原始等待时长。普通建索引可能阻塞写入，上线前需要用实际数据副本测算窗口与空间，按[生产说明](../infra/production.md)冻结写入、备份和验证。未升级现场数据库。

## 回放说明

先运行原脚本取得基线。复审树 `docs/release/recheck_soc_business_20261222.py` 和 `docs/release/recheck_soc_field_audit_20261220.py` 中原先要求原负责人领回返回 200 的断言改为 409，再切换有权限的操作者继续复核。增加对句点理由、完整 150 条顺序、时钟结论、旧版本日志和撤权的断言。原有文件隔离与主机隔离单测过去没有执行时间，保留缺失时间为未知的反例，另用有明确时间的有效样本验证正例。


## 测试结论

| 本地验收 | 实测 |
|---|---|
| 12 月 22 日业务复审全套，严格断言与规模开关均启用 | 12 项通过 |
| 第四批定向回归及桌面树复验 | 当前树 8 项通过，桌面树连同回执一致性共 9 项通过 |
| 跨组件、历史重放、行为补充 | 分别 99、16、3 项通过 |
| 后端 tests/unit | 430 通过，48 跳过，1 项未选 |
| 前端 | 51 个文件、429 项通过，类型检查、生产构建及开发令牌扫描通过 |
| 发行镜像 | 175 项通过，2 项未选，验证旧库升级、降级回放、二次升级和镜像身份 |
| 发行文件及 API | 两树双向摘要相同，37 份改动逐个比对，OpenAPI 契约校验通过 |

各组覆盖有重叠，不合并计数。没有运行需要生成探针 C++ 帧或客户端的用例。后端未选项为人工草案的 delivery 分支，镜像另排除清单跨端重启与文件审计回放。仅使用合成数据和本地镜像。未连接设备，未验证现场时钟、生产规模数据库或多网关部署。前端存在大包提示，LangGraph 存在弃用预告。对本批 20 个 Python 文件与改动前逐行对照，Ruff 未发现新增诊断，仍有 110 个历史长行及 1 个历史 B023。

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
(cd soc && "$SOC_TEST_PYTHON" -B scripts/check_contract_drift.py)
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
  -k 'late_anchor or extra_context or queue_coverage or queue_paging_change or late_predecessor or host_story or process_alert_grouping or priority_matrix or reused_session_baseline or receipt_pages or handoff_clock_and_search or case_queue_scale'
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q --tb=short tests/unit/test_soc_operations.py
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q --tb=short \
  ../docs/recheck_behavior_20261223.py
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

```text
SOC_BASELINE=1b348aa97a78559b9446622116044d9ac1f30c7bbebfbbb058af0d01ccc946f8 backend=sha256:c8fe18e97e027e2ef37ca796ea247529c4f2c5ce2642d05645d69402074a7c00 frontend=sha256:b1021a44e800d9c6ce7cd8a17922478c3bf743eff77757a700658b7005a3e9b3
SOC_MIGRATION_OK 0063_probe_file_path
SOC_MIGRATION_OK 0064_cross_session
SOC_MIGRATION_OK 0065_probe_chain_verdict
SOC_MIGRATION_OK 0069_investigation_queue
SOC_MIGRATION_OK 0070_ordered_evidence
SOC_MIGRATION_OK 0071_case_continuity
SOC_MIGRATION_OK 0072_behavior_coverage
SOC_MIGRATION_OK 0073_soc_operations
SOC_MIGRATION_OK 0073_soc_operations
SOC_MIGRATION_OK 0063_probe_file_path
SOC_MIGRATION_OK 0073_soc_operations
175 passed, 2 deselected, 1 warning in 48.37s
SOC_IMAGE_PASS 1b348aa97a78559b9446622116044d9ac1f30c7bbebfbbb058af0d01ccc946f8
```
