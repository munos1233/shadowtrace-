# SOC 第二批返工验收 · 执行证据与迟到改名反证

本次变更基于 P0-0 双树统一后的发行摘要 `8be0b160c37d5c4cd8ea3bbc29561ee63f068c2eedc920392ea4a23c7262ce26`。范围限于 SOC。未操作实板、远端编译机或在线业务库。

## 原始反例

使用 `recheck_soc_field_audit_20261220.py` 的原测试，打开 `SOC_AUDIT_STRICT=1`。执行组共 9 组、27 条观察。改名组另外比较先到齐、先发布再补传两种顺序。三个原测试修复前 2 失败 1 通过。下表的“可复核”表示人工确认模型研判的资格，不表示授权响应，也没有调用实际模型。

| 输入 | 修改前 | 修改后 |
| --- | --- | --- |
| 同进程同代次，写入、执行、已建立 TCP 各隔一秒 | 证实连接，可复核 | 保持，未宣称数据外传 |
| `attemptOnly=true` 且 `success=false` | 证实连接，可复核 | 无成功执行案，执行尝试或失败待核 |
| `exe_identity_matched=false` | 证实连接，可复核 | 无成功执行案，身份冲突待核 |
| `execAttemptOnly=true` 或 `identityConflict=true` | 无案 | 保持 |
| 三步同毫秒，没有可信顺序 | 证实连接，可复核 | 共现，不准入模型 |
| 另一进程写入，文件对象和版本一致 | 独立对象链 | 保持，不推断同一行为人 |
| 同 PID 不同执行代次 | 无案 | 保持 |
| 改名反证先到齐 | 0 个现行案 | 保持 |
| 配对指向另一目标，先发布再补传 | 重算得 0，仍可读 1，完整重建仍残留 | 反证提交后即不可作为现行案读取，增量和完整重建均为 0 |
| 失效配对之外仍有同时段合法写入 | 需核对证据引用 | 同案换证升版，旧配对从现行引用移除 |
| 同一设备其他案件 | 必须保留 | 引用与版本不变 |

## 实现与边界

- [统一否定证据](../backend/app/adapters/ohos_probe/execution_evidence.py)覆盖执行尝试、失败、内核与实时比对标志、采集和观察的启动计数、UID 与可执行路径冲突。兼容旧观察的扁平字段、快照、序列化审计字段和策略理由。否定优先，缺少独立进程证明不等于执行失败。
- [执行修订](../backend/app/adapters/ohos_probe/exec_revision.py)保留租户、设备、启动、观察者、PID、出生计数、代次、路径、事件时刻和来源约束。留存探针首帧在实时比对前可能报告两个匹配标志为假。回放发现直接把所有否定都视作永久撤销会阻止后续合法补证。现要求同一来源更高修订携带独立核验，删除反证字段不能恢复。明确失败与显式撤销仍不能被旧帧或弱修订恢复。新独立执行事实可以重新成案，需重新复核。
- [组案](../backend/app/services/probe_incident_assembler.py)分别记录执行、身份、对象与顺序的判定。没有可信同源序号时不借入库顺序、投递号、字符串 ID 或任意载荷字段推断同毫秒先后。严格有序的连接优先于同时刻连接。有效时间窗仍为每步 60 秒，逆序不能作为正向关系。独立写者、属性变化、改名和迟到套接字归属仍参与关联。
- [模型准入和版本](../backend/app/services/incident_model_review.py)使用关系码、主体码和判定字段，旧案仍可按原算法回查历史版本。列表和详情展示顺序、对象版本与进程核验状态。模型输入仍限于去标识化投影。动作继续绑定原始事件与独立身份，在人工草案、审批和下发前核对最新执行反证，案件关系码不能单独授权动作。
- [配对冲突](../backend/app/services/probe_fact_links.py)按租户、设备、启动、对象、观察者和配对号分区，正反两遍比较 60 秒内不同操作。重复帧不会连锁延长窗口。移至临时目录之外的配对可作为反证，未扩大执行目标范围。[读取侧](../backend/app/services/incident_publication.py)仅在含改名步骤的案件上检查未替代的同配对反证。
- [增量重算](../backend/app/services/correlation_worker.py)用对象索引、分钟分桶和 GIN 引用反查受影响执行。冲突与执行可分别位于原配对两侧各 60 秒，对象召回覆盖前后两个分钟桶，网络仍查相邻分钟。召回后按完整身份和实际时间复核。按设备版本锁先换证，再归档撤销明确失效的引用。局部未取到完整输入不会触发整设备清理。
- [迁移 0065](../backend/migrations/versions/0065_probe_chain_verdict.py)仅将现行探针案件引用的执行观察重新排入持久关联队列。包含已替代执行，保留设备和会话索引，不重发处置，不重放原始告警。已归档历史与旧模型结果保留。已有案件在取得新版判定前不作现行展示。原始观察已经缺失的记录需要从受信备份核查，不能由缺失推断执行成功或强制删除。升级核账见[生产步骤](../infra/production.md)。

## 升级演练

使用冻结的原 0064 中控代码、真实网关接入路径和本机一次性 PostgreSQL 16 生成 5 个旧案，保存一条历史人工复核样例。通过 `pg_dump` 与 `pg_restore` 恢复到独立副本，执行 0065，排空关联队列。正常有序链与同毫秒共现保留，另 3 个失效案撤回，共归档 5 个旧版。旧结论仍引用原版本。重新启动 Python 进程并重复提交全部旧帧，现行案件、证据版本与历史数量均稳定，没有创建动作。另在镜像中验证从空库到 0063、0064、0065，降至 0063 后再升至 0065。

## 本地复验

在仓库的 `soc/` 目录执行。需要 Python 3.11 后端开发依赖和已有的 `pgvector/pgvector:pg16` 镜像。下列命令使用本地一次性数据库，不访问站点数据库。

```bash
export SOC_TEST_PYTHON="${SOC_TEST_PYTHON:-$PWD/backend/.venv/bin/python}"
python3 -B scripts/release_baseline.py
"$SOC_TEST_PYTHON" -B scripts/check_contract_drift.py
bash scripts/check_release_image.sh
```

对应镜像尚未构建时用 `bash scripts/check_release_image.sh --build`。发行锁覆盖 1,194 个输入文件。预期契约检查输出 `Contract drift check passed.`，镜像验收输出 `SOC_IMAGE_PASS` 和下面的摘要。

```text
SOC_BASELINE=b260d69588c66b57a376036a5f117044007f6f0e213bf38181bf0b8795e95602
backend=sha256:302cc12083e5bf5b944cd6e35411ae6a2af586b9ed267c0cb90f05d29abb3505
frontend=sha256:5e603b69c0ea7c4df4b5cc9b219684fcd07d7ef63e9ef93b30a1b6612a4eba8a
```

以下命令单独验证本批 25 项。若本地同时保存了原复审脚本，则额外以严格模式运行 3 项原反例。

```bash
(
  set -eu
  cd backend
  pg=$(docker run --pull=never -d --rm --tmpfs /var/lib/postgresql/data \
    -p 127.0.0.1::5432 -e POSTGRES_PASSWORD=localtest pgvector/pgvector:pg16)
  trap 'docker stop "$pg" >/dev/null' EXIT
  for i in {1..80}; do
    docker exec "$pg" pg_isready -U postgres -h 127.0.0.1 >/dev/null && break
    sleep 0.25
  done
  docker exec "$pg" createdb -U postgres post5_fixture
  docker exec "$pg" psql -U postgres -d post5_fixture -c 'CREATE EXTENSION vector'
  port=$(docker port "$pg" 5432/tcp | cut -d: -f2)
  url="postgresql+asyncpg://postgres:localtest@127.0.0.1:$port/post5_fixture"
  set -- tests/unit/test_probe_chain_verdict.py
  audit=../../docs/release/recheck_soc_field_audit_20261220.py
  if [ -f "$audit" ]; then
    set -- "$@" "$audit::test_chain_delivery" "$audit::test_move_conflict"
  fi
  env -i PATH="$PATH" HOME="$HOME" PYTHONPATH=.:tests/unit:../../docs/release \
    SOC_AUDIT_STRICT=1 EDR_PROBE_TIMELINE_PG_URL="$url" DATABASE_URL="$url" \
    "$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q -s --tb=short "$@"
)
```

预期单独运行得到 `25 passed`。带原反例运行得到 `28 passed`，日志中迟到反证与完整重建均为 `computed/published (0, 0)`。上面的复验已纳入[本批测试](../backend/tests/unit/test_probe_chain_verdict.py)，不依赖探针编译或外部模型。

## 本轮测试记录

| 验收项 | 本机结果 |
| --- | --- |
| 报告中两组原反例和本批新增用例 | 28 通过，原严格模式由 2 失败 1 通过变为 3 通过 |
| 后端单元、原反例、并发发布与撤案重建联合运行 | 388 通过，38 项缺少外部夹具而跳过，排除 1 项需要编译端侧程序的投递测试 |
| 跨域、会话归属、候选、历史修订与其他业务回放 | 129 通过 |
| 既有端侧执行修订与对象帧 | 利用本机存档的 3 条执行帧和 32 条文件链帧，原测试文件 6 项通过，含补证、撤销、恢复、40 次改名链与跨代反例 |
| 前端 | 50 份测试文件，415 项通过。两套 TypeScript 检查及生产构建通过 |
| 发行校验 | 5 项门禁通过，OpenAPI 漂移检查通过。镜像 96 项通过，未运行依赖外部 C++ 清单帧的 1 项 |
| 本机生产配置演练 | 时间线 9 项通过，Compose、Nginx、审计代理、TLS、Redis、授权诊断与恢复均通过 |

各套件有重叠，不将通过数相加。没有编译或修改探针。未验证需另行生成端侧二进制或报文的项目，也未在实板上测试。已有 LangGraph 弃用提示、前端构建大包提示和部分旧文件的 Ruff 风格问题仍存在。实际业务库需要按发行步骤升级，演练没有修改运行中的实例。

## 变更文件

- `soc/backend/app/adapters/ohos_probe/dispatch_policy.py`
- `soc/backend/app/adapters/ohos_probe/exec_revision.py`
- `soc/backend/app/adapters/ohos_probe/execution_evidence.py`
- `soc/backend/app/adapters/ohos_probe/policy_evidence.py`
- `soc/backend/app/adapters/ohos_probe/timeline.py`
- `soc/backend/app/api/v1/incidents.py`
- `soc/backend/app/core/probe_access.py`
- `soc/backend/app/ingestion/probe_telemetry.py`
- `soc/backend/app/services/action_draft_service.py`
- `soc/backend/app/services/auto_investigate_policy.py`
- `soc/backend/app/services/correlation_worker.py`
- `soc/backend/app/services/incident_model_review.py`
- `soc/backend/app/services/incident_publication.py`
- `soc/backend/app/services/pending_activity.py`
- `soc/backend/app/services/probe_fact_links.py`
- `soc/backend/app/services/probe_incident_assembler.py`
- `soc/backend/migrations/versions/0065_probe_chain_verdict.py`
- `soc/backend/tests/unit/test_probe_chain_verdict.py`
- `soc/contracts/openapi/openapi.json`
- `soc/docs/SOC_P0_1_2_CHAIN_VERDICT_2026-12-20.md`
- `soc/frontend/src/pages/IncidentListPage.tsx`
- `soc/frontend/src/services/incidentApi.ts`
- `soc/frontend/tests/pages/IncidentPublication.test.tsx`
- `soc/infra/production.md`
- `soc/infra/release-baseline.sha256`
- `soc/scripts/check_release_image.sh`
- `soc/scripts/release_baseline.py`
