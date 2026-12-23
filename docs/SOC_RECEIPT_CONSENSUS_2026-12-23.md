# 中控第一批返工 · 执行回执与当前效果

本批处理五批返工后独立业务复审的 P0-1 和 P0-3。复审编号沿用 2026-12-23 报告。本批没有处理通用风险版本刷新、主机链重算等其他批次事项。

[逐文件摘要清单](SOC_RECEIPT_CONSENSUS_2026-12-23_files.tsv) · [回执归并](../backend/app/adapters/ohos_probe/receipt_consensus.py) · [网络快照](../backend/app/adapters/ohos_probe/network_evidence.py) · [历史纠正](../backend/app/adapters/ohos_probe/repair_receipts.py) · [跨组件断言](../backend/tests/unit/test_receipt_consensus.py)

## 原反例前后对照

以下使用同一份离线审查样本分别在原始统一基线和本批基线上运行。网关接收的是本地合成回执，没有实际执行进程终止或系统隔离。

| 输入 | 修改前 | 修改后 |
|---|---|---|
| 隔离在 T 执行，T+1 秒匹配命令读回，T+9 秒能力状态仍隔离 | 当前有效 | 当前有效，正控保留 |
| 同一命令读回，T+9 秒双栈不可用、恢复中 | 当前有效 | 待复核，不能作为有效证明 |
| 同一命令读回，T+9 秒已解除 | 目录显示已解除，回执仍有效，独立复核人办结成功 | 执行时成功仍保留，当前效果未通过，办结 HTTP 409 |
| 同一命令先报成功再报失败 | 回执查询未知，发件箱确认，动作、任务成功 | 发件箱停止投递，执行结论、动作、任务均未知，当前成功证明清除 |
| 先报失败再报成功 | 回执查询未知，发件箱、动作、任务失败 | 同上，两个方向完全一致 |
| 已经办结的要求处置类调查出现命令反证 | 原办结记录缺少后续纠正 | 在原调查版本追加重开修订，保留原责任人、处置对象与复核要求 |
| 旧办结依据仅有命令时序 | 无法核对办结依据是否包含当时双栈状态 | 历史工具列为需复核，保留旧结论，不依据今天的状态推断当时失败 |

隔离效果在独立复核流程中验证，`resolved` 仅代表调查办结。设备动作是否成功、当前效果、证据能否使用和底层事件状态仍然分开。

## 改动与边界

1. [操作目录](../backend/app/adapters/ohos_probe/operation_catalog.py)和[回执接口](../backend/app/api/v1/connectors.py)共用网络快照核验。核对连接、新鲜心跳、时钟、双栈、SOC 通道、恢复标记、方向、命令和时间。相反状态不能证明当前有效。能力快照本身不能替代同命令读回。保留只读查询的独立准入条件。
2. [发包领取](../backend/app/adapters/ohos_probe/dispatch.py)把启动实例与同设备网络操作代次保存在中控命令记录，沿用现有目标代次锁，不改设备报文。新命令在启动实例变化、代次被后来操作替代或证明缺失时不再沿用旧效果。旧命令没有保存的代次不能补造，在线仍须满足可信读回和网络快照双重条件。旧办结记录由独立纠正工具筛查。
3. 接收、查询、取证登记、下载校验和历史纠正共用按设备与命令归并的结果。重复投递不重复执行。相同交付号重复出现不同结果时用稳定变体键保留证据。首个冲突按原事务追加未知回执、更新投影、撤销自动成功证明。设备 ACK 表示已经持久化。冲突不重发、不逆向执行、不自动恢复业务流程。
4. [纠正逻辑](../backend/app/adapters/ohos_probe/receipt_correction.py)只撤回本命令拥有的自动结果。已替换、回滚、人工裁决以及其他任务的记录受保护。人工结果与设备互斥证据可以并存，人工结论不能让冲突回执变成当前效果证明。原始回执、执行时间和既有调查日志不改写。
5. IOC 只允许同设备、同事件、同命令、同目标的单步版本补证。将旧测试里的目标摘要不一致和仅缺少版本拆成两个独立回归。前者冻结自动信任，需重新审批全量替换。后者仍支持重启后补证。旧命令冲突不会覆盖已经由后续命令确认的新基线。
6. [事件详情](../frontend/src/components/event/ProbeExecutionPanel.tsx)与[命令页](../frontend/src/pages/CommandOutboxPage.tsx)显示冲突和网络复核理由，区分命令读回与能力快照的时刻。既有调查日志中的结果只说明记录时的判断。

## 历史数据处理

[0074 迁移](../backend/migrations/versions/0074_receipt_consensus.py)为已办调查增加按租户与命令反查的部分索引。升级不自动改写业务结论。建议在备份、还原验证和维护窗口内建索引，大表需评估写入等待。数据纠正必须使用对应版本的后端和目标数据库配置，先在副本演练。

在 `soc/backend` 的已配置运行环境中执行。以下为**运维命令**，本轮仅在临时数据库使用。预览输出仅包含计数、命令号、冲突标记与调查数量，输出仍需按运维数据保护。

```bash
python -m app.db.release_migration --check
python -m app.db.release_migration --upgrade
python -m app.adapters.ohos_probe.repair_receipts --limit 100
python -m app.adapters.ohos_probe.repair_receipts --all --limit 100
```

预期迁移头为 `0074_receipt_consensus`。`preview` 对业务记录只读。核对 `affected` 及冲突所涉动作、已办调查和人工裁决后，再按部署流程执行应用。未决事务、销毁归档和无上游命令关系的孤立回执不能被推断为成功。

```bash
python -m app.adapters.ohos_probe.repair_receipts --apply --all --limit 100
python -m app.adapters.ohos_probe.repair_receipts --all --limit 100
```

- 每页 1 至 500 个已领取命令，按命令号推进。单命令单事务，写时复核当前状态。`--after` 接上一页输出的 `next`，末页为 `null`。中断时从最后完整页恢复，也可以从头重跑。运行期间若仍有写入，应最后从头核对。
- `conflicts` 是仍有原始证据矛盾的命令数。纠正后仍能看到原始矛盾。相同输入再次预览应为 `projections=0`、`investigations=0`、`affected=[]`。不要通过删除原始回执把冲突计数改成零。
- 工具不会连接探针、创建动作、执行自动重试或建立审批。重算摘要写入数据库日志。已打开的页面需重新读取。人工处置、已回滚或已被替代的历史动作保持原决策，建议单独复核。结构降级只移除索引，业务数据恢复依靠同一时点的备份。
- 合成历史回放使用两个相反顺序的旧命令和一个等价重传对照。预览不改动作。每页 1 条应用首批，释放数据库连接池后续跑，累计纠正 2 个命令。原始归档 6 条全保留。再次应用新增纠正 0 条。旧网络办结与迟到反证还分别验证了调查重开及保留责任人。

## 本地复验

在仓库根使用已有后端虚拟环境，`SOC_TEST_PYTHON` 指向其 Python 解释器，`SOC_PEER` 指向另一份工作树的 `soc` 目录。门禁只对新建的隔离库执行升级和降级，不应将其测试变量指向业务数据库。

```bash
python3 -B soc/scripts/release_baseline.py --peer "$SOC_PEER"
bash soc/scripts/check_release_image.sh --build
(cd soc/frontend && pnpm typecheck && pnpm exec vitest run --maxWorkers=2 --minWorkers=1)
```

单独运行本批数据库用例时，将 `EDR_PROBE_TIMELINE_PG_URL` 设置为已有 vector 扩展的隔离 PostgreSQL 异步连接串。没有该变量时用例会跳过，不能作为验收。跨组件回放还需要 `EDR_PROBE_DISPATCH_PG_URL`、`OH_ROOT` 及本机仓库既有的测试夹具。

```bash
cd soc/backend
PYTHONPATH=.:tests/unit "$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q -rs \
  tests/unit/test_receipt_consensus.py tests/unit/test_soc_operations.py \
  tests/unit/test_ohos_probe_dispatch.py tests/unit/test_ohos_probe_ioc_consistency.py \
  tests/unit/test_ohos_probe_operation_catalog.py
```

### 验收记录


本次最终验收补充

- 统一基线输入摘要为 1b348aa97a78559b9446622116044d9ac1f30c7bbebfbbb058af0d01ccc946f，当前中控工作树产品输入摘要为 33a4a5cc2b4a1c9e148b739053f76403351afb3315d8f14afe565ee46c4ea947。清单 1229 项增至 1235 项，增加内容仅属于中控本批改动及其测试、发布门禁。
- 后端单元和跨组件回归 446 passed，47 skipped。跳过项是没有端侧 C++ 帧或专用写入器夹具的既有测试，不代表本批失败。收据共识、操作目录、历史纠正、SOC 操作、派发和 IOC 一致性组合为 123 passed。严格审查样例为 3 passed，设备回执与网络效果严格样例为 12 passed。
- 端侧处置回执夹具和临时 PostgreSQL 接收链为 19 passed。它覆盖重复投递幂等、冲突归档、失败回滚、文件证据目录和执行回执状态。
- 发布镜像门禁构建两份本地镜像成功，镜像脚本为 188 passed、2 deselected，迁移重复升级与降级、历史预览和幂等应用均通过。前端 TypeScript 检查通过，Vitest 为 51 个文件、430 passed。
- 关联回放曾在同一数据库并行运行时出现两个零结果。原因是不同 schema 仍共享 PostgreSQL 事务 advisory lock。使用同一数据库串行隔离后，99 passed。该保护不能删除，否则会发生重复消费和案件竞态。生产验收应为每个回放进程使用独立数据库，或串行执行消费 worker。
- 设备端没有重新编译、部署、连接或修改。本批不宣称板端执行成功，只验证了 SOC 本地合成回执链和既有端侧夹具。
- 历史纠正工具只在临时数据库演练。生产执行前必须备份、预览 affected 和 conflicts、核对人工裁决，再在维护窗口逐页应用并从头复核。真实网络状态不能反推旧时刻状态，缺少历史证明的旧结论会标记为需复核。
