# 中控第二、三批返工验收记录

对应 2026-12-23 独立业务复审的 P0-2、相关背景重开反例和 P0-4。改动限定在 SOC。基线从 `33a4a5cc2b4a1c9e148b739053f76403351afb3315d8f14afe565ee46c4ea947` 更新至 `89023b2b6697625d25ea932a1fcb0f44b5bca2fea661f6f37c5fe5eebf6d358f`。共 26 个发行输入有差异，另更新发行锁。见[逐文件摘要](SOC_INVESTIGATION_RECONCILIATION_2026-12-23_files.tsv)。

## 复审反例与结果

| 场景 | 上次实测 | 本次本地回放 |
| --- | --- | --- |
| 危急告警要求隔离，命令仍在途，风险同值刷新 | 第一次刷新版本 1 变 2，修订归零，改成无需处置后可办结 | 连续 100 次刷新、普通行变更、连接池重建后仍为版本 1、修订 2，义务仍在。直接办结、改为无需处置、旧式无结论复核均返回 409 |
| 真实更正、升级换人、有效回执 | 旧版只传递部分工作信息 | 接手人跨更正保留，原负责人不能抢领。缺读回返回 409，补齐后并发办结只成功一次，另一次返回 409 |
| 40 条较早的零字节部分上传 | 从 3 步增至 43 步并重开 | 3 步、90 分、版本 1、已办结，40 项保留在背景 |
| 已知可信目的地 2 字节传输、另一会话读取 10 项 | 前者增至 4 步，后者仅解释统计变化，两者均重开 | 独立回放均保持 3 步、90 分和已办结。读取样本数从 0 更新到 1 |
| 主机 39 条基础事实再补 9 条 | 初始 11 案，增量留 7 案，当时整批推导 2 案，5 个差异案仍可研判 | 初始 11 案，增量、单批、乱序、逐条和历史重算都保留相同的 3 案。工作台和模型准入没有额外旧案 |
| 旧库模拟消费遗漏 | 旧案可能长期存活 | 保留 11 案直接写入 9 条反证，预览列出 8 项差异，回滚后仍有 11 案。应用后 3 案，重复应用差异为 0，旧复核与撤案理由可查 |
| 同一对象 33 次可核实属性变化 | 实时元数据上限可能使结果不完整 | 超过 32 次后将相关执行持久化续算。旧案暂不进入工作台及模型，释放连接池后恢复，36 条观察进入完整证据，重建不继续换版 |

保留的是 `denial`、`staged`、`zero`。失败的后续写入没有覆盖先前成功写入。撤回其余 8 个旧案时，4 组存在对象、版本或删除等反证，4 组缺少必要证明，后者进入 `object_unknown` 待核。保留 `zero` 沿用已建立连接的原判定，端口为 0 不能证明具体目的服务，连接也不能证明内容外传。该样例未新增外传结论。

## 实现与取舍

- [风险更新](../backend/app/services/event_service.py)、[证据版本](../backend/app/db/investigation_schema.py)和[人工调查](../backend/app/services/incident_work.py)分别管理普通行版本、主证据版本、人工修订。严重等级、主身份、原始证据和最终裁决等变化会使旧判断失效。同级分值或置信度单独变化只更新风险记录。
- 处置义务以租户和命令为键，冻结事件、设备、动作、审批号、轮次、操作及目标摘要。办结时重新校验本版主证据、审批、执行回执和持续效果。合案继承义务，撤案后独立告警重新承接。多条义务须全部验证。同一目标重新审批须明确引用新命令，保留替换记录。不同目标须明确变更，不能借旧命令办结。
- [工作台](../frontend/src/components/IncidentWorkPanel.tsx)展示待核命令和豁免记录。要求豁免者具备对应设备调查和处置授权，同时独立于原要求人和当前负责人，必须引用本版主证据并填写原因。豁免只解除指定办理要求，不撤销设备操作，也不自动办结。未分类旧客户端复核只能留档。[迟到回执](../backend/app/adapters/ohos_probe/receipt_correction.py)推翻执行证明时恢复义务并保留交接信息。
- [跨域案件](../backend/app/services/cross_domain_case.py)保留触发、选中、累计读取支持及实际计分引用。小量读取只有在同一动作、对象类别、资源和任务条件已有大额证据时才可转背景。独立的批量读取仍在主链。背景解释字段变化不重开，关键来源修订即使分值不变仍重新复核。原脚本的 `normal` 改变选证、`noop` 上报新的主来源修订，二者仍换版。相同投递重传保持幂等。
- [关联消费](../backend/app/services/correlation_worker.py)沿已有对象、路径、进程代次索引取证。[组案](../backend/app/services/probe_incident_assembler.py)只对本轮完整覆盖的执行或全量范围进行差集校验。范围时钟负责并发仲裁，展示版本按案件单独递进。先发布缺外联版本再补齐外联时会多留一次真实发布历史，不能为了跨库数字相等而删掉旧修订。没有人工工作记录的案件仍显示待领取。对单个历史的双投、重启、两次重建均核对版本稳定性。
- 原始观察、旧模型结论及人工记录保留。失效和待续算案件不能用作当前研判或办理依据，既有设备动作不会被历史重算逆向执行。

## 历史纠正与回退

在备份还原副本先演练，安排维护窗口再处理部署库。升级需要修改表、回填旧证据版本、恢复未完成义务、创建索引和触发器。大库需评估锁等待和空间。先升级数据库再切换服务，不要让旧写入器与新版混跑。以下在已配置环境的 `soc/backend` 执行。本轮仅操作临时库。

```bash
python -m app.db.release_migration --check
python -m app.db.release_migration --upgrade
python -m app.adapters.ohos_probe.repair_receipts --all --limit 100
```

预期迁移头为 `0075_investigation`。此前尚未修订的回执按[第一批流程](SOC_RECEIPT_CONSENSUS_2026-12-23.md)先确认和纠正。然后对指定租户按主机、业务账号、人工工作记录顺序核对。后一步要在上一步应用后重新预览。

```bash
python -m app.services.repair_investigations --tenant "$SOC_TENANT" --family probe --all --limit 20
python -m app.services.repair_investigations --tenant "$SOC_TENANT" --family cross --all --limit 20
python -m app.services.repair_investigations --tenant "$SOC_TENANT" --family work --all --limit 20
```

[纠正工具](../backend/app/services/repair_investigations.py)默认在隔离事务内模拟写入并回滚，需要写权限并获取锁。检查 `affected`、`blocked` 和 `next`，保护输出中的范围键。每页限制 1 至 100 个范围，单个大设备或账号会读取其全部相关历史，页大小不限制单个范围的内存需求。省略 `--all` 可逐页处理，传 `--after "$CURSOR"` 续跑。确认目标后对同一条命令加 `--apply`，每个范围独立提交。重跑时从头核对，完整数据的期望为 `affected=[]`、`blocked=[]`、末页 `next=null`。

无法解码的业务观察令整个账号回滚，其他范围继续处理。进程以 2 退出并返回首个异常观察编号。已在旧库夹具的空来源记录 `old-a` 验证此行为。补齐来源后重新跑该范围，不能用删除原记录的方式消除异常。旧人工结论只有相邻归档能逐项证明主证据、主体、风险、规则和负责人都一致时才可沿用。其余保留待核，历史记录只追加。生产回退应恢复同一时点的数据库备份和配套镜像，结构降级会丢失新字段和义务表。

## 本地复验

数据库测试必须使用独立的临时 PostgreSQL 16 数据库，启用 vector 扩展。每个并行测试进程使用不同数据库，避免共享 worker 事务锁。使用现有锁定依赖。前端、接口契约及发行门禁从仓库根目录运行。

```bash
python3 -B soc/scripts/release_baseline.py
(cd soc && "$SOC_TEST_PYTHON" -B scripts/check_contract_drift.py)
(cd soc/frontend && pnpm typecheck && pnpm exec vitest run --maxWorkers=2 --minWorkers=1)
bash soc/scripts/check_release_image.sh --build
```

定向后端命令使用 Bash，在 `soc/backend` 目录执行。`SOC_TEST_PYTHON` 指向项目虚拟环境中的 Python，`TEST_DATABASE_URL` 为专用测试库的 asyncpg 连接串。

```bash
export DATABASE_URL="$TEST_DATABASE_URL"
export EDR_PROBE_TIMELINE_PG_URL="$DATABASE_URL" EDR_OBSERVATION_PG_URL="$DATABASE_URL"
export EDR_PROBE_DISPATCH_PG_URL="$DATABASE_URL" EDR_P0_3_PG_URL="$DATABASE_URL"
export PYTHONPATH=.:tests/unit
"$SOC_TEST_PYTHON" -B -m pytest -p no:cacheprovider -q -rs --tb=short \
  tests/unit/test_{p0_2_p0_4_rework,probe_chain_verdict,case_continuity,receipt_consensus,soc_operations,behavior_coverage,ordered_evidence,release_migration,p1_4_incidents,p2_cross_domain}.py
```

### 验收记录

- 对上一批发行摘要冻结的源码副本和本批工作树使用相同的复审观察脚本，各运行 4 个场景。两份脚本都成功采集结果，差异通过独立断言核对。见[去除绝对时间和人员信息的实测对照](SOC_INVESTIGATION_RECONCILIATION_2026-12-23_observations.json)。[仓内回归](../backend/tests/unit/test_p0_2_p0_4_rework.py)保留实际断言，不依赖临时脚本。另逐条查库确认，待核分组成员为 `attr-1`、`attribute2-1`、`missing-1`、`test-1`，未产生处置动作。
- 定向后端 124 项全部通过。全量 `tests/unit` 为 464 项通过、49 项跳过、0 失败。跳过的 Redis 用例已在临时 Redis 7 补跑，相关研判和模型准入 13 项全部通过。其余 48 项依赖另行生成的端侧帧、写入器或特定环境，不计入通过数。各组合有重叠，不累加。全套用例还需设置 `OH_ROOT` 指向真实 OH 源码根、`ALERT_GROUP_TEST_PORT` 指向有专用 `board_test` 库的临时 PG 端口。本轮用到的处置联测通过已有脚本只读挂载端侧源码，运行本地隔离夹具。
- 前端类型检查通过。Vitest 共 51 个文件、431 项通过。OpenAPI 与其余契约重新导出一致，发行基线自测 6 项通过，`git diff --check -- soc` 通过。Ruff 对本批涉及的 Python 文件报告 17 条已有的超长行，逐行对照上版均未改动，未新增违规。测试还提示 LangGraph 默认参数未来会变化。
- 本机 Docker 重新构建前后端镜像，核验镜像内源码、前端产物、迁移和回放。门禁 208 项通过，按脚本排除 2 项外置夹具，输出 `SOC_IMAGE_PASS 89023b2b6697625d25ea932a1fcb0f44b5bca2fea661f6f37c5fe5eebf6d358f`。旧库迁移、重复升级和结构回退重升均读回 `2|1|1|1|1|0|0`，保留旧观察、待重算项和回执，未引入动作或发件箱记录。
- 只修改当前工作树的中控文件。未修改探针、未连接板卡、未推送、未更新部署库。连接池重建用于检验持久化，未模拟机器断电。真实负载下的锁等待和历史重算规模需在部署库副本评估。
