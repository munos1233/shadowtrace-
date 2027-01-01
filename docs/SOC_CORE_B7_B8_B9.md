# 调查交接、实时工作台与来源断点

升级时同步更新 API、前端、worker 和 Beat。沿用现有案件工作日志和 source_checkpoint，不需要新增表。更新前先让旧轮询任务完成，同一数据库不要同时运行两个版本的调度器。网关必须透传 X-SOC-Scope，授权结果禁止公开缓存。

## 值班与交接

站点可在生产 runtime.env 中维护当前在岗的调查员。使用与认证系统一致的组织和主体 ID，不能使用显示名。示例仅适用于测试站点。

```dotenv
SOC_INVESTIGATORS='{"lab":["alice","bob","tom"]}'
```

- 未配置时保留原角色和设备授权下的领取与公共队列升级。启用名册后只允许列出的在岗人员办理，空对象、缺失组织、空数组均不放行。非法配置拒绝启动。名册不会授予角色、登录权或设备权。
- 名册由站点维护。人员停用时同步更新名册和设备授权、替换所有旧进程。无外部目录自动同步。定向交接要求同组织名册可核实且能核对案件全部设备。若发起人设备范围受限，须配置 SOC_DEVICE_GRANTS 以核对目标设备范围。领取时重新检查本人当前角色和可见范围。
- 在案件详情核对接手人后提交升级或改派。服务端在写入时再次检查对象，不信任客户端预检。POST /api/v1/incidents/{id}/work-assignee 只核对单个目标。办理请求同时携带 publication_version 和 revision。若并发修改返回 409，刷新后核对当前持有人与证据。
- 原发起人可撤回或改派。在接手人无法核实、设备授权不足、已停用或超期时，其他有完整权限的调查员可说明原因后接管。原发起人使用撤回。公共升级由其他有权限的调查员领取。在岗名单至少保留具备所需设备权限的调查员。
- 领取之外均须填写依据。工作日志记录操作人、时间、原指派和接管原因。案件升版继承交接和时限，不能沿用旧结论办结。旧版无结论复核可读，需重新明确复核后才能办结。
- 新复核必须提交 no_action、risk_accepted 或 response_required。最后一种办结时须指定 follow_up_self 为 true 或提供 follow_up_ticket。工单编号限 3 至 96 位，含数字，首位为英数，可用点、下划线、斜线和连字符。这里只记录引用，不向外部工单系统核验。办结只影响内部调查，外部事件状态和执行效果仍由各自流程判定。

## 实时和分页

Socket 通知使相关列表失效。事件列表按 400 毫秒合并刷新，分组按 2 秒合并。同一页有正在执行的请求时至多保留一次追赶。订阅异常时每 10 秒轮询，正常时每 30 秒复核。切换筛选、页码或组织后，旧结果不得覆盖新页。标签页恢复可见时重新读页。

服务端按完整授权集合排序再取页，分页末尾以唯一 ID 打破并列。单次响应在同一快照内读取总数和行。页面缩短时重新请求新的末页。决策、候选、晋升各自翻页，默认每页分别 20、50、20 条。跨页期间新提交可能改变后续页的位置。批准按当前绑定和有效决定独立核实，不能以页面中的旧批准代替。事件和来源各自授权，隐藏关联不参与可见状态筛选。

## 来源增量协议

生产站点可按调度周期和来源吞吐调整下列 runtime.env 值。

```dotenv
INGESTION_MAX_PAGES=64
INGESTION_POLL_BUDGET_S=30
INGESTION_OVERLAP_S=0
```

1. 页数范围 1 至 4096，网络和发起新页的单轮预算大于 0 且最多 90 秒，留出 Celery 清理时间。默认每页 50 条。单调时钟覆盖健康检查、发现和远程取页。已开始的本地持久化和投影允许完成，单轮实际耗时可超出该预算。适配器必须支持异步取消，无阻塞调用。连接器及类型每次只取一页，下一轮从最久未尝试的流开始。
2. 每个 connector_id、object_kind、stream_scope 各有一个断点。updated_after 为已完成扫描的最大变更时间。未完成时另存 scan_after、cursor、scan_max。整个扫描使用相同查询下界，配置变动下一轮生效。尾页为空也合并全轮最大时间。绝不使用墙上时钟或 server_time 推断进度。没有时间戳的记录使该轮保留原有时间下界。
3. SDK 适配器以带时区的 source_updated_at 表示变更时间。读取条件使用严格大于传入的下界。Core 每轮额外回读边界 1 微秒，兼容同时间不同 ID。INGESTION_OVERLAP_S 可再回读 0 至 86400 秒。相同 ID 的更正、撤回必须提高变更时间，历史发生时间另存 logged_at。超过回读窗口的倒填数据须由来源重新发布为新修订，或由站点使用独立 checkpoint_scope 做受控回放。回放前确认保留期与来源容量。
4. 允许升序、倒序或其他稳定顺序。来源必须用冻结快照或带稳定并列键的游标保证全轮无遗漏，不能对变化中的集合直接做偏移分页。并发新增或更正应在当前快照或下一次增量查询可见。has_more 为真时须提供可继续的非空游标，最多 4096 字节。快照过期应抛 sdk.CursorExpiredError，从已提交时间重新开始。普通读取失败保留原进度。游标循环会报告错误，需修正来源。旧版中途游标没有全轮最大值，升级后从已提交时间重放。
5. 页内有拒收或投影失败时不推进断点。对象按身份和修订幂等入库。断点写入核对 row_version。进程在入库后、断点写入前退出时会重投该页。观察结果中的 pages、pending、budget_exhausted、deferred_streams 和 telemetry。预算暂缓与来源故障分开记录。持续积压时核对轮询周期、来源速率与单页落库成本。

### 补充遥测

SDK v1 可选实现 list_evidence_page，参数为 connector_id、cursor、updated_after 和 limit。返回 SourceEvidencePage，records_by_source 的总记录数不能超过 limit。每条记录提供稳定的 record_id、source_updated_at 和 logged_at，时间均须含时区。沿用证据通道，例如 endpoint、asset。补充遥测使用独立的 telemetry 断点和保留类型 supplemental-telemetry-v1。不得指定内部事件、父对象、平台身份或受信审计身份。资产与日志分别保留对象类型。投影查询在扫描未完成时报告 partial，外部结果不返回上游游标。

旧 list_evidence_records 仍按完整快照重放，只适合有界不可变数据集。旧接口不得携带分页标志。两者同时实现时优先使用分页。切换前核对同一连接器下普通对象、旧快照和补充遥测的标识空间。已有对象不能被新类型覆盖。发现冲突应先核实归属，制定旧记录迁移或历史截点方案，不能简单重命名后重新计算相同证据。

## 回归

使用单独检出并确认没有业务环境变量和 .env。make ci-test 使用一次性测试实例。不要将 pytest 的数据库地址指向现有业务库。

```bash
make check-core-ci check-contract-drift check-migration-revisions
make ci-test
bash scripts/check_release_image.sh --build
cd frontend
pnpm run typecheck
pnpm run lint
pnpm run test --maxWorkers=1 --minWorkers=1
pnpm run build && pnpm run verify:production-build
```

核对 test_incident_handoff_b7、test_event_board_b8、test_governance_paging_b8、test_poll_progress_b9、test_telemetry_b9 及对应页面回归。原例应拒绝误拼和缺结论，允许有权人员重新接手。治理列表应完整遍历 21、51、21 条记录。五条来源记录不论升序、倒序或额外空尾页，最后完成时间均应为第 5 秒。
