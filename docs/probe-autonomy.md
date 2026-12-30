# OpenHarmony 探针分级自治

发行迁移头为 `0088_probe_autonomy`，前一版是 `0087_audit_closure`。先迁移数据库，再更新 API、worker 和持有设备连接的网关。三者要使用相同的授权文件、版本、配置、PostgreSQL 和 Redis。默认关闭自治，不需要开启任何真实写回开关即可运行普通服务。

## 启用前检查

1. 为专用主体单独登记设备范围。默认主体 `probe-autonomy` 需要 `read` 和 `respond`，采集进程清单还需要 `evidence`。需要独立双人复核的组织继续使用人工审批。启动前确认生产认证、设备注册、TLS 和 HMAC 配置通过原有校验。
2. 只在批准的环境设置 `PROBE_AUTONOMY_ENABLED=true`、`ALLOW_XDR_WRITEBACK=true`、`BLOCK_LIVE_ACTION_EXECUTION=false`。后两个总开关也约束人工恢复。先用测试租户，保留关键设备豁免。模型复核还要开启 `READONLY_REVIEW_ENABLED` 并配置真实模型、预算与脱敏出口。
3. `PROBE_AUTONOMY_OPERATIONS` 是逗号分隔的精确操作名，默认为空。建议先只开 `GET_HOST_ISOLATION,COLLECT_EVIDENCE`。模型只能选择查询隔离状态、进程清单或放弃补证，不能指定路径、设备或参数。裸 AGENT_REVIEW 摘要没有绑定案件，不能据此发命令。
4. 对写操作配置 `PROBE_AUTONOMY_UTC_HOURS`，例如 `1,2,3` 允许 UTC 01 时至 03 时，默认为空。通过 `PROBE_AUTONOMY_EXEMPT_DEVICES` 指定豁免设备，`PROBE_AUTONOMY_MIN_CONFIDENCE` 默认 0.95。对每次变更更新 `PROBE_AUTONOMY_VERSION`。审批记录封存配置摘要、授权版本、目标版本和设备启动实例。

| 分级 | 自动执行条件与限制 |
|---|---|
| 只读 | 只允许两项明确的只读请求。核验回执后追加不可变观察，缺失、部分、冲突或未核实的证据不允许升级 |
| 可自动补偿 | 强归因、评分达标、无反证、有真实前态。应用运行管控绑定用户、应用、令牌与启动实例。隐私策略只允许关闭当前未禁用的指定传感器。新增监听只允许 `PROBE_AUTONOMY_WATCH_ROOTS` 中与证据父目录完全相符的路径 |
| 需审批恢复 | 默认人工。明确配置操作并在 `PROBE_AUTONOMY_HARD_RULES` 中加入 `canary_observed` 后才可处理真实诱饵命中。网络隔离还需要双栈、SOC TLS 和新鲜的未隔离读回。文件仅限有投递证明、哈希和 stagingId 的 inbox 对象。自动恢复另需 `PROBE_AUTONOMY_RESTORE=true` |
| 不可逆 | 原生进程终止与 L4、L5 保持人工审批，无紧急绕行开关 |

读回与转强证据分开判断。制品哈希和命令成功不证明内容有害。补证后以同设备、同来源的新事实复核。独立强归因可升级，确认撤回可按误报处理，仍然不确定则转人工。应用管控需要读回通过、案件证据有效、无其他待决动作并满足关单门。其他动作保留独立复核状态。

## 熔断与恢复

| 配置 | 默认判定 |
|---|---|
| `FLEET_DEVICE_LIMIT` | 单设备 10 分钟内最多 3 次自动操作，包含只读 |
| `FLEET_DEVICE_THRESHOLD`、`FLEET_FRACTION` | 5 分钟内预计受影响的独立设备达到 5 台或超过在线数的 5% 即熔断。在线数只计授权范围内最近 90 秒有心跳的连接 |
| `FLEET_FAILURE_STREAK` | 连续 3 次失败 |
| `FLEET_MIN_OUTCOMES`、`FLEET_FAILURE_FRACTION` | 5 分钟内至少 4 条结果且失败或自动回滚占比超过 25% |

小车队也按比例判断。两台在线设备默认第一次自动变更即熔断，测试里的 100% 只适用于隔离夹具。Redis 不可用时转人工，Redis 丢键也不会清空 PostgreSQL 中的预算。熔断记录保存在 `fleet_state`、`fleet_audit`，提交后通过 PostgreSQL 通道 `fleet_breaker_alert` 广播。复位会切换代次，旧授权不能重新投递。

| 接口 | 权限和用途 |
|---|---|
| `GET /api/v1/fleet/circuit-breaker` | 全车队运维管理员查询 |
| `POST /api/v1/fleet/circuit-breaker/reset` | 同一权限，必须填写复位原因 |
| `POST /api/v1/actions/{action_id}/rollback` | 获批设备范围内的审批员或管理员发起单动作恢复 |
| `POST /api/v1/events/{event_id}/rollback` | 逆序核对事件内的处置动作 |
| `GET /api/v1/events/{event_id}/rollbacks` | 设备读权限，返回补偿记录、读回结果和高优人工复核任务 |

POST 请求体统一使用 `{"reason":"已核对反证和目标状态"}`。创建补偿动作只表示已受理。回执共识、目标代次和原动作状态都通过才能确认恢复完成。超时、部分成功、对象变化、不可逆或不允许自动恢复时保留高优任务。人工入口在事件详情的“回滚与复核”。

## 本地回归

新测试需要本机独立 PostgreSQL、独立 Redis 与 OpenSSL，禁止使用生产数据库和生产设备。将 `EDR_PROBE_DISPATCH_PG_URL` 指向可创建临时 schema 的 asyncpg 测试库，设置 `REDIS_URL` 和 `EDR_OPENSSL_CLI`。老版的实板样本和 C++ 联测可通过 `EDR_PROBE_REPO` 指向分离的本机探针仓库。运行下面的命令时使用项目虚拟环境。

```bash
python scripts/check_migration_revisions.py
cd backend
python -m app.db.release_migration --check
python -m pytest -q tests/unit/test_batch4_autonomy.py --tb=short
cd ../frontend
pnpm typecheck
pnpm test tests/pages/RollbackPanel.test.tsx tests/pages/EventDetailPage.test.tsx
```
