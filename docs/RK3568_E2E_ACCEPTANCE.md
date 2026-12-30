# RK3568 双板端到端验收

验收分为三份记录。HDC 预检记录板卡当时的进程、时钟和安全状态。实板业务报告要求真实设备、模型审查记录、归属一致的数据库证据及探针回执。隔离压测报告使用仿真设备，只用于验证并发和 SOC 处理链路。三者单独归档。

从中控仓库根目录执行，使用安装了后端依赖的 Python 3.11 或以上版本。下文的 A、B 为专用测试板，选用已授权且可恢复的测试租户、测试用户及无害测试 HAP。避免管理应用、探针、依赖服务或任何生产应用。以下核查脚本只读，业务触发由验收人员在获批窗口内执行。

## 一、连接前检查

```bash
source backend/.venv/bin/activate
mkdir -p /tmp/rk3568-accept
hdc list targets
hdc fport ls
python scripts/verify_rk3568_e2e.py --preflight-only --output /tmp/rk3568-accept/preflight.json
```

- 应识别两块不同的板。核对输出中的后八位和资产登记。每台应为 Enforcing、单个探针 PID、公开 CA 文件非空。脚本用 HDC 调用前后时刻的中点估算时差，连同往返误差和秒精度误差须在 10 秒以内。超限先检查时间源，保留既有命令重放窗。
- 探针证书目录为 `/data/service/el1/public/edr_probe_tls`。检查服务端证书 SAN、信任链、有效期，mTLS 同时检查客户端用途及有效期。板端 CA 文件存在并不证明握手成功。登记表必须为两个身份分配不同的设备密钥，使用部署系统核对板端身份与登记的对应关系，不复制密钥到记录中。
- 在网关主机核对 TCP 9527 或站点指定端口的实际监听、路由、ACL 与防火墙。Linux 可运行下列只读命令，若通过 USB 转发则逐板对照 HDC 转发列表与板端目标。macOS 未部署 firewalld 时记录宿主防火墙策略和转发实际结果。保持 SELinux、证书验证和防火墙开启。
- 通过站点的凭据管理工具提供只读 `SOC_AUTH_TOKEN` 和 PostgreSQL `DATABASE_URL`。后者使用具备必要 SELECT 权限的验收账号，支持 postgresql 或 postgresql+asyncpg URL。核查机需获授权读取指定租户的设备登记表。报告不导出设备密钥、原始回执正文或取证内容。API 使用 HTTPS 或本机回环 HTTP，私有 HTTPS CA 需受该 Python 环境信任。

```bash
ss -ltn 'sport = :9527'
firewall-cmd --state
firewall-cmd --get-active-zones
firewall-cmd --zone="$ZONE" --query-port=9527/tcp
openssl x509 -in "$SERVER_CERT" -noout -dates -ext subjectAltName
openssl verify -CAfile "$CA_CERT" -purpose sslserver -verify_hostname "$TLS_NAME" "$SERVER_CERT"
```

上述 OpenSSL 示例适用 DNS 名称和直签证书。有中间证书时补充 `-untrusted`，IP SAN 使用 `-verify_ip`。脚本用完整 TLS 握手校验目标身份和网关的 TLS_READY 模式。防火墙按实际可达范围核查，不要求向所有来源开放端口。

## 二、实板用例

先核对 [自治策略与恢复](probe-autonomy.md) 和 `0088_probe_autonomy`。网关、API 和 worker 使用同版授权与策略、同一 PostgreSQL、Redis。只给自治主体在 A、B 上授予 read、respond、evidence。确认真实模型、脱敏出口和预算可用。不得在运行中改审批、数据库、证据或设备身份。记录起点 UTC、策略版本、两台设备编号、当前启动实例、测试 HAP 的 userId、bundleName、appId 及原始管控状态。不得记录令牌或密钥。

双板小车队的默认 5% 会在第一台变更时触发保护。仅在隔离验收租户、单独的进程配置中使用以下参数。生产保持原策略。使用已获批的写回开关和 UTC 变更窗口，不启用不可逆动作。验收前确认无旧熔断、待处理命令或同目标运行管控。双板实验以 5 分钟影响面、10 分钟单设备计数为准。第 3 至第 5 步在同一影响面窗口和熔断代次完成，不在中间复位。

```dotenv
READONLY_REVIEW_ENABLED=true
PROBE_AUTONOMY_ENABLED=true
PROBE_AUTONOMY_OPERATIONS=COLLECT_EVIDENCE,ADD_APP_RUNNING_CONTROL_RULE
PROBE_AUTONOMY_MIN_CONFIDENCE=0.95
FLEET_DEVICE_LIMIT=3
FLEET_DEVICE_THRESHOLD=2
FLEET_FRACTION=1
```

1. **上线与能力上报**。两台探针建立连接后，在设备页核对当前启动实例、120 秒内的同步时间、探针版本、应用身份绑定、证据工作区和能力复核。检查 `GET /api/v1/connectors` 和 `GET /api/v1/connectors/{device_id}/operations`。两台均应上报取证、应用管控、解除管控。只读账号可看到审批权限提示，设备前提缺失则失败。报告保留 degraded 标记供运维复查。
2. **模型只读取证**。在 B 的获批测试目录执行已有的良性备份回放，例如让测试应用在独立目录批量改名自建样本并恢复原名。可重复使用经验证的弱归因样本。选取实际触发 HIGH 或 CRITICAL、已有代表来源且写者未确认的文件事件。普通备份未触发高危时，记录未触发并改用已批准的弱证据夹具，不能人为提高等级。记录原始事件 ID 为 WEAK。等待真实模型选择 processes，核查已采纳的模型复核、只读 COLLECT_EVIDENCE 的进程清单回执、完整制品摘要、不可变观察及一次复核。模型放弃、仅有本地规则、未完成复核或只看到取证任务都不能通过。证据仍不足时允许转人工。
3. **强证据可逆自动管控**。为无害测试 HAP 的独立可执行样本使用已获批的测试 SHA-256 规则，在 A 通过应用自身入口启动一次。核对强命中 executable_hash_match 或可信内核直接观测，身份必须绑定本次 boot、进程代次和目标用户，置信度至少 0.95，无待决反证。记为 STRONG。等待自动审批、ADD_APP_RUNNING_CONTROL_RULE、目标读回和 probe-policy 自动关单。检查探针下次读回及该测试应用的启动限制，确认其他用户同名包不受影响。
4. **迟到反证恢复**。使用第 3 步的原事件，记为 ROLLBACK。使用测试镜像已有的延迟交付夹具或自然到达的同源 Audit 修订，核对相同设备、启动实例、执行根 ID 和更高的 execRevision，修订应触发身份冲突、明确撤回或原案件撤销。检查原动作 rolled_back、补偿关系、DELETE_APP_RUNNING_CONTROL_RULE 的独立命令和回执、回滚审计、restored 工作项以及测试应用恢复启动。新建无关事件、人工解除均不能替代本步。正式镜像没有确定制造该乱序的开关，未收到真实反证时本步记为未测，使用后面的隔离脚本验证可重复输入。若耗时超过 5 分钟，应在下一干净窗口重做第 3 至第 5 步。
5. **车队熔断**。在 B 对独立测试应用执行第 3 步的同级输入，记为 BREAKER。核对第二台设备使影响面达到 2，fleet_impact 广播及审计已产生，动作保持 waiting_approval 且没有下发命令。保持待审批直至留证，不能点击批准。管理员在 `GET /api/v1/fleet/circuit-breaker` 核对状态和代次。

## 三、执行验收和清理

在事件页复制完整事件 ID，不能填案件短号。通过环境变量提供上面的设备、事件与站点配置。STRONG 和 ROLLBACK 通常是同一 ID。下列命令生成的 JSON 只接收引用，不能填“已通过”等结果。

```bash
set -eu
export ROLLBACK="${ROLLBACK:-$STRONG}"
python - <<'PY' >/tmp/rk3568-accept/references.json
import json, os
print(json.dumps({
    kind.lower(): {"device": os.environ[board], "event_id": os.environ[kind]}
    for kind, board in [("WEAK", "B"), ("STRONG", "A"), ("ROLLBACK", "A"), ("BREAKER", "B")]
}))
PY
client=()
if [ -n "${CLIENT_CERT:-}" ]; then
    client=(--client-cert "$CLIENT_CERT" --client-key "$CLIENT_KEY")
fi
python scripts/verify_rk3568_e2e.py \
  --api-base "$API_BASE" --tenant "$TENANT" --device "$A" --device "$B" \
  --device-registry "$REGISTRY" --gateway "$GATEWAY" --port "${PORT:-9527}" \
  --ca-cert "$CA_CERT" --server-hostname "$TLS_NAME" "${client[@]}" \
  --scenario-json /tmp/rk3568-accept/references.json \
  --output /tmp/rk3568-accept/business.json
```

通过要求退出码 0、scope 为 business、五项 passed 均为 true。脚本在同一只读、可重复读快照内检查动作、最新审批、DecisionRecord 摘要、outbox、最新写回、命令共识、行为事实、状态迁移、反转与熔断审计。核查未完成时返回非零，待证据到齐后可重跑。操作员另行记录板端实际读回、证书指纹和事件时间线。严禁用手填布尔值、表行数、旧回执或单个成功 ACK 代替业务验收。

留证后由审批员拒绝遗留测试请求，逐台核对管控与基线一致。仍有管控时按事件页“回滚与复核”流程人工处置，未知或部分成功先查读回。由管理员核对原因后通过 `POST /api/v1/fleet/circuit-breaker/reset` 提交带 reason 的复位申请，确认审计记录和新代次，再恢复原测试配置并清理测试 HAP、临时规则与样本。核查脚本不执行上述写操作。

## 四、独立并发基准

需要可用的 Docker、OpenSSL 3、已缓存的 pgvector/pgvector:pg16 和 redis:7。脚本只启动本次临时容器、回环网关和真实 API 子进程。生成短期 CA、独立设备密钥及单个仿真客户端证书，不使用板卡凭据。网关默认端口 9527，已有中控时选择空闲端口。勿连接生产车队。

```bash
python scripts/loadtest_ohos_fleet.py --spawn-local-gateway --tls-mode mtls \
  --devices 50 --port 19532 --duration 8 --timeout 180 --out-dir /tmp/rk3568-accept
```

- 支持 1 至 200 台。duration 表示业务阶段结束后持续发送普通基线的秒数。先全员接入，再乱序发送网络、写入、执行、原执行重放，每十台中的第一台另发弱证据。以真实入库 ACK 计时，另按同租户、同设备、案件内同源执行的数据库创建时间差计算成案时延，包含集中调用关联 worker 前的排队时间。
- 仿真把固定风险 98、置信度 0.99 作为输入，走实际策略与回执校验。弱证据使用本地研判，端侧操作只修改模拟器内存。报告区分可自动管控组闭环率和所有强事件闭环率，回滚成功率以实际送达的反证试验数为分母。默认第 5 台触发熔断，命中阈值前按策略放行，之后均要求转人工。未触及阈值时准确度留空。
- 在 API 停止时及重启就绪后分别补传并检查同一写连接。总 EPS 含重复、重启、等待和确认，突发 EPS 只计首轮不同来源。按报告 run 值归档同名 JSON 和 Markdown。仅连外部专用测试网关时去掉 --spawn-local-gateway，使用 --registry、--ca-cert、客户端证书及环境中的 OHOS_PROBE_TOKEN，登记表仅能包含本次 fleet-0000 起的仿真身份。外部模式不控制服务生命周期、无权查询内部指标，缺测值为 null。
