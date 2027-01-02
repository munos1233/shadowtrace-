import { Alert, Descriptions, Space, Table, Tag, Typography } from "antd";
import type { ColumnsType } from "antd/es/table";
import type {
  AuditInterval,
  AuditScope,
  CollectionCoverage,
  CollectorGap,
  CollectorGapView,
  CoverageInterval,
  FileWatchCoverage,
  HapRotation,
  SourceCoverage,
} from "../../services/fleetApi";

const sourceNames: Record<string, string> = {
  KERNEL_INOTIFY: "文件 watch", KERNEL_AUDIT: "内核审计",
  KERNEL_NETLINK: "内核 netlink", KERNEL_PROCFS: "procfs", KERNEL_KMSG: "内核日志",
  HILOG: "HiLog", HISYSEVENT: "HiSysEvent", CES: "公共事件",
  PRIVACY_CBK: "隐私访问回调", SYSPARA_WATCHER: "系统参数监听",
  BMS_INVENTORY: "软件清单", NET_SNAPSHOT: "网络快照", SELF_INTEGRITY: "自身完整性",
  OHOS_INNERAPI: "系统基线", RANSOMWARE_RULE: "勒索规则",
};

const stateLabels: Record<string, [string, string?]> = {
  enabled: ["已启用", "green"], active: ["已启用", "green"],
  disabled: ["已关闭"], stopped: ["已停止"], permission_denied: ["权限拒绝", "red"],
  missing: ["目录不存在", "orange"], degraded: ["部分可用", "orange"], unavailable: ["不可用", "orange"],
  watched: ["根已监听", "green"], not_watched: ["根未监听"], partial: ["部分监听", "orange"],
  resource_pressure: ["资源压力下暂停", "orange"], kernel_loss: ["内核丢失，已暂停", "orange"],
  awaiting_health_check: ["待自检"], not_started: ["尚未启动"], owner_busy: ["审计通道已占用", "orange"],
  rollback_pending: ["待恢复", "orange"], kernel_policy_unsafe: ["内核策略不满足启用条件", "orange"],
};

const freshnessLabels: Record<string, string> = {
  fresh: "新鲜", stale: "已过期", not_reported: "未上报",
  age_unknown: "年龄未知", event_driven: "按事件触发", clock_untrusted: "设备时钟异常",
};

const gapLabels: Record<string, string> = {
  file_identity_budget: "文件身份预算用尽", file_identity_unavailable: "文件身份不可用",
  file_pair_hint_evicted: "改名配对提示被替换",
  watch_recovered: "监听恢复", queue_overflow: "内核队列溢出", watch_unavailable: "监听不可用",
  watch_depth_limit: "达到深度上限", watch_path_limit: "路径超过上限",
  writer_truncated: "写者扫描截断", writer_fd_unavailable: "写者描述符不可读",
  writer_entry_evicted: "写者记录被淘汰", writer_cpu_clock: "扫描计时不可用",
  ransomware_sample_limit: "熵采样队列已满", ransomware_sample_pressure: "压力期间样本过期",
  ransomware_sample_io: "熵样本读取失败",
  watch_limit: "达到 watch 上限", source_down: "采集源中断",
  source_permission_denied: "采集权限被拒", hilog_subscription_rejected: "HiLog 订阅被拒或版本不兼容",
  hilog_request_failed: "HiLog 请求失败", hilog_handshake_timeout: "HiLog 订阅超时",
  hilog_invalid_frame: "HiLog 报文异常", hilog_stream_timeout: "HiLog 心跳超时",
  hilog_reader_overrun: "HiLog 缓冲区有漏读", hilog_rate_limit: "HiLog 安全事件限速",
  canary_unavailable: "诱饵不可用", inventory_query_failed: "BMS 查询失败", audit_lost: "审计记录丢失",
  extended_rate: "扩展目录事件限速", audit_group_full: "分组已满，拒收记录",
  audit_group_evict: "淘汰未完成分组", audit_group_closed: "关闭时分组未完成",
  audit_socket_overrun: "套接字溢出", audit_read_capped: "达到读取预算",
  audit_activity_userspace_budget: "活动采样受限", audit_lost_reset: "内核计数回退",
  audit_connect_deferred_drop: "连接线索淘汰", audit_datagram_invalid: "报文无效",
  audit_datagram_truncated: "报文超过接收上限", audit_sender_rejected: "来源校验失败",
  audit_receive_error: "接收失败", audit_record_invalid: "记录格式错误", audit_group_timeout: "分组等待超时",
};

const laneLabels: Record<string, string> = {
  normal: "普通遥测", medium: "中优先级", gap: "缺口报告", alert: "告警", receipt: "回执",
};

function labelFor<T>(labels: Record<string, T>, key: string): T | undefined {
  return Object.prototype.hasOwnProperty.call(labels, key) ? labels[key] : undefined;
}

function statusTag(state: string) {
  const [label, color] = labelFor(stateLabels, state) ?? (state === "unknown" ? ["未报告状态"] : [state, "orange"]);
  return <Tag color={color}>{label}</Tag>;
}

function date(value: number | null) {
  return value == null ? "未上报" : new Date(value).toLocaleString();
}

function duration(ms: number) {
  if (ms < 60_000) return `${Math.floor(ms / 1000)} 秒`;
  if (ms < 3_600_000) return `${Math.floor(ms / 60_000)} 分钟`;
  return `${(ms / 3_600_000).toFixed(1)} 小时`;
}

function RotationWait({ label, value }: { label: string; value?: HapRotation }) {
  if (!value) return null;
  return <div>
    <div>{label}排队 {value.waiting} · 首次等待 {value.never_admitted} · 目标 {duration(value.target_ms)}</div>
    <Typography.Text type={value.overdue ? "danger" : value.peak_ms > value.target_ms ? "warning" : undefined}>
      当前最长 {duration(value.oldest_ms)} · 历史最长 {duration(value.peak_ms)} · 超期 {value.overdue}
    </Typography.Text>
  </div>;
}

function timeRange(interval: CoverageInterval) {
  if (interval.from_ms == null) return `起点未上报 · 截至 ${date(interval.to_ms)}`;
  return interval.from_ms === interval.to_ms
    ? date(interval.from_ms)
    : `${date(interval.from_ms)} 至 ${date(interval.to_ms)}`;
}

const gapUnits: Record<string, string> = {
  recovered_watch: "恢复监听", identity_snapshot: "缺失身份快照", pair_hint: "被替换提示",
  kernel_record: "内核记录", pending_group: "未完成分组", rejected_record: "被拒记录",
  read_round: "读取达限轮次", overrun_notice: "溢出通知", invalid_datagram: "无效报文",
  truncated_datagram: "截断报文", rejected_sender: "拒收报文", receive_failure: "收包失败次数",
  invalid_record: "无效记录", timed_out_group: "超时分组",
  connect_hint: "连接线索", counter_reset: "计数回退", activity_sample: "活动样本",
  failed_attempt: "失败尝试", limit_hit: "触及上限", filtered_record: "被过滤记录",
};

const errorLabels: Record<number, string> = {
  1: "EPERM", 2: "ENOENT · 不存在", 13: "EACCES", 17: "EEXIST · 已存在",
  20: "ENOTDIR · 非目录", 28: "ENOSPC", 36: "ENAMETOOLONG", 40: "ELOOP",
};

const stageLabels: Record<string, string> = {
  open_root: "打开根目录", open_requested_root: "打开请求的根目录", open_scan: "打开扫描目录",
  open_attach: "打开新目录", open_entries: "打开目录项", add_watch: "内核添加监听",
  alias_conflict: "挂载别名冲突", remove_watch: "移除监听", root_limit: "根目录配额",
  global_limit: "全局配额", extended_limit: "扩展目录配额", verify_snapshot: "复核快照",
  hap_loan_return: "归还借用名额", hap_share_reclaim: "HAP 监听名额调配", hap_check: "HAP 目录预检", hap_restore_failed: "HAP 监听恢复失败",
  hap_cursor_stale: "HAP 目录分页失效", hap_parent_retired: "HAP 父目录已撤销", hap_rotation_limit: "HAP 轮换达到上限",
};

function gapDate(ms: number | null) {
  return ms == null ? "未知" : `${date(ms)}.${String(ms % 1000).padStart(3, "0")}`;
}

function locationText(row: CollectorGap) {
  if (row.source !== "KERNEL_INOTIFY") return null;
  if (row.location_truncated && !row.samples?.length) return <Tag color="orange">超出定位上限，目录未知</Tag>;
  if (!row.root) return "未提供准确目录";
  const error = row.error ? errorLabels[row.error] ?? `errno ${row.error}` : "";
  const stage = row.operation ? labelFor(stageLabels, row.operation) ?? row.operation : "";
  return <div style={{ overflowWrap: "anywhere" }}>
    <div>监听根 {row.root}{!!row.generation && ` · 代次 ${row.generation}`}</div>
    {row.state && <>
      <div>{({ opened: "首次失败", ongoing: "持续失败", changed: "失败原因变化", recovered: "已恢复" })[row.state]}
        {row.user_id && ` · 用户 ${row.user_id}`} · {row.locations} 个位置 · 累计尝试 {row.attempts} 次</div>
      <div>首次失败 {gapDate(row.first_failure_ms ?? null)} · 最后失败 {gapDate(row.last_failure_ms ?? null)}</div>
      {row.previous_error != null && <div>恢复前错误码 {row.previous_error}</div>}
    </>}
    {row.directory && row.directory !== row.root && <div>目录 {row.directory}</div>}
    {!!row.samples?.length && <details>
      <summary>目录样例 {row.samples.length} / {row.locations}</summary>
      {row.samples.map((path, i) => <div key={i}>{path}</div>)}
    </details>}
    {row.permission_denied && <Tag color="red">拒权</Tag>}
    {[stage, error].filter(Boolean).join(" · ")}
  </div>;
}

export function CollectorGapPanel({ view }: { view: CollectorGapView }) {
  if (!view.items.length) return <Typography.Text type="secondary">保留期内未查到审计或文件监听缺口记录</Typography.Text>;
  return <Space direction="vertical" style={{ width: "100%", minWidth: 0 }}>
    <Typography.Text type="secondary">
      按入库时间倒序，每源最多 {view.limit_per_source} 条。次数按原因与单位分别记录，缺口不代表漏检的安全事件数。
    </Typography.Text>
    {view.truncated_sources.length > 0 && <Alert type="info" message={
      `还有更早记录 · ${view.truncated_sources.map(s => labelFor(sourceNames, s) ?? s).join("、")}`
    } />}
    <Table<CollectorGap> size="small" rowKey="id" dataSource={view.items} scroll={{ x: "max-content" }}
      pagination={view.items.length > 15 ? { pageSize: 15, showSizeChanger: false } : false}
      columns={[
        { title: "来源与原因", key: "reason", width: 225,
          filters: [...new Set(view.items.map(row => row.reason))].map(value => ({ text: value, value })),
          onFilter: (value, row) => row.reason === value,
          render: (_, row) => <div style={{ overflowWrap: "anywhere" }}>
            <div>{labelFor(sourceNames, row.source)} · {labelFor(gapLabels, row.reason) ?? "采集缺口"}</div>
            <Typography.Text type="secondary">{row.reason}</Typography.Text>
          </div> },
        { title: "观测时段", key: "time", width: 215, render: (_, row) => <>
          {row.from_ms == null ? `上报于 ${gapDate(row.reported_ms)}` : gapDate(row.from_ms)}
          {row.to_ms !== row.from_ms && <div>至 {gapDate(row.to_ms)}</div>}
          <div>入库 {date(row.recorded_ms)}</div>
        </> },
        { title: "本段增量", key: "delta", width: 145, render: (_, row) =>
          row.count == null || !row.unit ? <>
            <span>无可核实增量</span>
            {row.legacy_reported != null && <div>旧版读数 {row.legacy_reported} · 不可累加</div>}
          </> : <>
            <div>{labelFor(gapUnits, row.unit) ?? row.unit} × {row.count}</div>
            {row.legacy && <Tag>旧版差值</Tag>}
            {row.pressure != null && <div>压力 {row.pressure} · 满槽 {row.capacity}</div>}
            {row.lost_count_known === false && <Typography.Text type="secondary">
              {row.unit === "recovered_watch" || row.unit === "identity_snapshot" || row.unit === "pair_hint" ? "不计入事件丢失" : "丢失量未知"}
            </Typography.Text>}
          </> },
        { title: "文件监听位置与操作", key: "location", render: (_, row) => locationText(row) ?? "—" },
      ]} />
  </Space>;
}

const sourceColumns: ColumnsType<SourceCoverage> = [
  { title: "采集源", dataIndex: "source", render: (source: string) => labelFor(sourceNames, source) ?? source },
  { title: "采集状态", dataIndex: "state", render: statusTag },
  {
    title: "数据新鲜度", dataIndex: "freshness", render: (value: string, source) => (
      <>{labelFor(freshnessLabels, value) ?? value}{source.data_age_ms == null ? "" : ` · ${duration(source.data_age_ms)}`}</>
    ),
  },
  { title: "最近成功检查", dataIndex: "last_success_at_ms", render: (value, row) => <>
    {date(value)}
    {row.work_state && <div>
      {row.source === "KERNEL_PROCFS" ? "写者扫描" : "熵采样"} · {({
        active: "正常", paused: "暂停", limited: "限量运行", verifying: "等待复核", degraded: "部分失败",
      })[row.work_state]}
      <div>最近完成 {date(row.last_work_success_at_ms ?? null)}</div>
      {row.last_recovered_at_ms && <div>最近恢复 {date(row.last_recovered_at_ms)}</div>}
    </div>}
  </> },
  { title: "最近事件入队", dataIndex: "last_accepted_at_ms", render: date },
  {
    title: "最近采集缺口 / 队列丢弃", key: "gaps", render: (_, source) => {
      const gap = source.last_gap;
      const drop = source.last_queue_drop;
      return (
        <Space direction="vertical" size={2}>
          {gap && <span>{labelFor(gapLabels, gap.reason ?? "") ?? gap.reason ?? "采集缺口"} · {timeRange(gap)}</span>}
          {drop && <span>队列丢弃 · {timeRange(drop)}</span>}
          {source.queue_dropped_total != null && source.queue_dropped_total > 0 && (
            <span>本次运行累计丢弃 {source.queue_dropped_total}</span>
          )}
          {!gap && !drop && <Typography.Text type="secondary">未报告缺口</Typography.Text>}
        </Space>
      );
    },
  },
];

function FileCoverage({ files }: { files: FileWatchCoverage }) {
  const mounts = new Set(files.scopes.map((row) => row.mount_id).filter((id) => id != null && id > 0));
  const limits = new Map(files.roots.map((row) => [row.root, row.depth_limit]));
  const scopeColumns: ColumnsType<FileWatchCoverage["scopes"][number]> = [
    { title: "用户", dataIndex: "user_id", render: (id) => id ?? "未归属" },
    { title: "卷", key: "mount", render: (_, row) => (
      row.mount_id != null ? `挂载 ID ${row.mount_id}` : row.device != null ? `设备号 ${row.device}` : "未上报"
    ) },
    { title: "Watch 根目录", dataIndex: "root", render: (root) => <Typography.Text code>{root}</Typography.Text> },
    { title: "入口", dataIndex: "entry", render: (entry) => entry ?? "根目录" },
    { title: "已监听目录", dataIndex: "watched_directories" },
    { title: "已监听应用目录", key: "apps", render: (_, row) => (
      row.watched_apps == null ? "—" : row.watched_apps === 0 ? "0 个应用" :
        `${row.watched_apps} 个应用，每个 ${row.min_app_watches}–${row.max_app_watches} 个目录`
    ) },
    { title: "实际最大深度", dataIndex: "max_watched_depth", render: (value) => value === 0 ? "0 · 仅根目录" : value ?? "未知" },
    { title: "预期深度上限", render: (_, row) => limits.get(row.root) ?? "未知" },
  ];
  return (
    <Space direction="vertical" style={{ width: "100%", minWidth: 0 }}>
      <Descriptions size="small" column={2}>
        <Descriptions.Item label="快照采样">{date(files.sampled_at_ms)}</Descriptions.Item>
        <Descriptions.Item label="监听通道">
          {statusTag(files.available == null ? "unknown" : files.available ? "enabled" : "unavailable")}
        </Descriptions.Item>
        <Descriptions.Item label="全局 watch 上限">{files.watch_limit ?? "未上报"}</Descriptions.Item>
        <Descriptions.Item label="扩展 watch">{files.extended_watches ?? "—"} / {files.extended_watch_limit ?? "—"}</Descriptions.Item>
        {files.hap_reclaims != null && (
          <Descriptions.Item label="本轮采集以来 HAP 监听调配">{files.hap_reclaims} 次</Descriptions.Item>
        )}
        <Descriptions.Item label="待扫描目录">{files.pending_scans ?? "未上报"}</Descriptions.Item>
        {!!files.deferred_hap_scans && (
          <Descriptions.Item label="HAP 分页巡查">{files.deferred_hap_scans} 个目录等待下轮续扫</Descriptions.Item>
        )}
      </Descriptions>
      <Typography.Text type="secondary">
        已观测 {mounts.size} 个挂载 ID，同一挂载下的不同目录分别展示。深度上限不代表已全部覆盖。
      </Typography.Text>
      {(files.last_patrol_ms || files.next_patrol_ms) ? (
        <Typography.Text>上次巡查 {date(files.last_patrol_ms ?? null)} · 预计下次补挂巡查 {date(files.next_patrol_ms ?? null)}</Typography.Text>
      ) : null}
      {files.sampling_paused && <Alert type="warning" message="文件采样暂时停止，监听范围以最近一次巡查为准" />}
      {files.truncated && <Alert type="warning" message="覆盖范围上报已截断，表内为已观测的分组。" />}
      {!!files.hap_users?.length && <>
        {files.hap_users.some(u => u.business_rotation || u.patrol_rotation) &&
          <Typography.Text type="secondary">轮换从目录被发现或失去监听开始计时，含待挂载和限额等待。历史最长取当前代已知目录，拒权和暂缺计入未覆盖时长。</Typography.Text>}
        <Typography.Text>HAP 按用户统计已监听数 / 已发现数。未能遍历的目录不在分母内，业务目录含文件、数据库和偏好设置等目录。</Typography.Text>
        <Table size="small" rowKey="user_id" dataSource={files.hap_users}
          scroll={{ x: "max-content" }}
          pagination={files.hap_users.length > 8 ? { pageSize: 8 } : false}
          columns={[
            { title: "用户", dataIndex: "user_id" },
            { title: "应用", render: (_, u) => `${u.watched_apps} / ${u.observed_apps}` },
            { title: "目录", render: (_, u) => <>
              <div>{u.watched_directories} / {u.observed_directories}</div>
              {u.patrol_quota_never_admitted != null && u.patrol_quota_wait_ms != null && <>
                <div>分支入口 {u.watched_branches} / {u.branches} · 普通子目录 {u.watched_ordinary_directories} / {u.ordinary_directories}</div>
                <div>因限额从未监听 {u.patrol_quota_never_admitted} · 当前最长等待 {duration(u.patrol_quota_wait_ms)}</div>
              </>}
            </> },
            { title: "业务目录", render: (_, u) => `${u.watched_business_directories} / ${u.business_directories}` },
            { title: "轮换等待", render: (_, u) => u.business_rotation || u.patrol_rotation ? <>
              <RotationWait label="业务" value={u.business_rotation} />
              <RotationWait label="入口与普通目录" value={u.patrol_rotation} />
            </> : "未上报" },
            { title: "业务目录未覆盖时长（当前最长 / 历史最长）", render: (_, u) =>
              u.uncovered_age_ms == null || u.max_uncovered_ms == null ? "未上报" :
                `${duration(u.uncovered_age_ms)} / ${duration(u.max_uncovered_ms)}` },
            { title: "未覆盖原因", render: (_, u) => u.business_quota == null ? "未上报" : <>
              等待配额 {u.business_quota} · 拒权 {u.business_denied} · 暂缺 {u.business_missing}
              <div>待挂载 {u.business_pending} · 其他失败 {u.business_failed}</div>
              {u.last_business_recovery_ms && <div>最近恢复 {date(u.last_business_recovery_ms)}</div>}
            </> },
            { title: "最长未巡检", render: (_, u) => u.oldest_patrol_age_ms == null ? "未知" : duration(u.oldest_patrol_age_ms) },
          ]} />
      </>}
      {!!files.business_waits?.length && <>
        <Typography.Text>业务目录按未覆盖时长排序。应用和目录使用本轮匿名编号，时长截至采样时。
          {!!files.business_waits_omitted && `另有 ${files.business_waits_omitted} 个目录未列出。`}
        </Typography.Text>
        <Table size="small" rowKey="directory_id" dataSource={files.business_waits}
          scroll={{ x: "max-content" }}
          pagination={{ pageSize: 6 }}
          columns={[
            { title: "用户 / 应用", render: (_, r) => `${r.user_id} / #${r.app_id}` },
            { title: "业务目录", render: (_, r) => `${r.kind} #${r.directory_id}` },
            { title: "当前状态和持续时间", render: (_, r) => <>
              {({ watched: "已监听", recovered: "已恢复", quota: "等待配额", pending: "待挂载",
                missing: "路径暂缺", denied: "拒绝访问", failed: "监听失败" })[r.state]}
              {r.state_age_ms == null ? "" : ` · ${duration(r.state_age_ms)}`}
              {r.error ? ` · errno ${r.error}` : ""}
            </> },
            { title: "应用最长未覆盖（当前 / 历史）", render: (_, r) =>
              `${duration(r.app_uncovered_age_ms)} / ${duration(r.app_max_uncovered_ms)}` },
            { title: "目录未覆盖（当前 / 最长）", render: (_, r) =>
              `${duration(r.uncovered_age_ms)} / ${duration(r.max_uncovered_ms)}` },
            { title: "最近恢复及已结束的缺口", render: (_, r) => <>
              {date(r.last_recovery_ms)}
              {r.recent_periods?.map(p => <div key={p.state}>
                {({ quota: "等待配额", denied: "拒权", missing: "暂缺" })[p.state]}
                {` ${duration(p.duration_ms)} · 结束于 ${date(p.ended_ms)}`}
              </div>)}
            </> },
          ]} />
      </>}
      <Table
        size="small"
        rowKey="root"
        dataSource={files.roots}
        scroll={{ x: "max-content" }}
        locale={{ emptyText: "没有 watch 根目录记录" }}
        pagination={files.roots.length > 8 ? { pageSize: 8 } : false}
        columns={[
          { title: "Watch 根目录", dataIndex: "root", render: (root) => <Typography.Text code>{root}</Typography.Text> },
          { title: "根目录状态", dataIndex: "status", render: (state, row) => (
            <>{statusTag(state)}{row.open_error ? `错误码 ${row.open_error}` : ""}
              {row.label_state && <div>{({
                expected: "安装标签匹配", generic_el1: "安装标签不匹配 · data_app_el1_file",
                other: "安装标签不匹配 · 其他类型", unverified: "安装标签未核实",
              })[row.label_state]}{row.label_error ? ` · errno ${row.label_error}` : ""}</div>}
              {row.inventory_recheck_required && <div>需要安装清单复核，文件监听仍有缺口</div>}
            </>
          ) },
          { title: "已监听 / 预算", render: (_, row) => (
            <>{row.watched_directories ?? "—"} / {row.watch_limit === 0 ? "随全局预算" : row.watch_limit ?? "—"}
              {!!row.borrow_limit && <span> 基础名额，另借 {row.borrowed ?? "—"} / {row.borrow_limit}</span>}
              {row.observed_directories != null && <div>
                {row.demand_complete ? "范围内共" : "已发现至少"} {row.observed_directories} 个目录
              </div>}
            </>
          ) },
          { title: "深度上限", dataIndex: "depth_limit" },
        ]}
      />
      <Table
        size="small"
        rowKey={(row) => JSON.stringify([row.root, row.user_id, row.entry, row.device, row.mount_id])}
        dataSource={files.scopes}
        columns={scopeColumns}
        scroll={{ x: "max-content" }}
        locale={{ emptyText: "未上报用户或卷的有效 watch 范围" }}
        pagination={files.scopes.length > 8 ? { pageSize: 8 } : false}
      />
      {files.last_failures.length > 0 && (
        <Table
          size="small"
          rowKey={(row) => JSON.stringify([row.root, row.entry])}
          dataSource={files.last_failures}
          scroll={{ x: "max-content" }}
          pagination={files.last_failures.length > 8 ? { pageSize: 8 } : false}
          columns={[
            { title: "最近失败的根", dataIndex: "root" },
            { title: "用户或入口", render: (_, row) => row.user_id ?? row.entry ?? "根目录" },
            { title: "历史错误", render: (_, row) => `${row.permission_denied ? "权限拒绝 · " : row.last_error === 2 ? "目录不存在 · " : ""}${row.last_error}` },
          ]}
        />
      )}
      {files.canaries.length > 0 && (
        <Table
          size="small"
          rowKey="path"
          dataSource={files.canaries}
          scroll={{ x: "max-content" }}
          pagination={false}
          columns={[
            { title: "诱饵文件", dataIndex: "path" },
            { title: "目标范围", render: (_, row) => (
              row.business ? "文件管理权限应用" : "未声明"
            ) },
            { title: "父目录监听", dataIndex: "parent_watched", render: (value) => (
              value == null ? "未上报" : value ? "已监听" : "未监听"
            ) },
            { title: "最近检查", render: (_, row) => (
              row.present == null ? row.open_error ? `检查失败（错误码 ${row.open_error}）` : "未知"
                : !row.present ? "文件缺失" : row.seed_changed === true ? <Tag color="red">诱饵内容已变更</Tag>
                : row.seed_changed === false ? "初始内容一致" : "文件存在"
            ) },
          ]}
        />
      )}
    </Space>
  );
}

const gates = [
  { label: "文件可写打开", enabled: (s: AuditScope) => s.file_enabled, range: (s: AuditScope) => s.file_root },
  { label: "镜像打开 openat", enabled: (s: AuditScope) => s.image_enabled, range: (s: AuditScope) => s.image_root },
  { label: "可执行映射 mmap", enabled: (s: AuditScope) => s.exec_mmap_enabled,
    range: (s: AuditScope) => s.exec_mmap_uid == null ? null : `UID ${s.exec_mmap_uid}` },
  { label: "ptrace attach", enabled: (s: AuditScope) => s.ptrace_attach, range: () => "仅 attach / seize" },
];

type AuditGate = typeof gates[number];

function scopeLabel(gate: AuditGate, scope: AuditScope | null) {
  if (!scope) return "未报告范围";
  const enabled = gate.enabled(scope);
  if (enabled === true) return gate.range(scope) ?? "范围未上报";
  return enabled === false ? "关闭" : "未上报";
}

function gateState(gate: AuditGate, interval: AuditInterval) {
  if (interval.state === "active" && interval.effective && gate.enabled(interval.effective) === true) return "active";
  if ((interval.requested && gate.enabled(interval.requested) === false) ||
      (interval.effective && gate.enabled(interval.effective) === false)) return "disabled";
  return interval.state === "active" ? "unknown" : interval.state;
}

function AuditCoverage({ audit }: { audit: NonNullable<CollectionCoverage["audit_activity"]> }) {
  const current = audit.current;
  return (
    <Space direction="vertical" style={{ width: "100%", minWidth: 0 }}>
      <Descriptions size="small" column={2}>
        <Descriptions.Item label="最近门控状态">{statusTag(current.state)}{current.error ? `错误码 ${current.error}` : ""}</Descriptions.Item>
        <Descriptions.Item label="快照采样">{date(audit.sampled_at_ms)}</Descriptions.Item>
        <Descriptions.Item label="状态起始">{date(current.from_ms)}</Descriptions.Item>
        <Descriptions.Item label="聚合窗口">{current.window_ms == null ? "未上报" : `${current.window_ms} ms`}</Descriptions.Item>
        <Descriptions.Item label="内核记录限速">{current.records_per_second == null ? "未上报" : `${current.records_per_second} 条/秒`}</Descriptions.Item>
        <Descriptions.Item label="生效架构">{current.effective?.architectures.join("、") || "未上报"}</Descriptions.Item>
        {audit.wire && (
          <Descriptions.Item label="本次探针启动以来的 Audit 报文" span={2}>
            共 {audit.wire.received} 份 · 历史格式单播 {audit.wire.legacy_unicast} · 标准格式 {audit.wire.standard}
            {" "}· 无效 {audit.wire.invalid} · 截断 {audit.wire.truncated} · 来源拒收 {audit.wire.sender_rejected}
          </Descriptions.Item>
        )}
        {audit.wire?.serial_records != null && audit.wire.invalid_records != null && (
          <Descriptions.Item label="订阅记录（含组结束标记）" span={2}>
            序号有效 {audit.wire.serial_records} 条 · 格式错误 {audit.wire.invalid_records} 条
          </Descriptions.Item>
        )}
      </Descriptions>
      <Table
        size="small"
        rowKey="label"
        scroll={{ x: "max-content" }}
        pagination={false}
        dataSource={gates}
        columns={[
          { title: "采集项", dataIndex: "label" },
          { title: "状态", render: (_, gate) => statusTag(gateState(gate, current)) },
          { title: "请求范围", render: (_, gate) => scopeLabel(gate, current.requested) },
          { title: "生效范围", render: (_, gate) => scopeLabel(gate, current.effective) },
        ]}
      />
      {audit.recent_intervals.length > 0 && (
        <Table
          size="small"
          title={() => "近期审计采样时段"}
          rowKey={(row) => JSON.stringify([row.state, row.from_ms, row.to_ms, row.requested, row.effective])}
          scroll={{ x: "max-content" }}
          pagination={false}
          dataSource={[...audit.recent_intervals].reverse()}
          columns={[
            { title: "采样时段", render: (_, row) => timeRange(row) },
            { title: "状态", dataIndex: "state", render: statusTag },
            { title: "生效范围", render: (_, row) => row.effective ? gates.map((gate) => (
              <div key={gate.label}>{gate.label} · {scopeLabel(gate, row.effective)}</div>
            )) : "未报告范围" },
            { title: "内核限速", render: (_, row) => row.records_per_second == null ? "未上报" : `${row.records_per_second} 条/秒` },
          ]}
        />
      )}
      {audit.older_intervals_omitted > 0 && (
        <Typography.Text type="secondary">探针省略了 {audit.older_intervals_omitted} 个更早的时段</Typography.Text>
      )}
    </Space>
  );
}

const lossLabels: Record<string, string> = {
  alert_full: "告警拒入",
  receipt_full: "回执拒入",
  gap_full: "缺口拒入",
  gap_report_full: "损失报告拒入",
  evicted: "普通记录驱逐",
  ingress: "入口丢弃",
  invalid_pending: "无效记录",
  permanent_rejected: "永久拒收",
};

function countText(counts: Record<string, number> | undefined) {
  const parts = Object.entries(counts ?? []).filter(([, count]) => count > 0).map(
    ([key, count]) => `${lossLabels[key] ?? key} ${count}`,
  );
  return parts.length > 0 ? parts.join("，") : "";
}

function UplinkReports({ view }: { view: CollectionCoverage }) {
  const reports = view.uplink_gap_reports;
  const labels = {
    active: "当前上行缺口正在累计",
    pending: "上行损失报告已入队，尚未确认",
    rejected: "上行损失报告被拒收",
    unknown: "历史上行缺口未提供确认凭据",
    confirmed: "历史上行缺口已确认",
  };
  // 兼容旧 SOC。只有可验证的确认记录才显示已确认。
  const legacy = !reports && view.uplink_gap;
  const storage = view.uplink_gap_storage;
  const current = legacy && (legacy.open || Object.keys(view.uplink_rejected ?? {}).length > 0);
  return <>
    {storage && <div>
      磁盘 GAP 主队列 {storage.primary_rows} 行 · 增量队列 {storage.journal_rows} / {storage.journal_row_limit} 行
      （{Math.ceil(storage.journal_bytes / 1024)} / {Math.ceil(storage.journal_byte_limit / 1024)} KiB）
      {storage.evidence_rows != null && <> · 原件保留区 {storage.evidence_rows} / {storage.evidence_row_limit} 行
        （{Math.ceil((storage.evidence_bytes ?? 0) / 1024)} / {Math.ceil((storage.evidence_byte_limit ?? 0) / 1024)} KiB）</>}
      · 本次运行已存 {storage.stored} 条 · 满额拒入 {storage.full} 条 · 重复 {storage.duplicates} 条
    </div>}
    {view.uplink_loss_unacked && !reports?.pending && <Alert type="warning" message={labels.pending} />}
    {legacy && <Alert type="warning" message={[
      current ? labels.active : view.uplink_loss_unacked ? "待确认的缺口区间" : labels.unknown,
      timeRange(legacy), countText(view.uplink_loss_counts),
    ].filter(Boolean).join(" · ")} />}
    {(["active", "pending", "rejected", "unknown", "confirmed"] as const).map((kind) => {
      const item = reports?.[kind];
      if (!item) return null;
      const confirmed = kind === "confirmed" && !!item.ack_at_ms;
      const origin = item.boot_id && item.process_observer_id
        ? `启动 ${item.boot_id} · 探针实例 ${item.process_observer_id}`
        : item.loss_origin && ({
          multiple: "多个来源累计，按实例分批上报",
          capacity_exceeded: "分账容量已满，合并计数，归属未知",
          identity_unavailable: "未取得启动身份",
          legacy_unknown: "历史报告缺少启动身份",
        })[item.loss_origin];
      const range = kind === "active"
        ? `首次 ${date(item.from_ms)} · 最近发生 ${date(item.to_ms)}`
        : timeRange(item);
      return <Alert key={kind} type={confirmed ? "info" : "warning"} message={[
        kind === "confirmed" && !confirmed ? labels.unknown : labels[kind], range, origin,
        confirmed && `确认于 ${date(item.ack_at_ms ?? null)}`, countText(item.counts),
        ...Object.entries(item.gap_rejections ?? {}).map(([name, count]) =>
          `拒入 ${name} × ${count}` + (item.gap_requeued?.[name] ? `（其中 ${item.gap_requeued[name]} 条随后入队）` : "")),
      ].filter(Boolean).join(" · ")} />;
    })}
    {(legacy || (reports && Object.keys(reports).length > 0)) &&
      <Typography.Text type="secondary">各项计数仅属于对应报告窗口。通道拒入次数不能直接换算为丢失告警数。</Typography.Text>}
  </>;
}

export default function CollectionCoveragePanel({ view }: { view: CollectionCoverage | null }) {
  if (!view || view.heartbeat_freshness === "not_reported") {
    return <Alert type="info" message="设备尚未上报采集覆盖" />;
  }
  return (
    <Space direction="vertical" size="middle" style={{ width: "100%", minWidth: 0 }}>
      <Space wrap>
        <Tag color={view.heartbeat_freshness === "stale" ? "orange" : undefined}>
          覆盖快照 · {labelFor(freshnessLabels, view.heartbeat_freshness) ?? view.heartbeat_freshness}
        </Tag>
        <span>SOC 接收 {date(view.received_at_ms)}</span>
        {view.sampled_at_ms != null && <span>设备采样 {date(view.sampled_at_ms)}</span>}
      </Space>
      {view.collector_unavailable ? (
        <Alert type="warning" message={view.received_at_ms == null
          ? "网关在线，尚未收到采集快照。"
          : "网关在线，采集快照暂不可用。以下采集范围和状态来自上次快照。"} />
      ) : view.heartbeat_freshness === "stale" && (
        <Alert type="warning" message="设备已离线或覆盖心跳超时。以下为上一份覆盖快照。" />
      )}
      {view.clock_untrusted && <Alert type="warning" message="设备时钟与 SOC 偏差过大，源数据年龄暂无法判定。" />}
      {view.sources_truncated && <Alert type="warning" message="采集源上报列表已截断" />}
      <Table
        size="small"
        rowKey="source"
        dataSource={view.sources}
        columns={sourceColumns}
        pagination={view.sources.length > 16 ? { pageSize: 16 } : false}
        scroll={{ x: "max-content" }}
      />
      {countText(view.uplink_rejected) && (
        <Alert type="warning" message={`受保护通道拒绝新记录，尚未入队 · ${countText(view.uplink_rejected)}`} />
      )}
      {view.detection_counts && (
        <Typography.Text>
          本次探针运行已输出 {view.detection_counts.rules} 条规则命中记录，其中 {view.detection_counts.indicators} 条命中独立 IOC
        </Typography.Text>
      )}
      {view.alert_ingest?.recent_realtime_count != null && (
        <Descriptions size="small" title={`最近 ${view.alert_ingest.recent_count} 条告警的交付情况`}>
          <Descriptions.Item label="实时入库 P95">
            {view.alert_ingest.recent_p95_event_to_commit_ms == null ? "无可信实时样本" :
              `${view.alert_ingest.recent_p95_event_to_commit_ms} 毫秒（${view.alert_ingest.recent_realtime_count} 条）`}
          </Descriptions.Item>
          <Descriptions.Item label="最近一次 SOC 入库耗时">
            {view.alert_ingest.last_soc_ingest_ms == null ? "暂无" : `${view.alert_ingest.last_soc_ingest_ms} 毫秒`}
          </Descriptions.Item>
          <Descriptions.Item label="时钟未核实">{view.alert_ingest.recent_untrusted_count} 条</Descriptions.Item>
          <Descriptions.Item label="补传告警">{view.alert_ingest.recent_replay_count} 条</Descriptions.Item>
          <Descriptions.Item label="最长可核实补传排队时间">
            {view.alert_ingest.recent_max_replay_age_ms == null ? "暂无" : duration(view.alert_ingest.recent_max_replay_age_ms)}
          </Descriptions.Item>
          <Descriptions.Item label="SOC 累计另计的规则提示">{view.alert_ingest.rule_only_total} 条</Descriptions.Item>
          <Descriptions.Item span={3} label="统计范围">
            实时 P95 只含时钟可信的首次入库实时告警。补传和时钟未核实可重叠，均不计入 P95。
          </Descriptions.Item>
        </Descriptions>
      )}
      <UplinkReports view={view} />
      {view.uplink_unavailable && !view.uplink_busy && (
        <Alert type="warning" message="磁盘队列水位不可用，积压未知" />
      )}
      {view.uplink_busy && (
        <Alert type="warning" message="磁盘队列采样繁忙，当前积压未知" description={
          view.uplink_last_disk_sample_ms ? [
            `上次磁盘采样 ${date(view.uplink_last_disk_sample_ms)}`,
            ...Object.entries(view.uplink_last_disk_ages ?? {}).map(([key, age]) =>
              `${labelFor(laneLabels, key) ?? key} ${age == null ? "年龄未知" : duration(age)}`),
          ].join(" · ") : "暂无可用的磁盘采样"
        } />
      )}
      {view.uplink_lanes.length > 0 && (
        <Descriptions size="small" title="采样时各级最老待传年龄">
          {view.uplink_lanes.map((lane) => (
            <Descriptions.Item key={lane.lane} label={labelFor(laneLabels, lane.lane) ?? lane.lane}>
              {lane.oldest_pending_age_ms == null
                ? lane.disk_pending === false && lane.memory_pending === false ? "无积压" : "未知"
                : duration(lane.oldest_pending_age_ms)}
            </Descriptions.Item>
          ))}
        </Descriptions>
      )}
      <Typography.Title level={5}>文件覆盖</Typography.Title>
      {view.file_watch ? <FileCoverage files={view.file_watch} /> : "设备尚未上报文件 watch 范围"}
      <Typography.Title level={5}>镜像加载与 ptrace</Typography.Title>
      {view.audit_activity ? <AuditCoverage audit={view.audit_activity} /> : "设备尚未上报高频审计状态"}
    </Space>
  );
}
