import { readFileSync } from "node:fs";
import { StrictMode } from "react";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError } from "../../src/services/apiClient";
import CollectionCoveragePanel from "../../src/components/fleet/CollectionCoveragePanel";
import DeviceFleetPage from "../../src/pages/DeviceFleetPage";
import * as fleetApi from "../../src/services/fleetApi";
import type { AuditScope, CollectionCoverage, InventoryDetail } from "../../src/services/fleetApi";

vi.mock("../../src/services/fleetApi", () => ({
  listConnectors: vi.fn(),
  getCommandHistory: vi.fn(),
  getCollectionCoverage: vi.fn(),
  getCollectorGaps: vi.fn(),
  getInventory: vi.fn(),
  getNetSnapshot: vi.fn(),
}));

const sampled = 1_780_000_000_000;
const disabled: AuditScope = {
  file_root: null, file_enabled: false, image_root: null, image_enabled: false, exec_mmap_uid: null, exec_mmap_enabled: false,
  ptrace_attach: false, architectures: ["aarch64"],
};
const coverage: CollectionCoverage = {
  heartbeat_freshness: "fresh", sampled_at_ms: sampled, received_at_ms: sampled,
  clock_untrusted: false, sources_truncated: false, uplink_gap: null,
  uplink_lanes: [{ lane: "alert", disk_pending: true, memory_pending: false, oldest_pending_age_ms: 61000 }],
  uplink_gap_storage: { primary_rows: 896, primary_bytes: 429400, journal_rows: 172,
    journal_bytes: 234452, journal_row_limit: 6144, journal_byte_limit: 6291456,
    evidence_rows: 5, evidence_row_limit: 512, evidence_bytes: 3400, evidence_byte_limit: 1048576,
    stored: 891, full: 0, duplicates: 0 },
  sources: [{
    source: "KERNEL_INOTIFY", state: "degraded", freshness: "event_driven", data_age_ms: null,
    last_success_at_ms: sampled - 5000, last_accepted_at_ms: sampled - 4000,
    last_gap: { from_ms: sampled - 3000, to_ms: sampled - 2000, reason: "watch_limit" },
    last_queue_drop: { from_ms: sampled - 1000, to_ms: sampled },
    queue_dropped_total: 9,
  }, {
    source: "RANSOMWARE_RULE", state: "enabled", freshness: "event_driven", data_age_ms: null,
    work_state: "active", last_work_success_at_ms: sampled, last_success_at_ms: sampled,
    last_recovered_at_ms: sampled - 7000, last_accepted_at_ms: null, last_queue_drop: null,
    queue_dropped_total: 0, last_gap: { from_ms: sampled - 9000, to_ms: sampled - 8000, reason: "ransomware_sample_limit" },
  }],
  file_watch: {
    available: true, sampled_at_ms: sampled, watch_limit: 512, extended_watch_limit: 256,
    extended_watches: 12, pending_scans: 0, truncated: false, last_failures: [],
    hap_reclaims: 4, deferred_hap_scans: 2,
    hap_users: [{ user_id: "100", observed_apps: 41, watched_apps: 41, observed_directories: 289,
      branches: 125, watched_branches: 100, ordinary_directories: 100, watched_ordinary_directories: 40,
      patrol_quota_never_admitted: 23, patrol_quota_wait_ms: 725000,
      patrol_rotation: { target_ms: 3600000, oldest_ms: 3800000, peak_ms: 4160000, waiting: 33, overdue: 2, never_admitted: 24 },
      business_rotation: { target_ms: 600000, oldest_ms: 11000, peak_ms: 37000, waiting: 1, overdue: 0, never_admitted: 0 },
      watched_directories: 187, business_directories: 41, watched_business_directories: 40, oldest_patrol_age_ms: 244000,
      uncovered_age_ms: 12000, max_uncovered_ms: 56000, business_quota: 1, business_denied: 0, business_missing: 0,
      business_pending: 0, business_failed: 0 }],
    business_waits_omitted: 2,
    business_waits: [{ user_id: "100", app_id: 17, directory_id: 39, kind: "files", state: "quota",
      state_age_ms: 11000, uncovered_age_ms: 12000, max_uncovered_ms: 22000, error: 28,
      recent_periods: [{ state: "denied", ended_ms: sampled - 60000, duration_ms: 9000 }],
      app_uncovered_age_ms: 12000, app_max_uncovered_ms: 56000, last_recovery_ms: sampled - 60000 }],
    canaries: [{ path: "/data/local/tmp/edr_canary", parent_watched: true, present: true, open_error: 0 },
      { path: "/data/service/el1/public/edr_canary_100/Quarterly-Report.txt", parent_watched: true,
        present: true, open_error: 0, business: true, seed_changed: true }],
    roots: [{
      root: "/mnt/media_rw", status: "permission_denied", open_error: 13,
      watched_directories: 0, watch_limit: 52, depth_limit: 4,
    }, {
      root: "/data/app/el1/bundle/public", status: "permission_denied", open_error: 13, watched_directories: 0,
      watch_limit: 0, depth_limit: 3, label_state: "generic_el1", inventory_recheck_required: true,
    }],
    scopes: [{
      root: "/data/app/el2", user_id: "100", entry: "100", mount_id: 17, device: 9,
      watched_directories: 4, max_watched_depth: 4,
      watched_apps: 2, min_app_watches: 1, max_app_watches: 2,
    }],
  },
  audit_activity: {
    sampled_at_ms: sampled, older_intervals_omitted: 0,
    wire: {
      received: 17, legacy_unicast: 1, standard: 3, invalid: 9, truncated: 1, sender_rejected: 3,
      serial_records: 1, invalid_records: 3,
    },
    current: {
      state: "disabled", error: 0, from_ms: sampled - 3000, to_ms: null, window_ms: 2000,
      records_per_second: 0, requested: disabled, effective: null,
    },
    recent_intervals: [{
      state: "active", error: 0, from_ms: sampled - 8000, to_ms: sampled - 3000, window_ms: 2000,
      records_per_second: 64, requested: null, effective: { ...disabled, ptrace_attach: true, file_enabled: true, file_root: "/data/local/tmp/payroll" },
    }],
  },
};

describe("DeviceFleetPage", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    vi.mocked(fleetApi.listConnectors).mockResolvedValue([
      { connector_id: "board-a", source_product: "ohos_probe", display_name: "Board A", status: "online", capabilities: {} },
    ]);
    vi.mocked(fleetApi.getCollectionCoverage).mockResolvedValue(coverage);
    vi.mocked(fleetApi.getCollectorGaps).mockResolvedValue({ items: [], limit_per_source: 64, truncated_sources: [] });
    vi.mocked(fleetApi.getNetSnapshot).mockResolvedValue({ interfaces: [{ name: "wlan0" }] });
    vi.mocked(fleetApi.getInventory).mockResolvedValue({ software_inventory: { "com.example": {} } });
  });

  afterEach(cleanup);

  it("旧心跳的成功位不证明处置有效，展开后独立核对回执", async () => {
    const stamp = 1797480182696;
    vi.mocked(fleetApi.listConnectors).mockResolvedValue([{
      connector_id: "board-b", source_product: "ohos_probe", display_name: "Board B",
      capabilities: {}, status: "online", last_command_status: "succeeded", last_command_at_ms: stamp,
    }]);
    vi.mocked(fleetApi.getCommandHistory).mockResolvedValue({
      source: "heartbeat", reported_status: "succeeded", reported_at_ms: stamp,
      archived: false, execution_result: "unknown", executed_at_ms: null,
      review_status: "unknown", checked_at_ms: null, conflict: false,
    });
    render(<DeviceFleetPage />);
    expect(await screen.findByText(/设备自报 · 命令执行成功/)).toBeVisible();
    expect(screen.queryByText("最近处置成功")).toBeNull();
    expect(screen.getByText(/执行时间/)).toHaveTextContent(new Date(stamp).toLocaleString());
    expect(fleetApi.getCommandHistory).not.toHaveBeenCalled();
    fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText("本库回执 · 未找到")).toBeVisible();
    expect(screen.getByText("最近同目标复核 · 无法确认")).toBeVisible();
    expect(screen.queryByText(/复核时仍生效/)).toBeNull();
  });

  it("设备总成功位为假时区分部分执行与全部失败", async () => {
    vi.mocked(fleetApi.listConnectors).mockResolvedValue([{
      connector_id: "board-b", source_product: "ohos_probe", display_name: "Board B",
      capabilities: {}, status: "online", last_command_status: "failed", last_command_at_ms: sampled,
    }]);
    vi.mocked(fleetApi.getCommandHistory).mockResolvedValue({
      source: "heartbeat", reported_status: "failed", reported_at_ms: sampled,
      archived: true, execution_result: "partial", executed_at_ms: sampled,
      review_status: "unknown", checked_at_ms: null, conflict: false,
    });
    render(<DeviceFleetPage />);
    expect(await screen.findByText(/设备自报 · 命令未全部成功/)).toBeVisible();
    fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/本库回执 · 已归档 · 部分成功/)).toBeVisible();
    expect(screen.queryByText(/复核时仍生效/)).toBeNull();
  });

  it("separates missing file identity snapshots from dropped file events", async () => {
    const gap = {
      source: "KERNEL_INOTIFY" as const, recorded_ms: sampled, reported_ms: sampled,
      from_ms: sampled, to_ms: sampled, lost_count_known: false, location_truncated: false,
    };
    vi.mocked(fleetApi.getCollectorGaps).mockResolvedValue({
      limit_per_source: 64, truncated_sources: [],
      items: [
        { ...gap, id: "a", reason: "file_identity_budget", unit: "identity_snapshot", count: 199 },
        { ...gap, id: "b", reason: "file_pair_hint_evicted", unit: "pair_hint", count: 1 },
      ],
    });
    render(<DeviceFleetPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText("缺失身份快照 × 199")).toBeVisible();
    expect(screen.getByText("被替换提示 × 1")).toBeVisible();
    expect(screen.getAllByText("不计入事件丢失")).toHaveLength(2);
  });

  if (process.env.EDR_GAP_VIEW) {
    it("separates watch recoveries from denied attempts and labels sampled paths", async () => {
      vi.mocked(fleetApi.getCollectorGaps).mockResolvedValue(JSON.parse(readFileSync(process.env.EDR_GAP_VIEW + ".hap", "utf8")));
      render(<DeviceFleetPage />);
      fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
      expect(await screen.findByText("恢复监听 × 6")).toBeVisible();
      expect(screen.getByText("恢复前错误码 1")).toBeVisible();
      expect(screen.getAllByText("目录样例 4 / 6")).toHaveLength(6);
      expect(screen.getByText(/失败原因变化 · 用户 100/)).toBeVisible();
    });

    it("shows durable collector gap units and paths without a heartbeat", async () => {
      vi.mocked(fleetApi.getCollectionCoverage).mockResolvedValue(null);
      vi.mocked(fleetApi.getCollectorGaps).mockResolvedValue(JSON.parse(readFileSync(process.env.EDR_GAP_VIEW!, "utf8")));
      render(<DeviceFleetPage />);
      fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
      expect(await screen.findByText("无效报文 × 9")).toBeVisible();
      expect(screen.getByText("截断报文 × 1")).toBeVisible();
      expect(screen.getByText("拒收报文 × 3")).toBeVisible();
      expect(screen.getByText("收包失败次数 × 1")).toBeVisible();
      expect(screen.getByText("无效记录 × 3")).toBeVisible();
      expect(screen.getByText("超时分组 × 1")).toBeVisible();
      expect(screen.getByText("内核记录 × 24")).toBeVisible();
      expect(screen.getByText(/监听根 .*denied\/content/)).toBeVisible();
      expect(screen.getByText("拒权")).toBeVisible();
      expect(screen.getByText(/根目录配额 · ENOSPC/)).toBeVisible();
      expect(screen.getByText(/超出定位上限/)).toBeVisible();
      expect(screen.getByText(/ENOTDIR/)).toBeVisible();
      // 设备列表和缺口表都有页码，只操作缺口表的分页器。
      const gapPanel = within(screen.getByText("采集缺口明细").closest<HTMLElement>(".ant-card")!);
      fireEvent.click(gapPanel.getByTitle("2"));
      expect(await screen.findByText("未完成分组 × 2")).toBeVisible();
      expect(screen.getByText("读取达限轮次 × 1")).toBeVisible();
      expect(screen.getByText("溢出通知 × 1")).toBeVisible();
      fireEvent.click(gapPanel.getByTitle("1"));
      expect(await screen.findByText(/监听根 .*denied\/content/)).toBeVisible();
      vi.mocked(fleetApi.getCollectorGaps).mockRejectedValueOnce(
        new ApiError({ error_code: "access_denied", error_message: "设备不可访问" }, 404),
      );
      fireEvent.click(screen.getByRole("button", { name: /刷\s*新/ }));
      expect(await screen.findByText("采集缺口明细加载失败")).toBeVisible();
      expect(screen.queryByText(/监听根 .*denied\/content/)).toBeNull();
    });
  }

  it("separates live latency, replay age, rules and distinct IOC matches", async () => {
    vi.mocked(fleetApi.getCollectionCoverage).mockResolvedValue({
      ...coverage, detection_counts: { indicators: 0, rules: 2 },
      alert_ingest: {
        recent_count: 2, recent_realtime_count: 0, recent_untrusted_count: 2, recent_replay_count: 1,
        recent_p95_event_to_commit_ms: null, last_soc_ingest_ms: 7, recent_max_replay_age_ms: 180000, rule_only_total: 2,
      },
    });
    render(<DeviceFleetPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText("无可信实时样本")).toBeVisible();
    expect(screen.getByText(/2 条规则命中记录，其中 0 条命中独立 IOC/)).toBeVisible();
    expect(screen.getByText("7 毫秒")).toBeVisible();
    expect(screen.getByText("3 分钟")).toBeVisible();
  });

  it("keeps unverified historical counts out of the delta column", async () => {
    vi.mocked(fleetApi.getCollectorGaps).mockResolvedValue({
      items: [{ id: "old", source: "KERNEL_AUDIT", reason: "audit_group_full", legacy_reported: 905,
        recorded_ms: sampled, reported_ms: sampled, from_ms: null, to_ms: null, location_truncated: false }],
      limit_per_source: 64, truncated_sources: ["KERNEL_AUDIT"],
    });
    render(<DeviceFleetPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText("无可核实增量")).toBeVisible();
    expect(screen.getByText("旧版读数 905 · 不可累加")).toBeVisible();
    expect(screen.getByText(/还有更早记录/)).toBeVisible();
  });

  // 跨组件入口直接使用宿主 spool、BMS 分页经 TLS 与 PostgreSQL 投影后的设备接口结果。
  if (process.env.EDR_FLEET_FIXTURES) {
    it("renders the persisted fleet replay without conflating three gap windows", async () => {
      const json = (name: string) => JSON.parse(
        readFileSync(`${process.env.EDR_FLEET_FIXTURES}/${name}.json`, "utf8"),
      );
      vi.mocked(fleetApi.getCollectionCoverage).mockResolvedValue({
        ...json("gap"), file_watch: json("watch"),
      });
      vi.mocked(fleetApi.getInventory).mockResolvedValue(json("inventory"));
      vi.mocked(fleetApi.getNetSnapshot).mockResolvedValue(json("network"));
      render(<DeviceFleetPage />);
      fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
      expect(await screen.findByText(/当前上行缺口正在累计.*最近发生.*入口丢弃 13/)).toBeVisible();
      expect(screen.getByText(/已入队，尚未确认.*入口丢弃 11/)).toBeVisible();
      expect(screen.getByText(/历史上行缺口已确认.*入口丢弃 7/)).toBeVisible();
      expect(screen.getByText(/保留上次完整基线.*100 个包/)).toBeVisible();
      expect(screen.getByText(/查询返回码 16201/)).toBeVisible();
      expect(screen.getByText(/网络快照已过期，仅供历史参考/)).toBeVisible();
      expect(screen.getByText(/采集年龄 20 小时/)).toBeVisible();
      expect(screen.getByText(/接收年龄 0 秒/)).toBeVisible();
      expect(screen.getByText(/已观测 1 个挂载 ID/)).toBeVisible();
      expect(screen.getAllByText("挂载 ID 67")).toHaveLength(2);
      expect(screen.getByText("目录不存在")).toBeVisible();
      expect(screen.getByText("权限拒绝")).toBeVisible();
      expect(screen.getByText(/预计下次补挂巡查/)).toBeVisible();
      console.log("FLEET_CPP_SOC_UI_PASS");
    });
  }

  it("never infers confirmation from a closed interval or a permanent rejection", async () => {
    const interval = { from_ms: sampled - 5000, to_ms: sampled - 4000 };
    vi.mocked(fleetApi.getCollectionCoverage).mockResolvedValue({
      ...coverage, uplink_gap: interval,
      uplink_gap_reports: { rejected: interval, unknown: interval },
    });
    render(<DeviceFleetPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/上行损失报告被拒收/)).toBeVisible();
    expect(screen.getByText(/历史上行缺口未提供确认凭据/)).toBeVisible();
    expect(screen.queryByText(/历史上行缺口已确认/)).toBeNull();
  });

  it("expires a visible network panel without waiting for a second request", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      vi.mocked(fleetApi.getNetSnapshot).mockResolvedValue({
        bootRelation: "same", freshness: "fresh", stale: false, collectionStatus: "current",
        observationAgeMs: 599000, maxAgeMs: 600000,
      });
      await act(async () => { render(<DeviceFleetPage />); });
      await act(async () => fireEvent.click(screen.getByRole("button", { name: "Expand row" })));
      expect(screen.getByText("当前网络快照")).toBeVisible();
      await act(async () => vi.advanceTimersByTime(1001));
      expect(screen.getByText(/网络快照已过期/)).toBeVisible();
      expect(screen.queryByText("当前网络快照")).toBeNull();
      expect(fleetApi.getNetSnapshot).toHaveBeenCalledTimes(1);
    } finally {
      cleanup();
      vi.useRealTimers();
    }
  });

  it("keeps a recent snapshot from a previous boot historical", async () => {
    vi.mocked(fleetApi.getNetSnapshot).mockResolvedValue({
      bootRelation: "different", collectionStatus: "current", observationAgeMs: 5,
      stale: true, freshness: "historical",
    });
    render(<DeviceFleetPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/来自其他启动实例，仅供历史参考/)).toBeVisible();
    expect(screen.queryByText("当前网络快照")).toBeNull();
  });

  it("cancels abandoned list loads and ignores a late response after StrictMode remount", async () => {
    let resolveOld!: () => void;
    const list = vi.mocked(fleetApi.listConnectors);
    list.mockImplementationOnce(() => new Promise((resolve) => { resolveOld = () => resolve([]); }));
    const { unmount } = render(<StrictMode><DeviceFleetPage /></StrictMode>);
    expect(await screen.findByText("board-a")).toBeVisible();
    expect(list.mock.calls[0][0]?.aborted).toBe(true);
    expect(list.mock.calls[1][0]?.aborted).toBe(false);
    expect(list.mock.calls[1][1]).toEqual({ skipGlobalErrorToast: true });
    await act(async () => resolveOld());
    expect(screen.getByText("board-a")).toBeVisible();
    unmount();
    expect(list.mock.calls[1][0]?.aborted).toBe(true);
  });

  it("only reports no devices on a successful empty response and retries initial failures", async () => {
    vi.mocked(fleetApi.listConnectors)
      .mockRejectedValueOnce(new Error("Network Error"))
      .mockResolvedValueOnce([]);
    render(<DeviceFleetPage />);
    expect(screen.getByLabelText("正在加载设备列表")).toBeVisible();
    expect(await screen.findByText("设备列表加载失败")).toBeVisible();
    expect(screen.getByText(/网络连接失败/)).toBeVisible();
    expect(screen.queryByText(/没有可见设备|暂无数据|No data/)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "重试设备列表" }));
    expect(await screen.findByText("当前没有可见设备或连接器")).toBeVisible();
    expect(screen.queryByText("设备列表加载失败")).toBeNull();
  });

  it("keeps the last list on failure and recovers once connectivity returns", async () => {
    const list = vi.mocked(fleetApi.listConnectors);
    render(<DeviceFleetPage />);
    expect(await screen.findByText("board-a")).toBeVisible();
    list.mockRejectedValueOnce(new Error("Request timed out"));
    fireEvent.click(screen.getByRole("button", { name: /刷\s*新/ }));
    expect(await screen.findByText("设备列表刷新失败")).toBeVisible();
    expect(screen.getByText(/请求超时.*上次成功更新.*数据可能已过期/)).toBeVisible();
    expect(screen.getByText("board-a")).toBeVisible();
    list.mockResolvedValueOnce([]);
    await act(async () => { window.dispatchEvent(new Event("online")); });
    expect(screen.queryByText("设备列表刷新失败")).toBeNull();
    expect(screen.queryByText("board-a")).toBeNull();
    expect(screen.getByText("当前没有可见设备或连接器")).toBeVisible();
    await act(async () => { window.dispatchEvent(new Event("online")); });
    expect(list).toHaveBeenCalledTimes(3);
  });

  it("marks an aging list without polling every connector", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      await act(async () => { render(<DeviceFleetPage />); });
      await act(async () => vi.advanceTimersByTime(90_000));
      expect(screen.getByText(/状态可能已过期，请刷新/)).toBeVisible();
      expect(fleetApi.listConnectors).toHaveBeenCalledTimes(1);
      expect(fleetApi.getCollectionCoverage).not.toHaveBeenCalled();
    } finally {
      cleanup();
      vi.useRealTimers();
    }
  });

  it("distinguishes a degraded probe from an offline one and does not infer heartbeat from last sync", async () => {
    const probe = { source_product: "ohos_probe", display_name: "Board", capabilities: {} };
    vi.mocked(fleetApi.listConnectors).mockResolvedValue([
      { ...probe, connector_id: "a", status: "online", health: "degraded",
        last_sync_at: new Date(sampled).toISOString(),
        health_reasons: ["heartbeat_stale", "source_stale:KERNEL_AUDIT", "uplink_backlog:alert", "clock_untrusted"] },
      { ...probe, connector_id: "b", status: "offline", health_reasons: ["tcp_disconnected"] },
    ]);
    render(<DeviceFleetPage />);
    const degraded = within((await screen.findByText("降级")).closest("tr")!);
    expect(degraded.getByText("心跳已过期")).toBeVisible();
    expect(degraded.getByText(/采集源数据已过期.*KERNEL_AUDIT/)).toBeVisible();
    expect(degraded.getByText("上行告警仍有积压")).toBeVisible();
    expect(degraded.getByText("设备时钟异常")).toBeVisible();
    expect(degraded.getByText(new Date(sampled).toLocaleString())).toBeVisible();
    expect(within(screen.getByText("离线").closest("tr")!).getByText("TCP 连接已断开")).toBeVisible();
  });

  it("区分主网关在线和采集未恢复，刷新后只显示当前状态", async () => {
    vi.mocked(fleetApi.listConnectors).mockResolvedValueOnce([{
      connector_id: "board-a", source_product: "ohos_probe", display_name: "Board A",
      status: "degraded", health: "degraded", capabilities: {},
      health_reasons: ["collector_unavailable"],
    }]);
    render(<DeviceFleetPage />);
    expect(await screen.findByText("网关已上报心跳，采集快照暂不可用")).toBeVisible();
    expect(screen.getByText(/异常设备 1 台/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: /刷\s*新/ }));
    expect(await screen.findByText("在线")).toBeVisible();
    expect(screen.queryByText(/采集快照暂不可用/)).toBeNull();
    expect(screen.getByText(/异常设备 0 台/)).toBeVisible();
  });

  it("覆盖详情分别展示首次等待、历史采集快照和恢复，不误报离线", () => {
    const pending = { ...coverage, heartbeat_freshness: "stale", collector_unavailable: true };
    const { rerender } = render(<CollectionCoveragePanel view={{
      ...pending, received_at_ms: null, sampled_at_ms: null, sources: [],
      file_watch: null, audit_activity: null,
    }} />);
    expect(screen.getByText("网关在线，尚未收到采集快照。")).toBeVisible();
    rerender(<CollectionCoveragePanel view={pending} />);
    expect(screen.getByText(/网关在线，采集快照暂不可用/)).toBeVisible();
    expect(screen.queryByText(/设备已离线或覆盖心跳超时/)).toBeNull();
    rerender(<CollectionCoveragePanel view={coverage} />);
    expect(screen.getByText("覆盖快照 · 新鲜")).toBeVisible();
    expect(screen.queryByText(/网关在线/)).toBeNull();
    rerender(<CollectionCoveragePanel view={{ ...coverage, heartbeat_freshness: "stale" }} />);
    expect(screen.getByText(/设备已离线或覆盖心跳超时/)).toBeVisible();
  });

  it("names the protected spool channel and does not call a confirmed gap a current outage", async () => {
    vi.mocked(fleetApi.listConnectors).mockResolvedValue([
      {
        connector_id: "a", source_product: "ohos_probe", display_name: "Board", status: "online",
        health: "degraded", capabilities: {},
        health_reasons: ["uplink_rejected:receipt", "uplink_loss_unacked", "source_stale:BMS_INVENTORY"],
      },
    ]);
    vi.mocked(fleetApi.getCollectionCoverage).mockResolvedValue({
      ...coverage,
      uplink_gap: { from_ms: sampled - 5000, to_ms: sampled - 4000, reason: "uplink_spool_loss" },
      uplink_loss_counts: { alert_full: 2, receipt_full: 1 },
      uplink_gap_reports: { confirmed: {
        boot_id: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", process_observer_id: "42-1",
        from_ms: sampled - 5000, to_ms: sampled - 4000, ack_at_ms: sampled - 3000,
        counts: { alert_full: 2, receipt_full: 1, gap_full: 2 },
        gap_rejections: { "KERNEL_PROCFS/writer_entry_evicted": 2 },
        gap_requeued: { "KERNEL_PROCFS/writer_entry_evicted": 1 },
      } },
    });
    render(<DeviceFleetPage />);
    expect(await screen.findByText("回执通道拒绝新记录，尚未入队")).toBeVisible();
    expect(screen.getByText("上行损失报告已入队，尚未确认")).toBeVisible();
    expect(screen.getByText(/采集源数据已过期.*BMS_INVENTORY/)).toBeVisible();
    fireEvent.click(screen.getByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/历史上行缺口已确认.*确认于/)).toBeVisible();
    expect(screen.getByText(/启动 aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.*探针实例 42-1/)).toBeVisible();
    expect(screen.getByText(/告警拒入 2，回执拒入 1/)).toBeVisible();
    expect(screen.getByText(/拒入 KERNEL_PROCFS\/writer_entry_evicted × 2（其中 1 条随后入队）/)).toBeVisible();
    expect(screen.queryByText("上行数据存在缺口")).toBeNull();
  });

  it("retains prior panel data on refresh failure and retries only that panel", async () => {
    render(<DeviceFleetPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/wlan0/)).toBeVisible();
    vi.mocked(fleetApi.getNetSnapshot).mockRejectedValueOnce(new Error("网络快照不可用"));
    fireEvent.click(screen.getByRole("button", { name: /刷\s*新/ }));
    expect(await screen.findByText("网络环境刷新失败")).toBeVisible();
    expect(screen.getByText(/wlan0/)).toBeVisible();
    expect(screen.getByText(/网络快照不可用.*数据可能已过期/)).toBeVisible();
    vi.mocked(fleetApi.getNetSnapshot).mockResolvedValueOnce({ interfaces: [{ name: "eth0" }] });
    fireEvent.click(screen.getByRole("button", { name: "重试网络环境" }));
    expect(await screen.findByText(/eth0/)).toBeVisible();
    expect(screen.queryByText("网络环境刷新失败")).toBeNull();
    expect(fleetApi.listConnectors).toHaveBeenCalledTimes(2);
    expect(fleetApi.getCollectionCoverage).toHaveBeenCalledTimes(2);
    expect(fleetApi.getInventory).toHaveBeenCalledTimes(2);
  });

  it("labels queued inventory and keeps previous disk ages separate from current status", async () => {
    vi.mocked(fleetApi.getInventory).mockResolvedValue({
      software_inventory: {},
      inventory_health: { status: "assembling", reason: "queued_on_device", pending: [] },
    });
    vi.mocked(fleetApi.getCollectionCoverage).mockResolvedValue({
      ...coverage, uplink_busy: true, uplink_last_disk_sample_ms: sampled - 5000,
      uplink_last_disk_ages: { gap: 61000 },
      uplink_lanes: [{ lane: "gap", disk_pending: null, memory_pending: false, oldest_pending_age_ms: null }],
    });
    render(<DeviceFleetPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/设备清单已落盘/)).toBeVisible();
    expect(await screen.findByText(/磁盘队列采样繁忙/)).toBeVisible();
    expect(await screen.findByText(/上次磁盘采样.*1 分钟/)).toBeVisible();
    expect(screen.queryByText("无积压")).toBeNull();
  });

  it("distinguishes lost inventory and stale interfaces from a current empty snapshot", async () => {
    vi.mocked(fleetApi.getInventory).mockResolvedValue({
      software_inventory: { reclaimed: true },
      inventory_health: { status: "resync_required", reason: "baseline_lost", pending: [] },
    });
    vi.mocked(fleetApi.getNetSnapshot).mockResolvedValue({
      interfacesValid: false, interfacesKnown: true, routesValid: true,
    });
    render(<DeviceFleetPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/清单基线已失效/)).toBeVisible();
    expect(await screen.findByText("接口读取失败，显示上次结果")).toBeVisible();
    expect(screen.queryByText("路由状态未知")).toBeNull();
  });
  it("区分稳定设备标识、系统版本和设备级清单的身份缺口", async () => {
    vi.mocked(fleetApi.listConnectors).mockResolvedValue([{
      connector_id: "rk3.2-001", source_product: "ohos_probe", display_name: "board",
      status: "online", capabilities: {}, os_version: "7.0.0.39", probe_build_version: null,
    }]);
    vi.mocked(fleetApi.getInventory).mockResolvedValue({
      software_inventory: { total: 48, pageCount: 1 },
      inventory_health: { status: "current", reason: "", pending: [], baselineComplete: true },
      asset_identity: { scope: "device_aggregate", state: "unknown", asset_count: 48,
        complete_count: 0, partial_count: 0, unknown_count: 48, users: [], duplicate_bundle_names: [],
        missing_fields: { user: 48, signature: 48 }, assets: [] },
    });
    render(<DeviceFleetPage />);
    expect(await screen.findByText("rk3.2-001")).toBeVisible();
    expect(screen.getByText(/系统版本 7.0.0.39 · 探针构建 未上报/)).toBeVisible();
    await userEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/设备聚合清单.*用户未知 48.*签名状态未知 48/)).toBeVisible();
    expect(screen.queryByText(/按用户安装实例展示|已核齐/)).toBeNull();
  });

  it("keeps same-name installations separate for different users", async () => {
    vi.mocked(fleetApi.getInventory).mockResolvedValue({
      software_inventory: {
        total: 2,
        bundleInstances: {
          "100:com.example.shared": {
            instanceKey: "100:com.example.shared", name: "com.example.shared", userId: 100,
            versionCode: 3, installSource: "store", signatureState: "verified", disabled: false,
          },
          "101:com.example.shared": {
            instanceKey: "101:com.example.shared", name: "com.example.shared", userId: 101,
            versionCode: 4, installSource: "store", signatureState: "verified", disabled: true,
          },
        },
      },
    });
    render(<DeviceFleetPage />);
    await userEvent.click(await screen.findByRole("button", { name: "Expand row" }));
    expect((await screen.findAllByText("100")).length).toBeGreaterThanOrEqual(1);
    expect(screen.getByText("101")).toBeVisible();
    expect(screen.getAllByText("com.example.shared")).toHaveLength(2);
  });

  it("renders coverage and network while inventory is pending, then retries only inventory", async () => {
    let failInventory: (error: Error) => void = () => {};
    vi.mocked(fleetApi.getInventory).mockImplementationOnce(() => new Promise((_resolve, reject) => {
      failInventory = reject;
    }));
    const user = userEvent.setup();
    render(<DeviceFleetPage />);
    await user.click(await screen.findByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/wlan0/)).toBeVisible();
    expect(screen.getByLabelText("正在加载软件清单")).toBeVisible();

    // 限定到命中的行再核对可访问名称，避免反复遍历展开区所有表格。
    const cell = (name: string) => {
      const row = screen.getByText(name).closest("tr")!;
      return within(row).getByRole("cell", { name });
    };
    const source = cell("文件 watch").closest("tr")!;
    expect(within(source).getByText("按事件触发")).toBeVisible();
    expect(within(source).getByText(new Date(sampled - 5000).toLocaleString())).toBeVisible();
    expect(within(source).getByText(new Date(sampled - 4000).toLocaleString())).toBeVisible();
    expect(within(source).getByText(/达到 watch 上限.*至/)).toBeVisible();
    expect(within(source).getByText(/队列丢弃.*至/)).toBeVisible();
    const denied = cell("/mnt/media_rw").closest("tr")!;
    expect(within(denied).getByText("权限拒绝")).toBeVisible();
    const watch = cell("挂载 ID 17").closest("tr")!;
    expect(within(watch).getByRole("cell", { name: "/data/app/el2" })).toBeVisible();
    expect(within(watch).getAllByRole("cell", { name: "100" })).toHaveLength(2);
    expect(within(watch).getByText("2 个应用，每个 1–2 个目录")).toBeVisible();
    expect(screen.getByText("2 个目录等待下轮续扫")).toBeVisible();
    expect(screen.getByText("40 / 41")).toBeVisible();
    expect(screen.getByText("100 / #17")).toBeVisible();
    expect(screen.getByText("files #39")).toBeVisible();
    expect(screen.getByText(/拒权 9 秒 · 结束于/)).toBeVisible();
    expect(screen.getByText("12 秒 / 22 秒")).toBeVisible();
    expect(screen.getByText(/等待配额 · 11 秒 · errno 28/)).toBeVisible();
    expect(screen.getByText(/另有 2 个目录未列出/)).toBeVisible();
    expect(screen.getByText(/因限额从未监听 23/)).toBeVisible();
    expect(screen.getByText(/业务排队 1 · 首次等待 0 · 目标 10 分钟/)).toBeVisible();
    expect(screen.getByText(/当前最长 11 秒 · 历史最长 37 秒 · 超期 0/)).toBeVisible();
    expect(screen.getByText(/入口与普通目录排队 33 · 首次等待 24/)).toBeVisible();
    expect(screen.getByText(/当前最长 1.1 小时 · 历史最长 1.2 小时 · 超期 2/)).toBeVisible();
    expect(screen.getByText(/磁盘 GAP 主队列 896 行/)).toBeVisible();
    expect(screen.getByText(/原件保留区 5 \/ 512 行/)).toBeVisible();
    expect(screen.getByText(/熵采样 · 正常/)).toBeVisible();
    expect(screen.getByText(/熵采样队列已满.*至/)).toBeVisible();
    expect(screen.getByText("4 分钟")).toBeVisible();
    expect(screen.getByText("安装标签不匹配 · data_app_el1_file")).toBeVisible();
    expect(cell("/data/local/tmp/edr_canary")).toBeVisible();
    expect(screen.getByText("诱饵内容已变更")).toBeVisible();
    expect(screen.getByText("文件管理权限应用")).toBeVisible();
    expect(screen.getByText("1 分钟")).toBeVisible();
    const ptrace = cell("ptrace attach").closest("tr")!;
    expect(ptrace).toHaveAccessibleName(/^ptrace attach 已关闭/);
    expect(within(ptrace).getByText("已关闭")).toBeVisible();
    expect(screen.getByText("共 17 份 · 历史格式单播 1 · 标准格式 3 · 无效 9 · 截断 1 · 来源拒收 3")).toBeVisible();
    expect(screen.getByText("序号有效 1 条 · 格式错误 3 条")).toBeVisible();
    expect(screen.getByText("文件可写打开 · /data/local/tmp/payroll")).toBeVisible();
    const auditHistory = screen.getByText("ptrace attach · 仅 attach / seize").closest("tr")!;
    expect(within(auditHistory).getByText("64 条/秒")).toBeVisible();

    await act(async () => failInventory(new Error("清单暂不可用")));
    expect(await screen.findByText("软件清单加载失败")).toBeVisible();
    expect(screen.getByText(/wlan0/)).toBeVisible();
    expect(source).toBeVisible();
    await user.click(screen.getByRole("button", { name: "重试软件清单" }));
    expect(await screen.findByText(/com\.example/)).toBeVisible();
    expect(fleetApi.getInventory).toHaveBeenCalledTimes(2);
    expect(fleetApi.getNetSnapshot).toHaveBeenCalledTimes(1);
    expect(fleetApi.getCollectionCoverage).toHaveBeenCalledTimes(1);
  });

  it("aborts a collapsed device request and ignores its late result after reopening", async () => {
    let finishOld: (value: InventoryDetail) => void = () => {};
    vi.mocked(fleetApi.getInventory).mockImplementationOnce(() => new Promise((resolve) => {
      finishOld = resolve;
    }));
    const user = userEvent.setup();
    render(<DeviceFleetPage />);
    await user.click(await screen.findByRole("button", { name: "Expand row" }));
    await waitFor(() => expect(fleetApi.getInventory).toHaveBeenCalledTimes(1));
    const oldSignal = vi.mocked(fleetApi.getInventory).mock.calls[0][1];
    expect(oldSignal?.aborted).toBe(false);
    await user.click(screen.getByRole("button", { name: "Collapse row" }));
    expect(oldSignal?.aborted).toBe(true);
    await user.click(screen.getByRole("button", { name: "Expand row" }));
    expect(await screen.findByText(/com\.example/)).toBeVisible();
    await act(async () => finishOld({ software_inventory: { "old-snapshot": {} } }));
    expect(screen.queryByText(/old-snapshot/)).toBeNull();
  });

  it("refreshes only the open coverage panel and shows when its heartbeat ages out", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      vi.mocked(fleetApi.getCollectionCoverage)
        .mockResolvedValueOnce(coverage)
        .mockResolvedValue({ ...coverage, heartbeat_freshness: "stale" });
      await act(async () => { render(<DeviceFleetPage />); });
      await act(async () => fireEvent.click(screen.getByRole("button", { name: "Expand row" })));
      expect(screen.getByText("覆盖快照 · 新鲜")).toBeVisible();
      await act(async () => vi.advanceTimersByTime(30_000));
      expect(screen.getByText("覆盖快照 · 已过期")).toBeVisible();
      expect(fleetApi.getInventory).toHaveBeenCalledTimes(1);
      expect(fleetApi.getNetSnapshot).toHaveBeenCalledTimes(1);
      await act(async () => fireEvent.click(screen.getByRole("button", { name: "Collapse row" })));
      await act(async () => vi.advanceTimersByTime(30_000));
      expect(fleetApi.getCollectionCoverage).toHaveBeenCalledTimes(2);
    } finally {
      cleanup();
      vi.useRealTimers();
    }
  });
});
