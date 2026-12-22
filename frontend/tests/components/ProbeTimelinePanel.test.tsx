import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import ProbeTimelinePanel from "../../src/components/storyline/ProbeTimelinePanel";
import { apiClient } from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", () => ({ apiClient: { get: vi.fn() } }));

const entry = {
  source_event_id: "proc-exec", occurred_at: "2026-12-10T08:00:00.005Z", event_name: "PROC_EXEC",
  relationship: "same_execution", matched_dimensions: ["process_exec", "bundle_name"],
  subject_observation: "kernel_event", boot_id: "11111111-2222-3333-4444-555555555555",
  pid: 101, process_start_ticks: "9007199254740993", process_observer_id: "88-1000",
  process_exec_generation: "1", process_identity_timing: null, context: { bundle_name: "app.shared" },
  installation_certificate: { certificate_status: "digest_confirmed", certificate_sha256: "a".repeat(64) },
  executable_integrity: { fs_verity: "unsupported" },
};
const data = {
  entries: [
    entry,
    {
      ...entry, source_event_id: "fd-writer", event_name: "FILE_WRITE",
      relationship: "shared_context", matched_dimensions: ["bundle_name"],
      subject_observation: "fd_candidate", installation_certificate: null, executable_integrity: null,
    },
  ],
  window_seconds: 600,
  limited: true,
};

describe("ProbeTimelinePanel", () => {
  beforeEach(() => vi.resetAllMocks());
  afterEach(cleanup);

  it("distinguishes a delayed audit open from a directly observed writer", async () => {
    const anchor = {
      ...entry, relationship: "anchor", event_name: "FILE_CLOSE_WRITE", subject_observation: "audit_open_candidate",
      writer_audit_state: "open_candidate", writer_audit_serial: 123, writer_audit_operation: "openat2",
      writer_open_age_ms: 2, writer_evidence_id: "evt-1-writer", process_identity_trusted: false,
    };
    vi.mocked(apiClient.get).mockResolvedValueOnce({ data: { ...data, entries: [anchor] } });
    render(<ProbeTimelinePanel eventId="writer" />);
    expect(await screen.findByText("Audit 打开者候选")).toBeVisible();
    expect(screen.getByText("已观测可写打开，实际写入者待核")).toBeVisible();
    expect(screen.getByText("Audit #123 · openat2 · 距关闭观测 2 ms")).toBeVisible();
    expect(screen.getByText("补证 ID evt-1-writer")).toBeVisible();
    expect(screen.queryByText("内核直接观测")).toBeNull();
  });

  it("keeps the process chain readable when shared context is noisy", async () => {
    const weak = Array.from({ length: 8 }, (_, i) => ({ ...data.entries[1], source_event_id: `weak-${i}` }));
    const anchor = { ...entry, source_event_id: "anchor", relationship: "anchor" };
    vi.mocked(apiClient.get).mockResolvedValueOnce({ data: { ...data, entries: [anchor, entry, ...weak] } });
    const user = userEvent.setup();
    render(<ProbeTimelinePanel eventId="noisy" />);
    const button = await screen.findByText("展开 8 条弱关联");
    expect(screen.queryByText("FILE_WRITE")).toBeNull();
    expect(screen.getAllByText("PROC_EXEC")).toHaveLength(2);
    await user.click(button);
    expect(screen.getAllByText("FILE_WRITE")).toHaveLength(8);
    expect(apiClient.get).toHaveBeenCalledOnce();
  });

  it("links only complete parent identities and separates the weak context from the tree", async () => {
    const anchor = {
      ...entry, source_event_id: "anchor", relationship: "anchor", matched_dimensions: [],
      ppid: 50, parent_start_ticks: "400", process_identity_trusted: true,
      source_layer: "KERNEL_NETLINK", source_domain: "PROC", context: { comm: "main" },
    };
    const relative = {
      ...anchor, relationship: "parent_child", matched_dimensions: ["parent_process"],
      ppid: 101, parent_start_ticks: entry.process_start_ticks, pid: 120,
      process_start_ticks: "9007199254740994", context: { comm: "worker" },
    };
    const child = { ...relative, source_event_id: "child" };
    vi.mocked(apiClient.get).mockResolvedValue({ data: {
      ...data, limit_reasons: ["context_candidate_limit", "result_limit"],
      entries: [
        { ...relative, source_event_id: "parent", pid: 50, process_start_ticks: "400",
          ppid: 1, parent_start_ticks: "10", context: { comm: "supervisor" } },
        anchor,
        { ...anchor, source_event_id: "exec", relationship: "same_execution", matched_dimensions: ["process_exec"] },
        child, { ...child, source_event_id: "child-again" },
        { ...relative, source_event_id: "wrong-ticks", parent_start_ticks: "9007199254740992", context: { comm: "reused" } },
        { ...relative, source_event_id: "other-boot", boot_id: "different", context: { comm: "another" } },
        { ...relative, source_event_id: "fd", subject_observation: "fd_candidate", context: { comm: "candidate" } },
        { ...relative, source_event_id: "late", process_identity_timing: "live_lookup", context: { comm: "late" } },
        { ...relative, source_event_id: "weak", relationship: "shared_context", matched_dimensions: ["comm"],
          context: { comm: "context-only" }, occurred_at: "2026-12-10T08:00:00.006Z" },
      ],
    } });
    render(<ProbeTimelinePanel eventId="current" />);
    const tree = within(await screen.findByRole("region", { name: "进程树" }));
    expect(tree.getByText("父进程")).toBeVisible();
    expect(tree.getByText("supervisor")).toBeVisible();
    expect(tree.getByText("当前进程")).toBeVisible();
    expect(tree.getByText("2 条观测")).toBeVisible();
    expect(tree.getByText("子进程")).toBeVisible();
    expect(tree.getByText("worker")).toBeVisible();
    expect(tree.queryByText(/reused|another|candidate|late|context-only/)).toBeNull();
    expect(screen.getByText(/弱关联仅共享上下文.*因果关系/)).toBeVisible();
    expect(screen.getByText(/共享上下文候选过多、关联记录超过展示上限/)).toBeVisible();
    const events = within(screen.getByRole("table", { name: "证据时间线" }));
    expect(events.getByText("晚 0.001 秒")).toBeVisible();
    expect(events.getByText("仅共享：进程名")).toBeVisible();
    expect(events.getAllByText("KERNEL_NETLINK / PROC").length).toBeGreaterThan(0);
  });

  it("keeps an untrusted anchor visible without drawing a process tree", async () => {
    const anchor = { ...entry, relationship: "anchor", matched_dimensions: [], process_identity_trusted: false };
    vi.mocked(apiClient.get).mockResolvedValueOnce({ data: { ...data, limited: false, entries: [anchor] } })
      .mockResolvedValueOnce({ data: { ...data, limited: false, entries: [{ ...anchor, boot_id: null }] } });
    const { rerender } = render(<ProbeTimelinePanel eventId="only-anchor" />);
    expect(await screen.findByText(/缺少可信的进程身份/)).toBeVisible();
    expect(screen.getByText(/仅有当前事件/)).toBeVisible();
    expect(screen.getByText("当前事件")).toBeVisible();
    expect(screen.queryByRole("tree")).toBeNull();
    rerender(<ProbeTimelinePanel eventId="missing-boot" />);
    expect(await screen.findByText(/缺少有效的启动标识/)).toBeVisible();
    expect(screen.queryByText(/仅有当前事件/)).toBeNull();
  });

  it("renders exact process identity, weak FD context and scoped installation evidence", async () => {
    vi.mocked(apiClient.get).mockResolvedValue({ data });
    render(<ProbeTimelinePanel eventId="soc/ev" />);
    const exec = (await screen.findByText("PROC_EXEC")).closest("tr")!;
    const fd = screen.getByText("FILE_WRITE").closest("tr")!;
    expect(within(exec).getByText(/9007199254740993/)).toBeVisible();
    expect(within(exec).getByText("同一执行代次")).toBeVisible();
    expect(within(exec).getByText("内核直接观测")).toBeVisible();
    expect(within(exec).getByText(/BMS 安装证书/)).toBeVisible();
    expect(within(exec).getByText("运行时完整性未验证")).toBeVisible();
    expect(within(exec).getByText("可执行路径 fs-verity · 不支持")).toBeVisible();
    expect(within(fd).getByText("FD 写者候选")).toBeVisible();
    expect(within(fd).getByText("仅共享上下文")).toBeVisible();
    expect(screen.getByText(/前后各 10 分钟.*查询上限/)).toBeVisible();
    expect(apiClient.get).toHaveBeenCalledWith("/events/soc%2Fev/probe-timeline", {
      signal: expect.any(AbortSignal),
    });
  });

  it("keeps supplementary certificates distinct from process proof", async () => {
    vi.mocked(apiClient.get).mockResolvedValue({ data: { ...data, entries: [{
      ...entry, independent_process: false, installation_certificate: null,
      signature_evidence: ["a", "b"].map(key => ({
        sampleKey: key, scope: "installed_hap", binding: "unbound",
        certificate_status: "digest_confirmed", certificate_sha256: key.repeat(64),
      })),
    }] } });
    render(<ProbeTimelinePanel eventId="supplement" />);
    expect(await screen.findByText("进程身份未独立核实，仅供研判")).toBeVisible();
    expect(screen.getAllByText("安装身份未绑定 · 运行时完整性未验证")).toHaveLength(2);
    expect(screen.getByText("b".repeat(64))).toBeVisible();
  });

  it("shows only the authorized revision and treats path status as an observation", async () => {
    vi.mocked(apiClient.get).mockResolvedValueOnce({ data: { ...data, entries: [{
      ...entry, source_revision: 2, signature_evidence: [
        { scope: "executable_path", binding: "path_observation", fs_verity: "not_enabled" },
      ],
    }] } }).mockResolvedValueOnce({ data: {
      entries: [], limited: true, limit_reasons: ["revision_unavailable"], window_seconds: 600,
    } });
    const { rerender } = render(<ProbeTimelinePanel sourceRecordId="src/1" />);
    expect(await screen.findByText("补充路径观测 · fs-verity 未启用")).toBeVisible();
    expect(screen.getByText("仅反映采样时的路径状态，未验证已映射文件")).toBeVisible();
    expect(screen.getByText("来源修订 2")).toBeVisible();
    expect(apiClient.get).toHaveBeenCalledWith("/source-records/src%2F1/probe-timeline", {
      signal: expect.any(AbortSignal),
    });
    rerender(<ProbeTimelinePanel sourceRecordId="other" />);
    expect(await screen.findByText("当前来源修订缺少可核对的观测，已隐藏旧版补证")).toBeVisible();
    expect(screen.queryByText("来源修订 2")).toBeNull();
  });

  it("retries a failed lookup and distinguishes an unlocated anchor", async () => {
    vi.mocked(apiClient.get).mockRejectedValueOnce(new Error("unavailable")).mockResolvedValueOnce({
      data: { entries: [], limited: false, window_seconds: 600 },
    });
    const user = userEvent.setup();
    render(<ProbeTimelinePanel eventId="missing" />);
    expect(await screen.findByText("探针时间线暂不可用")).toBeVisible();
    await user.click(screen.getByRole("button", { name: "重试" }));
    expect(await screen.findByText("缺少可用于定位时间线的原始观测")).toBeVisible();
    expect(screen.queryByText("探针时间线暂不可用")).toBeNull();
  });
});

it("分开展示组合依据、反证和未收到的来源", async () => {
  const ransomware = {
    directory: "/data/local/tmp/docs", gaps: ["references", "combination"],
    windows: [{
      event_id: "combined", reason: "combined", first_ms: 1000, last_ms: 5000,
      counts: { renameCount: 24, writeCount: 14, highEntropySamples: 3, extensionUnchanged: 24, archiveHeaders: 2 },
      claimed: 12, matched_objects: 1, references: [{
        event_id: "raw-7", file_path: "/data/local/tmp/docs/b", from_path: "/data/local/tmp/docs/a",
        paired: true, object_id: "1:24", timestamp_ms: 3000,
      }],
    }],
  };
  vi.mocked(apiClient.get).mockResolvedValueOnce({ data: { ...data, entries: [
    { ...entry, relationship: "anchor", event_name: "RANSOMWARE_ACTIVITY", ransomware },
  ] } });
  render(<ProbeTimelinePanel eventId="batch" />);
  const area = within(await screen.findByRole("region", { name: "文件活动证据" }));
  expect(area.getByText(/组合依据尚未核齐/)).toBeInTheDocument();
  expect(area.getByText(/归档文件头 2/)).toBeInTheDocument();
  expect(area.queryByText("组合依据已核对")).toBeNull();
  await userEvent.click(area.getByText("代表来源 1 / 12"));
  expect(area.getByText(/raw-7/)).toBeVisible();
});
