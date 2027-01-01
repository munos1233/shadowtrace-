import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App } from "antd";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useParams } from "react-router-dom";
import EventListPage from "../../src/pages/EventListPage";
import apiClient from "../../src/services/apiClient";
import { listEvents, triggerInvestigation } from "../../src/services/eventApi";

vi.mock("../../src/services/apiClient", () => {
  const client = { get: vi.fn() };
  return { default: client, apiClient: client };
});
beforeEach(() => { sessionStorage.clear(); });
vi.mock("../../src/services/eventApi", () => ({
  getInvestigationCapability: vi.fn(async () => ({ data: {
    can_analyze: true, can_propose_response: true, can_review_evidence: true,
    analysis_mode: "full_loop", model_state: "mock", disabled_reasons: [],
    evidence_version: 1, policy_version: "test", event_id: "evt-1",
  } })),
  listEvents: vi.fn(async () => ({ data: { total: 0, items: [] } })),
  triggerInvestigation: vi.fn(async () => ({ data: { status: "triaging" } })),
}));

let emit: (event: unknown) => void;
vi.mock("../../src/services/socketClient", () => ({
  socketClient: {
    ensureGlobalRoom: vi.fn(),
    disconnect: vi.fn(),
    onEvent: (fn: typeof emit) => { emit = fn; return () => {}; },
    isConnected: true,
  },
}));

const get = vi.mocked(apiClient.get);
const group = {
  group_id: "a.33.hash",
  tenant_id: "org",
  device_id: "d1",
  event_name: "PROC_EXEC",
  event_type: "A1_PROCESS",
  rule_id: "CHAIN_1",
  source_product: "ohos_probe",
  subject: "my.app",
  severity: "high",
  event_count: 6,
  occurrence_count: 72,
  first_seen: "2026-12-11T11:00:00Z",
  last_seen: "2026-12-11T11:03:00Z",
};

function Detail() {
  return <div>详情：{useParams().eventId}</div>;
}

function board(url = "/events") {
  render(
    <App>
      <MemoryRouter initialEntries={[url]}>
        <Routes>
          <Route path="/events" element={<EventListPage />} />
          <Route path="/events/:eventId" element={<Detail />} />
        </Routes>
      </MemoryRouter>
    </App>,
  );
  return userEvent.setup();
}

const SCOPE_A = { "x-soc-scope": "v1." + "a".repeat(64) };

describe("scoped event board", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.stubEnv("VITE_PROBE_SCOPED", "true");
    get.mockImplementation(async (url, options) => {
      const { category, page, page_size } = options?.params ?? {};
      if (url === "/source-records/fork-row/probe-timeline") {
        return { data: { entries: [{
          source_event_id: "fork-1", source_revision: 1, occurred_at: group.last_seen,
          event_name: "PROC_FORK", relationship: "anchor", matched_dimensions: [], context: {},
          signature_evidence: [{ scope: "installed_hap", binding: "unbound" }],
        }], window_seconds: 600, limited: false } };
      }
      if (String(url).includes("raw-sources")) {
        return { data: { total: 1, page, page_size, items: [{
          source_record_id: "fork-row", source_object_id: "fork-1", device_id: "d1",
          source_product: "ohos_edr_probe", event_name: "PROC_FORK", event_type: "A1_PROCESS",
          severity: "low", seen_at: group.last_seen, occurrence_count: 2, security_event_id: null,
        }] } };
      }
      if (url.endsWith("/members")) {
        return { headers: SCOPE_A, data: { total: 6, page, page_size, items: [{
          title: `事件 ${page}`, event_id: `evt-${page}`, seen_at: group.last_seen,
          severity: "high", status: page === 1 ? "new" : "closed", occurrence_count: 5,
        }] } };
      }
      return { headers: SCOPE_A, data: {
        total: 30, page, page_size, category, bucket_seconds: 600,
        items: [{ ...group, event_name: category === "telemetry" ? "PROC_FORK" : "PROC_EXEC" }],
      } };
    });
  });
  afterEach(() => { vi.unstubAllEnvs(); });

  it("shows ordered HDC facts and separates paired command evidence", async () => {
    get.mockImplementation(async (url, options) => {
      const { category = "alerts", page = 1, page_size = 20 } = options?.params ?? {};
      if (url.endsWith("/members")) {
        const first = url.includes("t.33.");
        const common = { seen_at: group.first_seen, occurrence_count: 1, severity: "medium" };
        return { headers: SCOPE_A, data: { total: first ? 1 : 2, page, page_size, items: first ? [{
          ...common, event_id: "p", title: "参数通知", parameter_key: "persist.hdc.mode.usb",
          parameter_batch: 5, parameter_sequence: 7, parameter_transition: "first_seen", parameter_risk: "unknown",
        }] : ["parent", "child"].map(role => ({
          ...common, event_id: role, command_role: role, explicit_option: role === "parent",
          command_generation: role === "parent" ? "3006/6012/2" : "3008/6013/2",
          title: "编码命令", status: "new",
        })) } };
      }
      return { headers: SCOPE_A, data: { total: 2, page, page_size, category, bucket_seconds: 600, items: [
        { ...group, group_id: "t.33.hash", event_name: "PERSIST_PARAM_MODIFIED", event_count: 1 },
        { ...group, event_name: "PROC_EXEC", event_count: 2 },
      ] } };
    });
    const user = board();
    await user.click(await screen.findByText("原始事件（1）"));
    expect(await screen.findByText("persist.hdc.mode.usb")).toBeVisible();
    expect(screen.getByText("通知批次 5")).toBeVisible();
    expect(screen.getByText("顺序 7")).toBeVisible();
    expect(screen.getByText(/首次观察 · 状态未知 · 操作者未确认/)).toBeVisible();
    await user.click(screen.getByText("原始事件（2）"));
    expect(await screen.findByText("父进程")).toBeVisible();
    expect(screen.getByText("子进程")).toBeVisible();
    expect(screen.getByText("PID 3008 · 出生刻度 6013 · 执行代次 2")).toBeVisible();
    expect(screen.getByText(/显式编码选项/)).toBeVisible();
    expect(screen.getByText(/编码或高熵参数/)).toBeVisible();
  });

  it("only loads a filtered group page, then the selected group's members on demand", async () => {
    const user = board("/events?page=2&severity=high");
    expect(await screen.findByText("PROC_EXEC")).toBeInTheDocument();
    expect(screen.getByText("72 次")).toBeInTheDocument();
    expect(screen.getByText(/org \/ d1/)).toBeInTheDocument();
    expect(screen.getByText("CHAIN_1")).toBeInTheDocument();
    expect(get).toHaveBeenCalledTimes(1);
    expect(get.mock.calls[0][0]).toBe("/events/alert-groups");
    const params = get.mock.calls[0][1]?.params;
    expect(params).toMatchObject({
      category: "alerts", severity: "high", page: 2, page_size: 20,
      start_time: expect.any(String),
    });
    expect(listEvents).not.toHaveBeenCalled();
    await user.click(screen.getByText("原始事件（6）"));
    expect(await screen.findByText("事件 1")).toBeInTheDocument();
    expect(get.mock.calls[1][0]).toBe("/events/alert-groups/a.33.hash/members");
    expect(get.mock.calls[1][1]?.params).toMatchObject({
      severity: "high", page: 1, page_size: 5, start_time: params.start_time,
    });
    await user.click(screen.getByRole("button", { name: "触发研判 evt-1" }));
    await screen.findByTestId("investigation-policy-version");
    await user.click(screen.getByText("开始调查"));
    await waitFor(() => expect(triggerInvestigation).toHaveBeenCalledWith("evt-1", {
      includeResponseExecution: false, generateReport: true,
      evidenceVersion: 1, policyVersion: "test",
    }));
    expect(triggerInvestigation).toHaveBeenCalledTimes(1);
  });

  it("paginates members, disables closed items and links to the actual raw ID", async () => {
    const user = board("/events?days=0&view=alerts&page_size=50");
    await user.click(await screen.findByText("原始事件（6）"));
    await screen.findByText("事件 1");
    await user.click(screen.getByText("2"));
    expect(await screen.findByText("事件 2")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "触发研判 evt-2" })).toBeDisabled();
    expect(get.mock.calls[2][1]?.params).toMatchObject({ page: 2, page_size: 5 });
    await user.click(screen.getByText("事件 2"));
    expect(await screen.findByText("详情：evt-2")).toBeInTheDocument();
  });

  it("separates telemetry from all raw events and never injects a socket row", async () => {
    const user = board("/events?view=alerts&page=2");
    await screen.findByText("PROC_EXEC");
    act(() => emit({ type: "event_created", payload: { event_id: "not-scoped" } }));
    expect(screen.queryByText("not-scoped")).not.toBeInTheDocument();
    await user.click(screen.getByText("普通遥测"));
    expect(await screen.findByText("PROC_FORK")).toBeInTheDocument();
    expect(get.mock.calls[1][1]?.params).toMatchObject({ category: "telemetry", page: 1 });
    expect(listEvents).not.toHaveBeenCalled();
    await user.click(screen.getByText("全部原始事件"));
    expect(await screen.findByText("PROC_FORK")).toBeInTheDocument();
    expect(screen.getByText("遥测，无案件状态")).toBeInTheDocument();
    expect(screen.queryByText("待处置")).not.toBeInTheDocument();
    expect(listEvents).not.toHaveBeenCalled();
    expect(get.mock.calls.some((call) => String(call[0]).includes("raw-sources"))).toBe(true);
    await user.click(screen.getByRole("button", { name: "查看来源时间线" }));
    await waitFor(() => expect(screen.getByText("安装身份未绑定 · 运行时完整性未验证")).toBeVisible());
    expect(screen.getByText("来源修订 1")).toBeVisible();
    expect(triggerInvestigation).not.toHaveBeenCalled();
  });

  it("clears previously visible groups on a failed scope refresh", async () => {
    const user = board();
    await screen.findByText("PROC_EXEC");
    get.mockRejectedValueOnce(new Error("denied"));
    await user.click(screen.getByRole("button", { name: /刷\s*新/ }));
    expect(await screen.findByText(/分组加载失败/)).toBeInTheDocument();
    expect(screen.queryByText("PROC_EXEC")).not.toBeInTheDocument();
  });
});
