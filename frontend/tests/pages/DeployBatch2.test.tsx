import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { App as AntApp } from "antd";
import apiClient from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", async () => {
  const actual = await vi.importActual<typeof import("../../src/services/apiClient")>("../../src/services/apiClient");
  return { ...actual, default: { get: vi.fn(), post: vi.fn() } };
});
vi.mock("../../src/components/search/GlobalSearchBox", () => ({ default: () => null }));
vi.mock("../../src/stores/approvalStore", () => {
  const state = { unreadCount: 0, clearUnread: vi.fn(), initGlobalListener: vi.fn(), stopPolling: vi.fn() };
  return { useApprovalStore: (selector: (s: typeof state) => unknown) => selector(state) };
});
vi.mock("../../src/services/socketClient", () => ({
  socketClient: {
    connect: vi.fn(),
    ensureGlobalRoom: vi.fn(),
    disconnect: vi.fn(),
    subscribe: vi.fn(),
    onEvent: () => () => {},
    onStatus: (handler: (connected: boolean) => void) => {
      handler(false);
      return () => {};
    },
    isConnected: false,
    endpoint: "http://127.0.0.1:5176",
  },
}));

const get = vi.mocked(apiClient.get);

describe("第二批部署与操作体验", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("全部原始事件读取来源接口，而不是安全事件列表", async () => {
    const { default: EventListPage } = await import("../../src/pages/EventListPage");
    get.mockImplementation(async (url: string) => {
      if (url === "/events/raw-sources") {
        return { data: { total: 126965, page: 1, page_size: 20, items: [{
          source_record_id: "src-1", source_object_id: "src-1", device_id: "board-a",
          source_product: "ohos_probe", event_name: "PROC_FORK", event_type: "A1_PROCESS",
          severity: "low", seen_at: "2026-12-24T07:00:00Z", occurrence_count: 1,
        }] } };
      }
      return { data: { total: 6, items: [] } };
    });
    render(
      <AntApp>
        <MemoryRouter initialEntries={["/events?view=all"]}>
          <Routes><Route path="/events" element={<EventListPage />} /></Routes>
        </MemoryRouter>
      </AntApp>,
    );
    expect(await screen.findByText("PROC_FORK")).toBeInTheDocument();
    expect(screen.getByText(/board-a · PROC_FORK/)).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith("/events/raw-sources", expect.anything());
    expect(get.mock.calls.some(([url]) => url === "/events")).toBe(false);
  });

  it("受限权限菜单不展示工具审计和知识审核", async () => {
    get.mockResolvedValue({
      data: {
        pages: {
          events: true, incidents: true, approvals: true, fleet: true, commands: true,
          tools_audit: false, knowledge: false, governance: false, dashboard: false, ops: false,
        },
      },
    });
    const { default: MainLayout } = await import("../../src/layouts/MainLayout");
    render(
      <MemoryRouter initialEntries={["/events"]}>
        <MainLayout />
      </MemoryRouter>,
    );
    expect(await screen.findByText("事件看板")).toBeInTheDocument();
    await waitFor(() => expect(screen.queryByText("工具审计")).toBeNull());
    expect(screen.queryByText("知识审核")).toBeNull();
    expect(screen.queryByText("SOC 大屏")).toBeNull();
    expect(screen.getByTestId("realtime-status")).toHaveTextContent("实时连接中断");
  });

  it("调查主表和待核关联独立翻页，文件窗口可跳到对应告警", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    get.mockImplementation(async (url: string, config?: { params?: Record<string, unknown> }) => {
      if (url === "/incidents") {
        return { data: {
          queue_order: [], incidents: [], alerts: [], alert_total: 0, incident_total: 7,
          pending_total: 0, cross_domain: [], cross_domain_total: 0, pending: [],
        } };
      }
      if (url === "/incidents/pending") {
        const pendingPage = Number(config?.params?.page ?? 1);
        return { data: {
          total: 29, page: pendingPage, page_size: 20,
          items: [{ note_id: `p-${pendingPage}`, device_id: "board-a", file_path: `/pending/${pendingPage}`,
            reason: "object_only", observation_count: 1, observation_ids: ["o1"], distinct_objects: 1 }],
        } };
      }
      if (url === "/incidents/file-activity") {
        return { data: { items: [{
          activity_id: "case-a", publication_version: 1, device_id: "board-a", boot_id: "boot",
          directory: "/data/lab", first_seen: "2026-12-24T07:00:00Z", last_seen: "2026-12-24T07:00:10Z",
          observation_count: 2, object_count: 1, object_ids: ["obj"], writer: { strength: "unknown" },
          assessment: { detected_level: "high" }, evidence_truncated: false, state: "active",
          observation_ids: ["obs"], source_object_ids: ["src"], security_event_ids: ["evt-lab"],
        }], total: 1, page: 1, page_size: 20 } };
      }
      return { data: {} };
    });
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    expect(await screen.findByText(/\/pending\/1/)).toBeInTheDocument();
    const initialIncidentCalls = get.mock.calls.filter(([url]) => url === "/incidents").length;
    fireEvent.click(screen.getByText("下一页待核"));
    await waitFor(() => expect(get).toHaveBeenCalledWith("/incidents/pending", {
      params: { page: 2, page_size: 20 },
      signal: expect.any(AbortSignal),
    }));
    expect(await screen.findByText(/\/pending\/2/)).toBeInTheDocument();
    // 独立翻页待核批次不应重查主调查队列。
    expect(get.mock.calls.filter(([url]) => url === "/incidents").length).toBe(initialIncidentCalls);
    fireEvent.click(await screen.findByText("查看文件活动案件"));
    fireEvent.click(await screen.findByText("查看对应告警"));
    await waitFor(() => expect(get).toHaveBeenCalledWith("/incidents", {
      params: expect.objectContaining({ event_id: "evt-lab", page: 1, include_pending: false }),
    }));
  });

  it("工具审计把无权和空列表分开", async () => {
    const { ApiError } = await import("../../src/services/apiClient");
    const auditApi = await import("../../src/services/auditApi");
    vi.spyOn(auditApi, "listToolCalls").mockRejectedValue(new ApiError({
      error_code: "forbidden",
      error_message: "forbidden",
    }, 403));
    const { default: ToolAuditPage } = await import("../../src/pages/ToolAuditPage");
    render(<MemoryRouter><ToolAuditPage /></MemoryRouter>);
    expect(await screen.findByText("当前账号无权查看工具审计")).toBeInTheDocument();
    expect(screen.queryByText("当前筛选范围没有工具调用记录")).toBeNull();
    expect(screen.queryByText("工具审计加载失败")).toBeNull();
  });
});
