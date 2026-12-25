import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { App as AntApp } from "antd";
import apiClient from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", async () => {
  const actual = await vi.importActual<typeof import("../../src/services/apiClient")>(
    "../../src/services/apiClient",
  );
  return { ...actual, default: { get: vi.fn(), post: vi.fn() } };
});
vi.mock("../../src/components/search/GlobalSearchBox", () => ({ default: () => null }));
vi.mock("../../src/stores/approvalStore", () => {
  const state = {
    unreadCount: 0,
    clearUnread: vi.fn(),
    initGlobalListener: vi.fn(),
    stopPolling: vi.fn(),
  };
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
      handler(true);
      return () => {};
    },
    isConnected: false,
    endpoint: "http://127.0.0.1:5176",
  },
}));

const get = vi.mocked(apiClient.get);

describe("第四批游标分页、精确总数分离与待核独立加载", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("原始来源首屏分离精确总数并按稳定游标与快照翻页", async () => {
    const { default: EventListPage } = await import("../../src/pages/EventListPage");
    const snap = "2026-12-24T08:00:00Z";
    get.mockImplementation(async (url: string, config?: { params?: Record<string, unknown> }) => {
      if (url === "/events/raw-sources") {
        const cursor = config?.params?.cursor;
        if (!cursor) {
          return {
            data: {
              page: 1,
              page_size: 20,
              total: null,
              has_more: true,
              next_cursor: "cur-page-2",
              snapshot_at: snap,
              items: [
                {
                  source_record_id: "rec-1",
                  source_object_id: "obj-1",
                  device_id: "board-a",
                  source_product: "ohos_edr_probe",
                  event_name: "PROC_FORK",
                  event_type: "A1_PROCESS",
                  severity: "low",
                  seen_at: "2026-12-24T07:59:59Z",
                  occurrence_count: 1,
                },
              ],
            },
          };
        }
        return {
          data: {
            page: 1,
            page_size: 20,
            total: null,
            has_more: false,
            next_cursor: null,
            snapshot_at: snap,
            items: [
              {
                source_record_id: "rec-2",
                source_object_id: "obj-2",
                device_id: "board-b",
                source_product: "ohos_edr_probe",
                event_name: "COLLECTOR_GAP",
                event_type: "A9_SYS_LOG",
                severity: "medium",
                seen_at: "2026-12-24T07:58:00Z",
                occurrence_count: 3,
              },
            ],
          },
        };
      }
      if (url === "/events/raw-sources/total") {
        return { data: { total: 129665, snapshot_at: snap } };
      }
      return { data: { items: [], total: 0 } };
    });

    render(
      <AntApp>
        <MemoryRouter initialEntries={["/events?view=all"]}>
          <Routes>
            <Route path="/events" element={<EventListPage />} />
          </Routes>
        </MemoryRouter>
      </AntApp>,
    );

    expect(await screen.findByText("PROC_FORK")).toBeInTheDocument();
    expect(await screen.findByText(/共 129,665 条/)).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith(
      "/events/raw-sources",
      expect.objectContaining({
        params: expect.objectContaining({ include_total: false }),
      }),
    );
    expect(get).toHaveBeenCalledWith(
      "/events/raw-sources/total",
      expect.objectContaining({
        params: expect.objectContaining({ snapshot_at: snap }),
      }),
    );

    const totalCallsBeforeNext = get.mock.calls.filter(([u]) => u === "/events/raw-sources/total").length;
    fireEvent.click(screen.getByText("下一页"));
    expect(await screen.findByText("COLLECTOR_GAP")).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith(
      "/events/raw-sources",
      expect.objectContaining({
        params: expect.objectContaining({
          cursor: "cur-page-2",
          snapshot_at: snap,
          include_total: false,
        }),
      }),
    );
    expect(get.mock.calls.filter(([u]) => u === "/events/raw-sources/total").length).toBe(
      totalCallsBeforeNext,
    );

    fireEvent.click(screen.getByText("上一页"));
    expect(await screen.findByText("PROC_FORK")).toBeInTheDocument();
  });

  it("翻到第二页后轮询保持游标，迟到总数仍能写回", async () => {
    const { default: EventListPage } = await import("../../src/pages/EventListPage");
    const snap = "2026-12-24T08:00:00Z";
    let releaseTotal: (value: unknown) => void = () => {};
    get.mockImplementation(async (url: string, config?: { params?: Record<string, unknown> }) => {
      if (url === "/events/raw-sources") {
        const cursor = config?.params?.cursor;
        if (!cursor) {
          return {
            data: {
              page: 1, page_size: 20, total: null, has_more: true, next_cursor: "cur-page-2",
              snapshot_at: snap,
              items: [{
                source_record_id: "rec-1", source_object_id: "obj-1", device_id: "board-a",
                source_product: "ohos_edr_probe", event_name: "PROC_FORK", event_type: "A1_PROCESS",
                severity: "low", seen_at: "2026-12-24T07:59:59Z", occurrence_count: 1,
              }],
            },
          };
        }
        return {
          data: {
            page: 1, page_size: 20, total: null, has_more: false, next_cursor: null,
            snapshot_at: snap,
            items: [{
              source_record_id: "rec-2", source_object_id: "obj-2", device_id: "board-b",
              source_product: "ohos_edr_probe", event_name: "COLLECTOR_GAP", event_type: "A9_SYS_LOG",
              severity: "medium", seen_at: "2026-12-24T07:58:00Z", occurrence_count: 3,
            }],
          },
        };
      }
      if (url === "/events/raw-sources/total") {
        return new Promise(resolve => { releaseTotal = resolve; });
      }
      return { data: { items: [], total: 0 } };
    });
    const polls: Array<() => void> = [];
    const interval = vi.spyOn(window, "setInterval").mockImplementation((handler) => {
      polls.push(handler as () => void);
      return 1 as unknown as ReturnType<typeof window.setInterval>;
    });
    render(
      <AntApp>
        <MemoryRouter initialEntries={["/events?view=all"]}>
          <Routes>
            <Route path="/events" element={<EventListPage />} />
          </Routes>
        </MemoryRouter>
      </AntApp>,
    );
    expect(await screen.findByText("PROC_FORK")).toBeInTheDocument();
    fireEvent.click(screen.getByText("下一页"));
    expect(await screen.findByText("COLLECTOR_GAP")).toBeInTheDocument();
    releaseTotal({ data: { total: 129665, snapshot_at: snap } });
    expect(await screen.findByText(/共 129,665 条/)).toBeInTheDocument();
    const before = get.mock.calls.filter(([url]) => url === "/events/raw-sources").length;
    polls.forEach(poll => poll());
    await waitFor(() => {
      const calls = get.mock.calls.filter(([url]) => url === "/events/raw-sources");
      expect(calls.length).toBeGreaterThan(before);
      expect(calls[calls.length - 1]?.[1]).toEqual(expect.objectContaining({
        params: expect.objectContaining({ cursor: "cur-page-2", snapshot_at: snap }),
      }));
    });
    expect(screen.getByText("COLLECTOR_GAP")).toBeInTheDocument();
    expect(screen.queryByText("PROC_FORK")).toBeNull();
    interval.mockRestore();
  });

  it("调查工作台主队列不等待待核接口，待核失败不影响主表展示", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    get.mockImplementation(async (url: string) => {
      if (url === "/incidents") {
        return {
          data: {
            queue_order: ["alert-e1"],
            incidents: [],
            cross_domain: [],
            pending: [],
            incident_total: 0,
            cross_domain_total: 0,
            pending_total: 0,
            alert_total: 1,
            alerts: [
              {
                incident_id: "alert-e1",
                event_id: "e1",
                device_id: "board-a",
                publication_version: 1,
                title: "RANSOMWARE_ACTIVITY",
                detection_severity: "critical",
                assessment_score: null,
                first_seen: "2026-12-24T07:00:00Z",
                last_seen: "2026-12-24T07:01:00Z",
                work: {
                  priority_level: "critical",
                  priority_score: 95,
                  state: "open",
                  revision: 0,
                  due_at: "2026-12-24T08:00:00Z",
                },
              },
            ],
          },
        };
      }
      if (url === "/incidents/pending") {
        throw new Error("pending timeout");
      }
      return { data: {} };
    });

    const refreshed = vi.fn();
    window.addEventListener("soc:board-refreshed", refreshed);
    render(
      <MemoryRouter>
        <IncidentListPage />
      </MemoryRouter>,
    );

    expect(await screen.findByText("RANSOMWARE_ACTIVITY")).toBeInTheDocument();
    expect(refreshed).toHaveBeenCalled();
    window.removeEventListener("soc:board-refreshed", refreshed);
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith(
        "/incidents",
        expect.objectContaining({
          params: expect.objectContaining({ include_pending: false }),
        }),
      ),
    );
    expect(get).toHaveBeenCalledWith(
      "/incidents/pending",
      expect.objectContaining({ params: { page: 1, page_size: 20 } }),
    );
  });

  it("调查工作台从 URL 恢复设备筛选，并区分人工评分与 AI 只读研判文案", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    get.mockImplementation(async (url: string) => {
      if (url === "/incidents") {
        return {
          data: {
            queue_order: ["alert-e1"],
            incidents: [],
            cross_domain: [],
            pending: [],
            incident_total: 0,
            cross_domain_total: 0,
            pending_total: 0,
            alert_total: 1,
            alerts: [
              {
                incident_id: "alert-e1",
                event_id: "e1",
                device_id: "board-a",
                publication_version: 1,
                title: "RANSOMWARE_ACTIVITY",
                detection_severity: "critical",
                assessment_score: null,
                first_seen: "2026-12-24T07:00:00Z",
                last_seen: "2026-12-24T07:01:00Z",
                readonly_review: {
                  review_id: "ror-1",
                  version: 2,
                  status: "adopted",
                  status_label: "只读研判已完成",
                  reason: "readonly_review:critical_aggregate",
                  purpose: "readonly_review",
                  evidence_fingerprint: "abc",
                  attempt_count: 1,
                  automatic_action_allowed: false,
                  expected: 12,
                  arrived: 12,
                },
                work: {
                  priority_level: "critical",
                  priority_score: 95,
                  state: "open",
                  revision: 0,
                  due_at: "2026-12-24T08:00:00Z",
                },
              },
            ],
          },
        };
      }
      return { data: { items: [], total: 0 } };
    });

    render(
      <MemoryRouter initialEntries={["/incidents?device=board-a"]}>
        <IncidentListPage />
      </MemoryRouter>,
    );

    expect(await screen.findByText(/人工评分 待评/)).toBeInTheDocument();
    expect(screen.getByText(/AI 只读研判：/)).toBeInTheDocument();
    expect(screen.getByText("只读研判已完成")).toBeInTheDocument();
    expect(screen.getByText(/代表来源 12\/12/)).toBeInTheDocument();
    await waitFor(() =>
      expect(get).toHaveBeenCalledWith(
        "/incidents",
        expect.objectContaining({
          params: expect.objectContaining({ device: "board-a" }),
        }),
      ),
    );
  });
});
