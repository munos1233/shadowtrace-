/** SocDashboardPage tests (ISSUE-085). */

import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from "vitest";
import { render, screen, waitFor, act } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { App as AntApp } from "antd";
import type { StatsResponse } from "../../src/types/stats";

const headers = { "x-soc-scope": "v1." + "a".repeat(64) };
const mockGetStats = vi.fn();
const mockListEvents = vi.fn();

vi.mock("../../src/services/apiClient", async () => {
  const actual = await vi.importActual<typeof import("../../src/services/apiClient")>(
    "../../src/services/apiClient",
  );
  return {
    ...actual,
    default: {
      get: (...args: unknown[]) => mockGetStats(...args),
    },
    showApiErrorToast: () => {},
    setApiErrorToastHandler: () => {},
  };
});

vi.mock("../../src/services/eventApi", () => ({
  listEvents: (...args: unknown[]) => mockListEvents(...args),
}));

let socketHandlers: Array<(evt: unknown) => void> = [];
const mockSocketConnect = vi.fn();
const mockEnsureGlobalRoom = vi.fn();

vi.mock("../../src/services/socketClient", () => ({
  socketClient: {
    connect: () => mockSocketConnect(),
    disconnect: vi.fn(),
    ensureGlobalRoom: () => {
      mockEnsureGlobalRoom();
      mockSocketConnect();
    },
    onEvent: (h: (evt: unknown) => void) => {
      socketHandlers.push(h);
      return () => {
        socketHandlers = socketHandlers.filter((x) => x !== h);
      };
    },
    get isConnected() {
      return true;
    },
  },
}));

function emitSocket(evt: unknown) {
  for (const h of [...socketHandlers]) {
    h(evt);
  }
}

vi.mock("echarts-for-react", () => ({
  default: ({ option }: { option: unknown }) => (
    <div data-testid="echarts-mock">{JSON.stringify(option)}</div>
  ),
}));

function makeStats(over: Partial<StatsResponse> = {}): StatsResponse {
  return {
    total_events: 3,
    by_status: { new: 1, closed: 1, analyzing: 1 },
    by_severity: { critical: 1, high: 1, low: 1 },
    by_event_type: { data_exfiltration: 1, host_compromise: 1, account_anomaly: 1 },
    action_execution_success_rate: { rate: 1, numerator: 1, denominator: 1 },
    effect_verification_rate: { rate: 0, numerator: 0, denominator: 1 },
    writeback_confirmation_rate: { rate: null, numerator: 0, denominator: 0 },
    avg_investigation_seconds: 3600,
    events_last_24h: [
      { hour: "2026-07-29T08:00:00Z", count: 1 },
      { hour: "2026-07-29T09:00:00Z", count: 2 },
    ],
    open_events: 2,
    closed_events: 1,
    pending_approvals: 0,
    pending_writebacks: 0,
    external_unsynced_events: 0,
    ...over,
  };
}

function renderPage() {
  return render(
    <AntApp>
      <MemoryRouter initialEntries={["/dashboard"]}>
        <Routes>
          <Route path="/dashboard" element={<SocDashboardPage />} />
          <Route path="/events" element={<div>events-ok</div>} />
        </Routes>
      </MemoryRouter>
    </AntApp>,
  );
}

let SocDashboardPage: typeof import("../../src/pages/SocDashboardPage").default;

beforeAll(async () => {
  ({ default: SocDashboardPage } = await import("../../src/pages/SocDashboardPage"));
}, 60_000);

describe("SocDashboardPage", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.useFakeTimers({ shouldAdvanceTime: true });
    socketHandlers = [];
    mockGetStats.mockResolvedValue({ data: makeStats(), headers });
    mockListEvents.mockResolvedValue({
      headers,
      data: {
        items: [
          {
            event_id: "evt-crit-1",
            title: "Critical sample",
            severity: "critical",
            event_type: "suspicious_domain",
            status: "new",
            risk_score: 90,
            final_verdict: "none",
            writeback_required: false,
            writeback_readiness: "not_required",
            writeback_overall_status: null,
            pending_writeback_count: 0,
            created_at: "2026-07-29T08:00:00Z",
            updated_at: null,
            occurred_at: null,
          },
        ],
        total: 1,
        page: 1,
        page_size: 10,
      },
    });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("renders dark theme shell and three separate rate cards", async () => {
    renderPage();

    await waitFor(() => {
      expect(screen.getByTestId("soc-dashboard")).toHaveClass("soc-dark");
    });

    expect(screen.getByText("ShadowTrace 可信审计")).toBeInTheDocument();
    expect(screen.getByText("动作执行成功率")).toBeInTheDocument();
    expect(screen.getByText("效果验证率")).toBeInTheDocument();
    expect(screen.getByText("写回确认率")).toBeInTheDocument();
    // Must never present a folded single success rate label.
    expect(screen.queryByText("处置成功率")).not.toBeInTheDocument();
    expect(screen.queryByText(/action_success_rate/i)).not.toBeInTheDocument();

    // Orthogonal rate numerators/denominators from makeStats() fixture.
    await waitFor(() => {
      expect(screen.getByText("1/1")).toBeInTheDocument();
      expect(screen.getByText("0/1")).toBeInTheDocument();
    });
    // Null writeback rate shows em dash, not a fake 0%.
    expect(screen.getAllByText("—").length).toBeGreaterThanOrEqual(1);

    expect(screen.getByTestId("severity-pie-chart")).toBeInTheDocument();
    expect(screen.getByTestId("event-trend-chart")).toBeInTheDocument();
    expect(screen.getByTestId("high-risk-ticker")).toBeInTheDocument();
  });

  it("shows placeholders when stats never loaded", async () => {
    mockGetStats.mockRejectedValue(new Error("stats down"));
    renderPage();

    await waitFor(() => {
      expect(screen.getByTestId("soc-stats-unavailable")).toBeInTheDocument();
    });
    const grid = screen.getByTestId("stat-card-grid");
    // Event totals must not flash "0" as if the warehouse were empty.
    expect(grid).toHaveTextContent("—");
    expect(grid).not.toHaveTextContent("0/0");
  });

  it("shows fullscreen toggle button", async () => {
    renderPage();
    await waitFor(() => expect(screen.getByTestId("soc-fullscreen")).toBeInTheDocument());
    expect(screen.getByTestId("soc-fullscreen")).toHaveTextContent("全屏模式");
  });

  it("refreshes stats on a 30s interval", async () => {
    renderPage();
    await waitFor(() => expect(mockGetStats).toHaveBeenCalled());
    const initialCalls = mockGetStats.mock.calls.length;

    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });

    await waitFor(() => {
      expect(mockGetStats.mock.calls.length).toBeGreaterThan(initialCalls);
    });
  });

  it("收到高风险通知后复核当前权限，只有事件列表也可见时才加入滚动", async () => {
    renderPage();
    await waitFor(() => expect(mockEnsureGlobalRoom).toHaveBeenCalled());
    await waitFor(() => expect(socketHandlers.length).toBeGreaterThan(0));

    mockListEvents.mockResolvedValueOnce({
      headers,
      data: { items: [{ event_id: "evt-socket-high", severity: "high" }] },
    });
    act(() => {
      emitSocket({
        type: "event_created",
        event_id: "evt-socket-high",
        payload: {
          event_id: "evt-socket-high",
          severity: "high",
          event_type: "malicious_process",
          created_at: "2026-07-29T10:00:00Z",
        },
      });
    });

    expect(screen.queryByText("evt-socket-high")).toBeNull();
    await act(async () => { await vi.advanceTimersByTimeAsync(500); });
    expect(mockListEvents.mock.calls.length).toBeGreaterThanOrEqual(4);
    await waitFor(() => {
      // Ticker duplicates items for seamless marquee scroll.
      expect(screen.getAllByText("evt-socket-high").length).toBeGreaterThanOrEqual(1);
    });
  });

  it("renders agent activity strip and appends agent_progress rows", async () => {
    renderPage();
    await waitFor(() => expect(screen.getByTestId("agent-activity-strip")).toBeInTheDocument());
    expect(screen.getByText("Agent 活动")).toBeInTheDocument();
    await waitFor(() => expect(socketHandlers.length).toBeGreaterThan(0));

    act(() => {
      emitSocket({
        type: "agent_progress",
        event_id: "evt-agent-1",
        payload: {
          agent_name: "triage_agent",
          message: "分诊中",
          progress_percent: 40,
        },
      });
    });

    await waitFor(() => {
      expect(screen.getByTestId("agent-activity-row")).toBeInTheDocument();
      expect(screen.getByText("分诊")).toBeInTheDocument();
      expect(screen.getByText("分诊中")).toBeInTheDocument();
    });
  });

  it("rejoins global room on mount via ensureGlobalRoom", async () => {
    renderPage();
    await waitFor(() => expect(mockEnsureGlobalRoom).toHaveBeenCalled());
  });

  it("manual refresh reloads stats", async () => {
    const user = userEvent.setup({ advanceTimers: vi.advanceTimersByTime });
    renderPage();
    await waitFor(() => expect(mockGetStats).toHaveBeenCalled());
    const before = mockGetStats.mock.calls.length;

    await user.click(screen.getByTestId("soc-refresh"));

    await waitFor(() => {
      expect(mockGetStats.mock.calls.length).toBeGreaterThan(before);
    });
  });

  it("does not break sibling routes when dashboard is mounted", async () => {
    render(
      <AntApp>
        <MemoryRouter initialEntries={["/events"]}>
          <Routes>
            <Route path="/dashboard" element={<SocDashboardPage />} />
            <Route path="/events" element={<div>events-ok</div>} />
          </Routes>
        </MemoryRouter>
      </AntApp>,
    );
    expect(screen.getByText("events-ok")).toBeInTheDocument();
    expect(screen.queryByTestId("soc-dashboard")).not.toBeInTheDocument();
  });

  it("survives dashboard fetch failure when navigating to /events", async () => {
    mockGetStats.mockRejectedValue(new Error("stats down"));

    const { unmount } = render(
      <AntApp>
        <MemoryRouter initialEntries={["/dashboard"]}>
          <Routes>
            <Route path="/dashboard" element={<SocDashboardPage />} />
            <Route path="/events" element={<div>events-ok</div>} />
          </Routes>
        </MemoryRouter>
      </AntApp>,
    );

    await waitFor(() => {
      expect(screen.getByTestId("soc-stats-unavailable")).toBeInTheDocument();
    });
    expect(screen.getByTestId("soc-dashboard")).toBeInTheDocument();

    unmount();

    render(
      <AntApp>
        <MemoryRouter initialEntries={["/events"]}>
          <Routes>
            <Route path="/dashboard" element={<SocDashboardPage />} />
            <Route path="/events" element={<div>events-ok</div>} />
          </Routes>
        </MemoryRouter>
      </AntApp>,
    );
    expect(screen.getByText("events-ok")).toBeInTheDocument();
    expect(screen.queryByTestId("soc-dashboard")).not.toBeInTheDocument();
  });

  it("keeps last good stats snapshot and shows degrade banner on refresh failure", async () => {
    renderPage();
    await waitFor(() => expect(screen.getByText("动作执行成功率")).toBeInTheDocument());

    mockGetStats.mockRejectedValueOnce(new Error("transient"));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(30_000);
    });

    await waitFor(() => {
      expect(screen.getByTestId("soc-stats-unavailable")).toBeInTheDocument();
    });
    // 两个事件接口都验证同一范围时，原统计可见并标记过期。
    expect(screen.getByText("动作执行成功率")).toBeInTheDocument();
    expect(screen.getByText("1/1")).toBeInTheDocument();
    expect(screen.getByTestId("soc-stats-unavailable")).toHaveTextContent("上次成功统计");
  });

  it("exposes a back link to the events board", async () => {
    renderPage();
    await waitFor(() => expect(screen.getByTestId("soc-back-events")).toBeInTheDocument());
    expect(screen.getByTestId("soc-back-events")).toHaveAttribute("href", "/events");
  });
});
