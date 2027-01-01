import { act, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, expect, it, vi } from "vitest";
import apiClient from "../../src/services/apiClient";
import { socketClient } from "../../src/services/socketClient";
import type { StatsResponse } from "../../src/types/stats";
import SocDashboardPage from "../../src/pages/SocDashboardPage";

vi.mock("../../src/services/apiClient", () => ({ default: { get: vi.fn() } }));
vi.mock("../../src/services/socketClient", () => ({
  socketClient: {
    ensureGlobalRoom: vi.fn(),
    disconnect: vi.fn(),
    onEvent: vi.fn(() => () => {}),
  },
}));
vi.mock("../../src/components/dashboard/StatCardGrid", () => ({
  default: ({ stats }: { stats: StatsResponse | null }) => (
    <div>统计 {stats?.total_events ?? "未知"}</div>
  ),
}));
vi.mock("../../src/components/dashboard/SeverityPieChart", () => ({ default: () => null }));
vi.mock("../../src/components/dashboard/EventTrendChart", () => ({ default: () => null }));

const get = vi.mocked(apiClient.get);
const a = "v1." + "a".repeat(64);
const b = "v1." + "b".repeat(64);
const reply = (scope: string, data: unknown) => ({ headers: { "x-soc-scope": scope }, data });
const metrics = (scope: string) => reply(scope, { total_events: scope === a ? 17 : 28 });
const events = (scope: string) => reply(scope, {
  items: [{ severity: "high", event_id: scope === a ? "事件甲" : "事件乙" }],
});
const blank = (scope: string) => reply(scope, { items: [] });
function snapshot(scope: string, coverageScope = scope) {
  get.mockResolvedValueOnce(metrics(scope))
    .mockResolvedValueOnce(events(scope))
    .mockResolvedValueOnce(blank(scope))
    .mockResolvedValueOnce(reply(coverageScope, {
      transfer_judgment: coverageScope === a ? "覆盖甲" : "覆盖乙",
      items: {}, sampled_at: "2026-12-20T00:00:00Z",
    }));
}

function show() {
  return render(<MemoryRouter><SocDashboardPage /></MemoryRouter>);
}

function refresh() {
  fireEvent.click(screen.getByTestId("soc-refresh"));
}

beforeEach(() => {
  get.mockReset();
  vi.clearAllMocks();
});

it("同一批响应必须属于同一授权范围，不能将甲的计数和乙的事件拼接", async () => {
  get.mockResolvedValueOnce(metrics(a)).mockResolvedValueOnce(events(b))
    .mockResolvedValueOnce(blank(a));
  show();
  expect(await screen.findByText(/授权范围已变化/)).toBeInTheDocument();
  expect(screen.queryByText(/统计 17|事件乙/)).toBeNull();
  expect(socketClient.ensureGlobalRoom).not.toHaveBeenCalled();
  snapshot(b);
  refresh();
  expect(await screen.findByText(/覆盖乙/)).toBeInTheDocument();
  expect(screen.getByText("统计 28")).toBeInTheDocument();
  expect(screen.getAllByText("事件乙").length).toBeGreaterThan(0);
});

it.each([401, 403])("刷新收到 %i 后清除所有旧数据，取消其他请求并忽略迟到响应", async status => {
  snapshot(a);
  show();
  expect(await screen.findByText(/覆盖甲/)).toBeInTheDocument();
  expect(screen.getAllByText("事件甲").length).toBeGreaterThan(0);
  expect(socketClient.disconnect).toHaveBeenCalledTimes(1);
  let finish!: () => void;
  get.mockImplementationOnce(() => new Promise(resolve => {
    finish = () => resolve(metrics(a));
  })).mockRejectedValueOnce({ status }).mockResolvedValueOnce(blank(a));
  refresh();
  expect(await screen.findByText(/无法确认当前访问权限/)).toBeInTheDocument();
  expect(get.mock.calls[4][1]?.signal?.aborted).toBe(true);
  expect(socketClient.disconnect).toHaveBeenCalledTimes(2);
  await act(async () => { finish(); });
  expect(screen.queryByText(/覆盖甲|统计 17/)).toBeNull();
  expect(screen.queryByTestId("high-risk-ticker")).toBeNull();
  expect(screen.queryByTestId("agent-activity-strip")).toBeNull();
});

it("切换身份时取消旧批次，清空旧连接活动，较慢的旧响应不会覆盖新数据", async () => {
  snapshot(a);
  show();
  expect(await screen.findByText(/覆盖甲/)).toBeInTheDocument();
  expect(socketClient.disconnect).toHaveBeenCalledTimes(1);
  let finish!: () => void;
  get.mockImplementationOnce(() => new Promise(resolve => {
    finish = () => resolve(metrics(a));
  })).mockResolvedValueOnce(events(a)).mockResolvedValueOnce(blank(a));
  refresh();
  snapshot(b);
  refresh();
  expect(await screen.findByText(/覆盖乙/)).toBeInTheDocument();
  expect(socketClient.disconnect).toHaveBeenCalledTimes(2);
  await act(async () => { finish(); });
  expect(screen.getByText("统计 28")).toBeInTheDocument();
  expect(screen.queryAllByText(/事件甲|覆盖甲|统计 17/)).toHaveLength(0);
});

it("覆盖面板发生授权切换时清空大屏，统计网络故障时仍可显示已授权事件", async () => {
  snapshot(a, b);
  show();
  expect(await screen.findByText(/授权范围已变化/)).toBeInTheDocument();
  expect(screen.queryAllByText(/事件甲|覆盖乙|统计 17/)).toHaveLength(0);
  get.mockRejectedValueOnce({ status: 503 }).mockResolvedValueOnce(events(b))
    .mockResolvedValueOnce(blank(b)).mockResolvedValueOnce(reply(b, {}));
  refresh();
  expect(await screen.findByText("统计暂不可用")).toBeInTheDocument();
  expect(screen.getAllByText("事件乙").length).toBeGreaterThan(0);
  expect(screen.getByText("统计 未知")).toBeInTheDocument();
});
