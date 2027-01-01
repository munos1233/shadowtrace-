/** B8 从真实列表页接收推送，数据库结果通过现有 API 边界回放。 */
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { App, ConfigProvider } from "antd";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import EventListPage from "../../src/pages/EventListPage";
import type { EventListItem, EventListResponse } from "../../src/types/event";
import type { SocketEvent } from "../../src/types/socket";

const api = vi.hoisted(() => ({
  events: vi.fn(), groups: vi.fn(), members: vi.fn(), capability: vi.fn(), investigate: vi.fn(),
  socket: { isConnected: true, ensureGlobalRoom: vi.fn(), disconnect: vi.fn(), onEvent: vi.fn() },
}));
vi.mock("../../src/services/socketClient", () => ({ socketClient: api.socket }));
vi.mock("../../src/services/eventApi", () => ({
  listEvents: api.events, getInvestigationCapability: api.capability,
  triggerInvestigation: api.investigate,
}));
vi.mock("../../src/services/alertGroupApi", () => ({
  listAlertGroups: api.groups, listGroupMembers: api.members,
  listRawSources: vi.fn(), getRawSourcesTotal: vi.fn(),
}));

const a = "v1." + "a".repeat(64);
const b = "v1." + "b".repeat(64);
function row(id: string, overrides: Partial<EventListItem> = {}): EventListItem {
  return {
    event_id: id, event_type: "A9_SYS_LOG", title: "标题 " + id, status: "new", severity: "critical",
    final_verdict: "none", risk_score: 75, writeback_required: false,
    writeback_readiness: "not_required", writeback_overall_status: null,
    pending_writeback_count: 0, created_at: "2026-07-24T01:00:00Z", updated_at: null,
    occurred_at: null, ...overrides,
  };
}

function page(items: EventListItem[], paging: Partial<EventListResponse> = {}, scope = a) {
  return {
    data: { items, total: items.length, page: 1, page_size: 20, ...paging },
    headers: { "x-soc-scope": scope },
  };
}

function created(id: string): SocketEvent {
  return { type: "event_created", event_id: id, payload: {
    event_id: id, severity: "low", event_type: "A1_PROCESS", created_at: "2026-07-26T10:00:00Z",
  } };
}

let send: (event: SocketEvent) => void;
beforeEach(() => {
  vi.resetAllMocks();
  sessionStorage.clear();
  vi.useFakeTimers();
  api.socket.isConnected = true;
  api.socket.onEvent.mockImplementation(handler => {
    send = handler;
    return () => { send = () => undefined; };
  });
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

async function mount(query: string) {
  await act(async () => {
    render(
      <ConfigProvider theme={{ token: { motion: false } }} wave={{ disabled: true }}>
        <App>
          <MemoryRouter initialEntries={["/events" + query]}><EventListPage /></MemoryRouter>
        </App>
      </ConfigProvider>,
    );
  });
}

async function tick(ms: number) {
  await act(async () => { await vi.advanceTimersByTimeAsync(ms); });
}

it("B8 第二页收到不匹配的新建通知，保留后端页边界和全套筛选", async () => {
  const result = page([row("kept", { status: "closed" })], { page: 2, page_size: 10, total: 11 });
  api.events.mockResolvedValue(result);
  await mount("?view=events&status=closed&severity=critical&event_type=A9_SYS_LOG&page=2&page_size=10");
  expect(screen.getByText("kept")).toBeInTheDocument();
  act(() => send(created("unexpected")));
  expect.soft(screen.queryByText("unexpected")).toBeNull();
  await tick(12_000);
  expect.soft(screen.queryByText("unexpected")).toBeNull();
  expect.soft(screen.queryByText(/新事件已到达/)).toBeNull();
  expect(screen.getByText("kept")).toBeInTheDocument();
  expect(api.events).toHaveBeenCalledTimes(2);
  expect(api.events.mock.lastCall?.[0]).toEqual({
    status: "closed", severity: "critical", event_type: "A9_SYS_LOG", page: 2, page_size: 10,
  });
});

it("B8 仅看 new 时剔除晋升为 triaging 的原行，并按服务端顺序补回其他事件", async () => {
  api.events.mockResolvedValueOnce(page([row("changed")])).mockResolvedValue(page([row("next")]));
  await mount("?view=events&status=new");
  expect(screen.getByText("changed")).toBeInTheDocument();
  act(() => send({
    type: "state_change", event_id: "changed", payload: { from_status: "new", to_status: "triaging" },
  }));
  await tick(12_000);
  expect.soft(screen.queryByText("changed")).toBeNull();
  expect.soft(screen.queryByText("next")).not.toBeNull();
  expect(api.events).toHaveBeenCalledTimes(2);
});

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(accept => { resolve = accept; });
  return { promise, resolve };
}

it("同一批通知只回查一次，慢请求期间合并一次追赶，不伪造行、总数或写回", async () => {
  const slow = deferred<ReturnType<typeof page>>();
  const current = row("current");
  api.events.mockResolvedValueOnce(page([current]))
    .mockReturnValueOnce(slow.promise)
    .mockResolvedValue(page([row("returned", { severity: "high" }), current]));
  await mount("?view=events");
  for (let i = 0; i < 100; i++) send(created("not-authorized"));
  await tick(500);
  expect(api.events).toHaveBeenCalledTimes(2);
  for (let i = 0; i < 40; i++) {
    send({ type: "risk_updated", event_id: "current", payload: { risk_score: 91 } });
    send({ type: "writeback_updated", event_id: "current", payload: {
      disposition_id: "d", writeback_id: "w", status: "CONFIRMED",
    } });
    await tick(500);
  }
  expect(api.events).toHaveBeenCalledTimes(2);
  expect(api.events.mock.lastCall?.[1].aborted).toBe(false);
  expect(screen.queryByText("not-authorized")).toBeNull();
  expect(screen.getByText("共 1 条")).toBeInTheDocument();
  await act(async () => slow.resolve(page([current])));
  await tick(500);
  expect(api.events).toHaveBeenCalledTimes(3);
  expect(screen.getByText("returned")).toBeInTheDocument();
  expect(screen.getByText("共 2 条")).toBeInTheDocument();
});

it("排序切回第一页，实时刷新和下一页均沿用服务端排序字段", async () => {
  const data = [row("z"), row("a")];
  api.events.mockImplementation(async ({ page: number }) => page(data, { page: number, total: 42 }));
  await mount("?view=events&page=2");
  await act(async () => { fireEvent.click(screen.getAllByRole("columnheader", { name: /风险分/ })[0]); });
  expect(api.events.mock.lastCall?.[0]).toMatchObject({ page: 1, sort_by: "risk_score", sort_order: "asc" });
  expect(screen.getAllByTestId(/^event-row-/).map(el => el.dataset.testid))
    .toEqual(["event-row-z", "event-row-a"]);
  await act(async () => { fireEvent.click(screen.getByTitle("2")); });
  expect(api.events.mock.lastCall?.[0]).toMatchObject({ page: 2, sort_by: "risk_score", sort_order: "asc" });
  send({ type: "classification_updated", event_id: "z", payload: {} });
  await tick(500);
  expect(api.events).toHaveBeenCalledTimes(4);
  expect(api.events.mock.lastCall?.[0]).toMatchObject({ page: 2, sort_by: "risk_score", sort_order: "asc" });
  await act(async () => { fireEvent.click(screen.getAllByRole("columnheader", { name: /严重度/ })[0]); });
  expect(api.events.mock.lastCall?.[0]).toMatchObject({ page: 1, sort_by: "severity", sort_order: "asc" });
});

it("最后一页收缩时回查仍存在的末页，迟到的旧筛选响应不能覆盖新页", async () => {
  const delayed = deferred<ReturnType<typeof page>>();
  api.events.mockResolvedValueOnce(page([row("before")], { page: 2, total: 21 }))
    .mockResolvedValueOnce(page([], { page: 2, total: 20 }))
    .mockResolvedValueOnce(page([row("last")], { total: 20 }))
    .mockReturnValueOnce(delayed.promise)
    .mockResolvedValue(page([row("latest")]));
  await mount("?view=events&page=2&status=new");
  send({ type: "state_change", event_id: "before", payload: { from_status: "new", to_status: "triaging" } });
  await tick(500);
  expect(api.events.mock.lastCall?.[0]).toMatchObject({ status: "new", page: 1 });
  expect(screen.getByText("last")).toBeInTheDocument();
  const oldSocket = send;
  send(created("not-shown"));
  await tick(500);
  const previous = api.events.mock.lastCall?.[1];
  await act(async () => { fireEvent.click(screen.getByTestId("filter-reset")); });
  expect(previous.aborted).toBe(true);
  expect(screen.getByText("latest")).toBeInTheDocument();
  await act(async () => delayed.resolve(page([row("late")])));
  oldSocket(created("old"));
  await tick(500);
  expect(screen.queryByText("late")).toBeNull();
  expect(screen.getByText("latest")).toBeInTheDocument();
  expect(api.events).toHaveBeenCalledTimes(5);
});

it("授权变化时旧模态框和迟到预览均失效，拒权或缺少授权标记时不保留旧行", async () => {
  const denied = { status: 403 };
  const preview = deferred<unknown>();
  api.capability.mockReturnValueOnce(preview.promise);
  api.events.mockResolvedValueOnce(page([row("org-a")]))
    .mockResolvedValueOnce(page([row("org-b")], {}, b))
    .mockRejectedValueOnce(denied)
    .mockResolvedValue({ data: page([row("unknown-scope")]).data, headers: {} });
  await mount("?view=events");
  await act(async () => { fireEvent.click(screen.getByTestId("trigger-investigation-org-a")); });
  expect(screen.getByText("正在核对此事件的调查能力…")).toBeInTheDocument();
  send(created("org-a-late"));
  await tick(500);
  expect(screen.queryByText("org-a")).toBeNull();
  expect(screen.getByText("org-b")).toBeInTheDocument();
  expect(api.socket.ensureGlobalRoom).toHaveBeenCalledTimes(2);
  await act(async () => preview.resolve({ data: { event_id: "org-a", can_analyze: true } }));
  expect(screen.queryByText("开始调查")).toBeNull();
  expect(api.investigate).not.toHaveBeenCalled();
  send(created("org-b-denied"));
  await tick(500);
  expect(screen.queryByText("org-b")).toBeNull();
  expect(screen.getByText(/已清空旧数据/)).toBeInTheDocument();
  await act(async () => { fireEvent.click(screen.getByText("刷新")); });
  expect(api.events).toHaveBeenCalledTimes(4);
  expect(screen.queryByText("unknown-scope")).toBeNull();
});

it("后台标签页丢弃运行中的请求和排队通知，恢复时重新按授权取页", async () => {
  const late = deferred<ReturnType<typeof page>>();
  api.events.mockResolvedValueOnce(page([row("visible")])).mockReturnValueOnce(late.promise)
    .mockResolvedValueOnce(page([row("current")], {}, b));
  const hidden = vi.spyOn(document, "hidden", "get").mockReturnValue(false);
  try {
    await mount("?view=events");
    send(created("batch"));
    await tick(500);
    const previous = api.events.mock.lastCall?.[1];
    hidden.mockReturnValue(true);
    act(() => { document.dispatchEvent(new Event("visibilitychange")); });
    expect(screen.queryByText("visible")).toBeNull();
    expect(previous.aborted).toBe(true);
    await act(async () => late.resolve(page([row("late")])));
    send(created("previous"));
    await tick(35_000);
    expect(api.events).toHaveBeenCalledTimes(2);
    hidden.mockReturnValue(false);
    await act(async () => { document.dispatchEvent(new Event("visibilitychange")); });
    expect(screen.getByText("current")).toBeInTheDocument();
    expect(screen.queryByText("late")).toBeNull();
  } finally {
    hidden.mockRestore();
  }
});

it("订阅被拒绝但传输层仍连接时保持轮询，正常订阅也低频核对", async () => {
  api.events.mockResolvedValue(page([row("confirmed")]));
  const socket = api.socket as { state?: { mode: string } };
  socket.state = { mode: "polling" };
  try {
    await mount("?view=events");
    await tick(10_000);
    expect(api.events).toHaveBeenCalledTimes(2);
    socket.state = { mode: "realtime" };
    await tick(20_000);
    expect(api.events).toHaveBeenCalledTimes(3);
  } finally {
    delete socket.state;
  }
});

function group() {
  return {
    headers: { "x-soc-scope": a },
    data: { category: "alerts", page: 1, page_size: 20, total: 1, items: [{
      group_id: "g", event_count: 1, tenant_id: "lab", device_id: "lab-device", event_name: "group-1",
      event_type: "A9_SYS_LOG", severity: "high", occurrence_count: 1,
      first_seen: "2026-08-06T11:00:00Z", last_seen: "2026-08-06T11:00:00Z",
    }] },
  };
}

it("分组推送不改变筛选，组员页拒绝拼接其他授权范围的数据", async () => {
  api.groups.mockImplementation(group);
  api.members.mockResolvedValue(page([row("hidden-member")], { page_size: 5 }, b));
  await mount("?view=alerts&days=7&severity=high&sort_by=severity&sort_order=desc");
  expect(screen.getByText("group-1")).toBeInTheDocument();
  send(created("member"));
  send(created("member"));
  await tick(2_000);
  expect(api.groups).toHaveBeenCalledTimes(2);
  const query = api.groups.mock.lastCall?.[1];
  expect(query).toMatchObject({ page: 1, page_size: 20, severity: "high" });
  expect(query.sort_by).toBeUndefined();
  await act(async () => { fireEvent.click(screen.getByText(/原始事件（1）/)); });
  expect(api.members.mock.lastCall?.[1].start_time).toBe(query.start_time);
  expect(screen.queryByText("hidden-member")).toBeNull();
  expect(screen.queryByText("group-1")).toBeNull();
  expect(screen.getByText(/已清空旧数据/)).toBeInTheDocument();
});

it("父页高频推进时间窗口不打断慢组员查询，只追赶最新窗口", async () => {
  const pending = deferred<unknown>();
  const member = (id: string) => page([row(id)], { page_size: 5 });
  api.groups.mockImplementation(group);
  api.members.mockReturnValueOnce(pending.promise).mockResolvedValue(member("fresh-member"));
  await mount("?view=alerts&days=1");
  await act(async () => { fireEvent.click(screen.getByText(/原始事件（1）/)); });
  for (let index = 0; index < 3; index++) {
    send(created("batch"));
    await tick(2_000);
  }
  expect(api.groups).toHaveBeenCalledTimes(4);
  expect(api.members).toHaveBeenCalledTimes(1);
  expect(api.members.mock.calls[0][2].aborted).toBe(false);
  await act(async () => pending.resolve(member("prior-member")));
  expect(api.members).toHaveBeenCalledTimes(2);
  const latest = api.groups.mock.lastCall?.[1].start_time;
  expect(latest).not.toEqual(api.members.mock.calls[0][1].start_time);
  expect(api.members.mock.calls[1][1].start_time).toEqual(latest);
  expect(screen.getByText("标题 fresh-member")).toBeInTheDocument();
  expect(screen.queryByText("标题 prior-member")).toBeNull();
});
