/** 保留真实请求封装与页面，边界处回放独立 PostgreSQL + ASGI 的契约样本。 */
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { App, ConfigProvider } from "antd";
import { MemoryRouter } from "react-router-dom";
import raw from "../fixtures/investigation.json?raw";
import EventListPage from "../../src/pages/EventListPage";
import type { InvestigationCapability } from "../../src/services/eventApi";
import type { InvestigateResponse, TaskResponse } from "../../src/types/event";

const http = vi.hoisted(() => ({ get: vi.fn(), post: vi.fn() }));
vi.mock("../../src/services/apiClient", async () => ({
  ...await vi.importActual<typeof import("../../src/services/apiClient")>("../../src/services/apiClient"),
  default: http,
}));
vi.mock("../../src/services/socketClient", () => ({
  socketClient: { disconnect: vi.fn(), ensureGlobalRoom: vi.fn(), isConnected: true, onEvent: () => () => {} },
}));

type Scenario = {
  capability: InvestigationCapability;
  accepted: InvestigateResponse;
  started: TaskResponse;
  retry?: TaskResponse;
  terminal: TaskResponse;
};

const sample = JSON.parse(raw) as { health: object; background: Scenario; celery: Scenario };

beforeEach(() => {
  vi.resetAllMocks();
  vi.useFakeTimers({ shouldAdvanceTime: true });
  sessionStorage.clear();
});

afterEach(() => {
  vi.useRealTimers();
  sessionStorage.clear();
});

function board(view = "all") {
  return render(
    <ConfigProvider theme={{ token: { motion: false } }} wave={{ disabled: true }}>
      <App><MemoryRouter initialEntries={[`/events?view=${view}`]}><EventListPage /></MemoryRouter></App>
    </ConfigProvider>,
  );
}

function replay(scenario: Scenario) {
  const { accepted, started, retry, terminal } = scenario;
  const event = {
    event_id: accepted.event_id, event_type: "account_anomaly", title:"回放事件",
    status:"new", severity:"high", final_verdict:"none", pending_writeback_count:0,
    writeback_required:false, writeback_readiness:"not_required", created_at:"2026-06-05T01:00:00Z",
  };
  const headers = { "x-soc-scope": "v1." + "a".repeat(64) };
  const page = { items:[event], page:1, page_size:20, total:1 };
  const queue = retry ? [started, retry, terminal] : [started,terminal];
  let allow!: (result: {data: InvestigationCapability}) => void;
  const preview = new Promise(resolve => { allow = resolve; });
  http.get.mockImplementation(async (path:string) => {
    if (path === "/events") return {headers, data:page};
    if (path === "/events/alert-groups") return {headers, data:{...page,category:"alerts",items:[{
      group_id:"group", event_count:1, tenant_id:"lab", device_id:"lab-device", event_name:"group-1",
      event_type:event.event_type, severity:event.severity, occurrence_count:1,
      first_seen:event.created_at,last_seen:event.created_at,
    }]}};
    if (path === "/events/alert-groups/group/members") return {headers, data:{...page,page_size:5}};
    if (path === `/events/${event.event_id}/investigation-capability`) return preview;
    if (path === `/investigation-intents/${accepted.intent_id}`) {
      const result = queue.shift();
      if (result) event.status = result.event_status;
      return {data:result};
    }
    throw new Error(`unexpected GET ${path}`);
  });
  http.post.mockResolvedValue({data:accepted});
  return allow;
}

it.each(["background","celery"] as const)("uses a delayed %s preview and reads the accepted intent to completion", async mode => {
  const scenario = sample[mode];
  const {accepted,capability} = scenario;
  const id = accepted.event_id;
  const allow = replay(scenario);
  const grouped = mode === "celery";
  expect(sample.health).toEqual({status:"ok"});
  board(grouped ? "alerts" : "all");
  if (grouped) fireEvent.click(await screen.findByText(/原始事件（1）/));
  const aria = `触发研判 ${id}`;
  fireEvent.click(await screen.findByLabelText(aria));
  const submit = await screen.findByRole("button", {name:"开始调查"});
  expect(submit).toBeDisabled();
  fireEvent.click(submit);
  expect(http.post).not.toHaveBeenCalled();
  allow({data:capability});
  await waitFor(() => expect(submit).toBeEnabled());
  expect(screen.getByText(`执行方式 · ${mode === "celery" ? "Celery" : "后台任务"}`)).toBeInTheDocument();
  fireEvent.click(screen.getByTestId("investigate-generate-report"));
  fireEvent.click(submit);
  const badge = `${mode}-task-${id}`;
  await waitFor(() => expect(screen.getByTestId(badge)).toHaveTextContent("执行中"));
  expect(screen.getByLabelText(aria)).toBeDisabled();
  expect(http.post).toHaveBeenCalledWith(`/events/${id}/investigate`, {
    include_response_execution:false, generate_report:false,
    evidence_version:capability.evidence_version, policy_version:capability.policy_version,
  },{skipGlobalErrorToast:true});
  if (mode === "celery") {
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    expect(screen.getByTestId(badge)).toHaveTextContent("等待重试 · 第 2 轮");
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
  } else {
    expect(screen.queryByTestId(`celery-task-${id}`)).not.toBeInTheDocument();
    await act(async () => { await vi.advanceTimersByTimeAsync(6000); });
  }
  await act(async () => { await vi.advanceTimersByTimeAsync(300); });
  await waitFor(() => expect(screen.getByTestId(badge)).toHaveTextContent("已完成"));
  expect(await screen.findByText("报告生成")).toBeInTheDocument();
  expect(screen.queryByText("已关闭")).not.toBeInTheDocument();
  expect(http.get.mock.calls.some(([path]) => path === "/health" || path.startsWith("/tasks/"))).toBe(false);
  expect(http.post).toHaveBeenCalledTimes(1);
});

it("recovers the current active intent from the preview without submitting twice", async () => {
  const {capability, started, accepted} = sample.celery;
  const allow = replay(sample.celery);
  board();
  fireEvent.click(await screen.findByLabelText(`触发研判 ${accepted.event_id}`));
  allow({data:{...capability,active_task:started,can_analyze:false}});
  expect(await screen.findByText(/正在跟踪任务进度/)).toBeInTheDocument();
  expect(screen.getByRole("button",{name:"开始调查"})).toBeDisabled();
  expect(screen.getByTestId(`celery-task-${accepted.event_id}`)).toHaveTextContent("执行中");
  expect(http.post).not.toHaveBeenCalled();
});
