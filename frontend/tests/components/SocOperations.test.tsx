import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { App } from "antd";
import { afterEach, expect, it, vi } from "vitest";
import IncidentWorkPanel, { WorkHistory } from "../../src/components/IncidentWorkPanel";
import CorrelationHealth from "../../src/components/fleet/CorrelationHealth";
import ProbeExecutionPanel from "../../src/components/event/ProbeExecutionPanel";
import { apiClient } from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", () => {
  const mock = { get: vi.fn(), post: vi.fn() };
  return { default: mock, apiClient: mock };
});
vi.mock("../../src/config/auth", () => ({ hasKnownAuthRoles: () => false }));
afterEach(() => { cleanup(); vi.resetAllMocks(); });

it("交接按版本提交，拒绝空理由，要求独立复核时负责人不可办结", async () => {
  const task = { revision: 3, state: "reviewed", owner: "reader", mine: true, can_work: true, overdue: false,
    due_at: "2026-12-23T12:00:00Z", independent_review: true, risk_score: 90, risk_level: "high", history: [],
    operations: ["review", "release", "escalate"] as const, can_nominate: true };
  vi.mocked(apiClient.post)
    .mockResolvedValueOnce({ data: { assignee: "second" } })
    .mockResolvedValueOnce({ data: {} });
  const reload = vi.fn();
  render(<App><IncidentWorkPanel id="case" task={{ ...task, operations: [...task.operations] }} version={7} reload={reload} /></App>);
  expect(screen.queryByText("确认办结")).toBeNull();
  const button = screen.getByRole("button", { name: "升级调查" });
  const reason = screen.getByLabelText("调查依据");
  fireEvent.change(reason, { target: { value: "." } });
  expect(button).toBeDisabled();
  fireEvent.change(reason, { target: { value: "现场人员接手调查" } });
  fireEvent.change(screen.getByLabelText("接手人账号"), { target: { value: "second" } });
  expect(button).toBeDisabled();
  fireEvent.click(screen.getByRole("button", { name: "核验接手人" }));
  await waitFor(() => expect(button).toBeEnabled());
  expect(apiClient.post).toHaveBeenCalledWith("/incidents/case/work-assignee", {
    assignee: "second", revision: 3, publication_version: 7,
  });
  fireEvent.click(button);
  await waitFor(() => expect(reload).toHaveBeenCalledOnce());
  expect(apiClient.post).toHaveBeenCalledWith("/incidents/case/work", {
    operation: "escalate", assignee: "second", revision: 3, publication_version: 7, reason: "现场人员接手调查",
  });
});

it("新版本没有复核记录时仍显示原命令，豁免需要独立权限和本版主证据", () => {
  const pending = { command_id: "cmd-old", operations: ["ISOLATE_HOST"], can_waive: false };
  const task = { revision: 0, state: "reopened", owner: "reader", mine: false, can_work: true, overdue: false,
    due_at: "2026-12-23T12:00:00Z", independent_review: true, risk_score: 90, risk_level: "high", history: [],
    evidence_refs: ["obs-2"], response_required: true, pending_commands: [pending] };
  const panel = (can_waive: boolean) => <App><IncidentWorkPanel id="case"
    task={{ ...task, pending_commands: [{ ...pending, can_waive }],
      operations: can_waive ? ["escalate", "waive"] : ["escalate"] }} version={2} reload={vi.fn()} /></App>;
  const { rerender } = render(panel(false));
  expect(screen.getByText(/待核命令 cmd-old/)).toBeVisible();
  expect(screen.queryByText("确认豁免处置要求")).toBeNull();
  rerender(panel(true));
  fireEvent.change(screen.getByLabelText("调查依据"), { target: { value: "复核后目标已变更" } });
  expect(screen.getByRole("button", { name: "确认豁免处置要求" })).toBeDisabled();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("历史版本记录分开读取，撤权清空前页", async () => {
  vi.mocked(apiClient.get).mockResolvedValueOnce({ data: { history: [
    { revision: 4, actor: "alice", at: "2026-12-23T12:00:00Z", operation: "review", reason: "查验留存记录" },
  ], before: 4 } }).mockRejectedValueOnce(new Error("403"));
  render(<WorkHistory id="case" version={2} />);
  fireEvent.click(screen.getByText("查看调查记录"));
  expect(await screen.findByText(/alice/)).toBeVisible();
  fireEvent.click(screen.getByText("更早调查记录"));
  expect(await screen.findByText(/调查记录不可访问/)).toBeVisible();
  expect(screen.queryByText(/alice/)).toBeNull();
  expect(apiClient.get).toHaveBeenLastCalledWith("/incidents/case/work-history", { params: { version: 2, before: 4 } });
});

it("归档调查记录折叠后忽略迟到响应，失权时通知上层清空", async () => {
  let resolveLate!: (v: unknown) => void;
  const late = new Promise(resolve => { resolveLate = resolve; });
  const onAccessLost = vi.fn();
  vi.mocked(apiClient.get)
    .mockReturnValueOnce(late as never)
    .mockRejectedValueOnce({ status: 403 });
  render(<WorkHistory id="case" version={3} archived onAccessLost={onAccessLost} />);
  const toggle = screen.getByRole("button", { name: "查看版本 3 的调查记录" });
  fireEvent.click(toggle);
  fireEvent.click(screen.getByRole("button", { name: "收起版本 3 的调查记录" }));
  resolveLate({ data: { history: [
    { revision: 1, actor: "stale", at: "2026-12-23T12:00:00Z", operation: "review", reason: "旧响应内容" },
  ], before: null } });
  await Promise.resolve();
  expect(screen.queryByText(/stale/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "查看版本 3 的调查记录" }));
  await waitFor(() => expect(onAccessLost).toHaveBeenCalledOnce());
  expect(screen.getByText(/调查记录不可访问/)).toBeVisible();
});

it("仅手动读取运维数据，区分积压、未接入与权限错误", async () => {
  vi.mocked(apiClient.get).mockResolvedValueOnce({ data: {
    status: "backlog", snapshot_at: "2026-12-23T12:00:00Z", probe_connected: 0, stages: {}, age_ms: {},
    queue: {ready: 33, backoff: 1, scheduled: 2, rebuild: 15, oldest_ms: 400},
    projection: {retry: 1, dead: 0}, shadow_retry: 2, last_batch: {online_ms: 117},
  } }).mockRejectedValueOnce(new Error("403"));
  render(<CorrelationHealth />);
  expect(apiClient.get).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText(/查看关联积压/));
  expect(await screen.findByText(/在线设备 0 · 就绪 33/)).toBeVisible();
  fireEvent.click(screen.getByText(/查看关联积压/));
  expect(await screen.findByText(/关联诊断不可用/)).toBeVisible();
  expect(screen.queryByText(/就绪 33/)).toBeNull();
});

it("区分执行成功、较新解除快照与冲突待核实", () => {
  const base = { command_id: "one", device_id: "device", timestamp_ms: 1000, all_succeeded: true };
  render(<ProbeExecutionPanel eventStatus="open" onRefresh={async () => {}} receipts={[
    { ...base, execution_status: "confirmed", verified: true, results: [{
      op: "ISOLATE_HOST", success: true, execution_status: "verified", object_scope: "host_network",
      latest_readback: { status: "unverified", checked_at_ms: 2000, clock_quality: "ordered",
        reason: "probe_network_reversed", network_state: "released", network_checked_at_ms: 9000 },
    }] },
    { ...base, command_id: "two", execution_status: "unknown", verified: false,
      verification_reason: "conflicting_receipts", results: [] },
  ]} />);
  expect(screen.getByText("执行已验证")).toBeVisible();
  expect(screen.getByText(/网络快照 · 已解除/)).toBeVisible();
  expect(screen.getByText(/较新的网络快照与命令读回相反/)).toBeVisible();
  expect(screen.getByText("回执冲突，执行结果待核实")).toBeVisible();
  expect(screen.queryByText("仍生效")).toBeNull();
});
