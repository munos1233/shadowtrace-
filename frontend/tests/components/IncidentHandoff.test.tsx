import { App } from "antd";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import IncidentWorkPanel from "../../src/components/IncidentWorkPanel";
import type { CaseWork } from "../../src/services/incidentApi";

const api = vi.hoisted(() => ({ post: vi.fn(), get: vi.fn() }));
vi.mock("../../src/services/apiClient", () => ({ default: api }));

const task: CaseWork = {
  revision: 2, owner: "bob", mine: true, state: "investigating", can_work: true,
  can_nominate: true, overdue: false, due_at: "2027-01-01T00:00:00Z",
  risk_level: "high", risk_score: 92, operations: ["escalate"], history: [],
};

function panel(overrides: Partial<CaseWork> = {}, version = 2, reload = vi.fn()) {
  return <App><IncidentWorkPanel id="case/7" version={version} task={{ ...task, ...overrides }} reload={reload} /></App>;
}

function change(label: string, value: string) {
  fireEvent.change(screen.getByLabelText(label), { target: { value } });
}

const reason = "已核对上传记录";
const path = "/incidents/case%2F7/work";

describe("调查交接", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    api.post.mockResolvedValue({ data: {} });
  });
  afterEach(cleanup);

  it("核验绑定当前账号与案件修订，更换目标后原核验不再生效", async () => {
    api.post.mockResolvedValueOnce({ data: { assignee: "alice" } })
      .mockResolvedValueOnce({ data: { assignee: "tom" } });
    const reload = vi.fn();
    render(panel({}, 2, reload));
    change("调查依据", reason);
    change("接手人账号", "alice");
    const submit = screen.getByRole("button", { name: "升级调查" });
    expect(submit).toBeDisabled();
    fireEvent.click(screen.getByText("核验接手人"));
    await screen.findByText("已核验 alice");
    expect(api.post).toHaveBeenNthCalledWith(1, path + "-assignee", {
      publication_version: 2, revision: 2, assignee: "alice",
    });
    expect(submit).toBeEnabled();
    change("接手人账号", "tom");
    expect(screen.queryByText("已核验 alice")).toBeNull();
    expect(submit).toBeDisabled();
    fireEvent.click(screen.getByText("核验接手人"));
    await screen.findByText("已核验 tom");
    fireEvent.click(submit);
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1));
    expect(api.post).toHaveBeenLastCalledWith(path, {
      publication_version: 2, revision: 2, operation: "escalate", reason, assignee: "tom",
    });
  });

  it("错配的核验结果不得提交，证据修订清空旧输入", async () => {
    api.post.mockResolvedValueOnce({ data: { assignee: "alice" } });
    const view = render(panel());
    change("调查依据", reason);
    change("接手人账号", "alcie");
    fireEvent.click(screen.getByText("核验接手人"));
    await screen.findByText(/未能核验接手人/);
    expect(screen.getByRole("button", { name: "升级调查" })).toBeDisabled();
    expect(api.post).toHaveBeenCalledTimes(1);
    view.rerender(panel({ revision: 0 }, 3));
    expect(screen.getByLabelText("接手人账号")).toHaveValue("");
    expect(screen.getByLabelText("调查依据")).toHaveValue("");
  });

  it("交接发起人可填理由撤回，未核验新接手人不能改派", () => {
    render(panel({
      owner: null, state: "escalated", mine: false, sender: "bob", assignee: "alice",
      operations: ["withdraw", "reassign"],
    }));
    expect(screen.queryByText("领取调查")).toBeNull();
    const cancel = screen.getByRole("button", { name: "撤回交接" });
    expect(cancel).toBeDisabled();
    change("调查依据", reason);
    expect(screen.getByRole("button", { name: "改派调查" })).toBeDisabled();
    fireEvent.click(cancel);
    expect(api.post).toHaveBeenCalledWith(path, { publication_version: 2, revision: 2, operation: "withdraw", reason });
  });

  it("无法核实原指派时按服务端允许操作接管", () => {
    render(panel({ owner: "alice", mine: false, can_nominate: false,
      operations: ["takeover"], takeover_basis: "assignment_unavailable" }));
    expect(screen.getByText(/当前指派已无法核实/)).toBeInTheDocument();
    expect(screen.queryByLabelText("接手人账号")).toBeNull();
    const button = screen.getByRole("button", { name: "接管调查" });
    expect(button).toBeDisabled();
    change("调查依据", reason);
    fireEvent.click(button);
    expect(api.post).toHaveBeenCalledWith(path, { publication_version: 2, revision: 2, operation: "takeover", reason });
  });

  it.each([true, false])("需要处置的调查不能无后续责任办结，本人跟进 %s", (own) => {
    render(panel({ state: "reviewed", operations: ["resolve"], can_nominate: false, review_outcome: "response_required" }));
    const button = screen.getByRole("button", { name: "确认办结" });
    change("调查依据", reason);
    expect(button).toBeDisabled();
    if (own) fireEvent.click(screen.getByRole("checkbox"));
    else {
      change("后续工单号", "TBD");
      expect(button).toBeDisabled();
      change("后续工单号", "SOC-120");
    }
    fireEvent.click(button);
    expect(api.post).toHaveBeenCalledWith(path, { publication_version: 2, revision: 2, operation: "resolve", reason,
      ...(own ? { follow_up_self: true } : { follow_up_ticket: "SOC-120" }) });
  });

  it("历史无结论只读，不提供直接办结入口", () => {
    render(panel({ state: "reviewed", operations: ["review"], review_outcome: "legacy",
      history: [{ revision: 2, actor: "bob", at: task.due_at, operation: "review", reason, details: { outcome: "legacy" } }] }));
    expect(screen.queryByRole("button", { name: "确认办结" })).toBeNull();
    expect(screen.getByText(/历史复核未明确结论/)).toBeInTheDocument();
    change("调查依据", reason);
    expect(screen.getByRole("button", { name: "记录复核" })).toBeDisabled();
  });
});
