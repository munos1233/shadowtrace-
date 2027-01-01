import { act, fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, it, vi } from "vitest";
import apiClient from "../services/apiClient";
import type { IncidentRevision } from "../services/incidentApi";
import { IncidentHistory } from "./IncidentListPage";

vi.mock("../services/apiClient", () => ({ default: { get: vi.fn(), post: vi.fn() } }));

const get = vi.mocked(apiClient.get);
const original: IncidentRevision = {
  revision: 3, current: false, reason: "replaced", retired_at: "2026-12-22T10:10:00Z",
  observation_ids: ["obs-1", "obs-2"], candidate_ids: ["candidate-1"],
  work_state: "reviewed", review_conclusion: null,
};

beforeEach(() => { vi.resetAllMocks(); });

const transfer = {
  operation: "escalate", actor: "bob", at: "2026-12-22T10:00:00Z", revision: 2,
  details: { assignee: "alice" }, reason: "需要核实上传来源",
};

it("按旧证据版本只读追溯升级原因、更早记录和旧复核，拒权即清空旧数据", async () => {
  get.mockResolvedValueOnce({ data: { before: null, history: [
    { ...original, revision: 2, work_state: null },
    { ...original, revision: 1, risk_score: 59, work_state: "escalated" },
  ] } }).mockResolvedValueOnce({ data: { before: 2, history: [transfer] } })
    .mockResolvedValueOnce({ data: { before: null, history: [{
      ...transfer, revision: 1, operation: "review", details: { outcome: "legacy" },
    }] } })
    .mockRejectedValueOnce({ status: 404 });
  render(<IncidentHistory incidentId="case/a" />);
  fireEvent.click(screen.getByText("查看历史版本"));
  const inspect = await screen.findByRole("button", { name: "查看版本 1 的调查记录" });
  expect(get).toHaveBeenCalledTimes(1);
  expect(screen.queryByRole("button", { name: "查看版本 2 的调查记录" })).toBeNull();
  fireEvent.click(inspect);
  expect(await screen.findByText(/bob · 升级调查 → alice · 需要核实上传来源/)).toBeInTheDocument();
  expect(get).toHaveBeenLastCalledWith("/incidents/case%2Fa/work-history",
    expect.objectContaining({ params: { version: 1, before: undefined } }));
  fireEvent.click(screen.getByText("更早调查记录"));
  expect(await screen.findByText(/历史复核未明确结论/)).toBeInTheDocument();
  expect(get).toHaveBeenLastCalledWith("/incidents/case%2Fa/work-history",
    expect.objectContaining({ params: { version: 1, before: 2 } }));
  fireEvent.click(screen.getByRole("button", { name: "收起版本 1 的调查记录" }));
  expect(screen.queryByText(/需要核实上传来源/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "查看版本 1 的调查记录" }));
  expect(await screen.findByText("历史版本暂不可用")).toBeInTheDocument();
  expect(screen.queryByText(/原风险|bob|alice/)).toBeNull();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("旧页的交接记录迟到，不影响已翻到的历史页", async () => {
  let finish!: () => void;
  get.mockResolvedValueOnce({ data: { before: 3, history: [original] } })
    .mockImplementationOnce(() => new Promise(resolve => {
      finish = () => resolve({ data: { before: null, history: [transfer] } });
    }))
    .mockResolvedValueOnce({ data: { before: null, history: [
      { ...original, revision: 1, risk_score: 59 },
    ] } });
  render(<IncidentHistory incidentId="case" />);
  fireEvent.click(screen.getByText("查看历史版本"));
  fireEvent.click(await screen.findByRole("button", { name: "查看版本 3 的调查记录" }));
  fireEvent.click(screen.getByText("更早版本"));
  expect(await screen.findByText("原风险 59 分")).toBeInTheDocument();
  await act(async () => { finish(); });
  expect(screen.queryByText(/bob|alice/)).toBeNull();
  expect(screen.getByRole("button", { name: "查看版本 1 的调查记录" })).toBeVisible();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("按归档版本展示原风险、评分依据与变更原因，不提供处置操作", async () => {
  get.mockResolvedValueOnce({ data: {
    before: 3,
    history: [{
      ...original, risk_level: "critical", risk_score: 92, policy_version: 3,
      risk_reasons: ["restricted_object", "large_upload", "estimated_upload"],
      revision_causes: ["risk_policy", "selection", "risk"],
    }],
  } }).mockResolvedValueOnce({ data: {
    before: null,
    history: [{
      ...original, revision: 1, reason: "withdrawn", risk_score: 0, risk_level: null,
      policy_version: null, risk_reasons: [], revision_causes: ["no_current_match"],
    }],
  } });
  render(<IncidentHistory incidentId="case/a" />);
  expect(get).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("查看历史版本"));
  expect(await screen.findByText("原风险 紧急 · 92 分 · 评分策略 v3")).toBeInTheDocument();
  expect(screen.getByText("原评分依据 受限对象、大额上传、分片计量待核")).toBeInTheDocument();
  expect(screen.getByText("变更原因 评分策略变更、计分证据变更、风险分或评分依据变更")).toBeInTheDocument();
  expect(screen.getByText(/版本 3.*已替代.*人工调查 已复核/)).toBeInTheDocument();
  expect(screen.getByText(/仅供追溯，不能用于处置/)).toBeInTheDocument();
  fireEvent.click(screen.getByText("更早版本"));
  expect(await screen.findByText("变更原因 当前证据不再满足规则")).toBeInTheDocument();
  expect(get).toHaveBeenLastCalledWith("/incidents/case%2Fa/revisions", expect.objectContaining({
    params: { before: 3, limit: 20 },
  }));
  expect(screen.getByText("原风险 0 分")).toBeInTheDocument();
  expect(screen.queryByText(/评分策略 v3|大额上传/)).toBeNull();
  expect(screen.queryByRole("button", { name: /处置|确认|复核/ })).toBeNull();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("旧版缺少解释时不推断等级、策略或原因，新增代码按原值保留", async () => {
  get.mockResolvedValueOnce({ data: { before: null, history: [
    original,
    { ...original, revision: 2, risk_score: 85, risk_reasons: ["another_factor"],
      revision_causes: ["rules", "another_cause"] },
  ] } });
  render(<IncidentHistory incidentId="old" />);
  fireEvent.click(screen.getByText("查看历史版本"));
  expect(await screen.findByText("原风险 未记录")).toBeInTheDocument();
  expect(screen.getByText("原评分依据 未记录")).toBeInTheDocument();
  expect(screen.getByText("变更原因 未记录")).toBeInTheDocument();
  expect(screen.getByText("原风险 85 分")).toBeInTheDocument();
  expect(screen.getByText("原评分依据 another_factor")).toBeInTheDocument();
  expect(screen.getByText("变更原因 关联规则变更、another_cause")).toBeInTheDocument();
  expect(screen.queryByText(/原风险 高|评分策略 v/)).toBeNull();
});

it("切换案件取消旧分页请求，迟到响应和撤权后均不显示旧证据", async () => {
  let complete!: () => void;
  get.mockResolvedValueOnce({ data: { before: 3, history: [{ ...original, risk_score: 92 }] } })
    .mockImplementationOnce(() => new Promise(resolve => {
      complete = () => resolve({ data: { before: null, history: [{ ...original, risk_score: 85 }] } });
    }))
    .mockResolvedValueOnce({ data: { before: 3, history: [{ ...original, risk_score: 44 }] } })
    .mockRejectedValueOnce({ status: 403 });
  const { rerender } = render(<IncidentHistory incidentId="A" />);
  fireEvent.click(screen.getByText("查看历史版本"));
  fireEvent.click(await screen.findByText("更早版本"));
  const pending = get.mock.calls[1][1]?.signal;
  rerender(<IncidentHistory incidentId="B" />);
  expect(pending?.aborted).toBe(true);
  expect(screen.queryByText(/原风险/)).toBeNull();
  fireEvent.click(screen.getByText("查看历史版本"));
  expect(await screen.findByText("原风险 44 分")).toBeInTheDocument();
  await act(async () => { complete(); });
  expect(screen.getByText("原风险 44 分")).toBeInTheDocument();
  expect(screen.queryByText(/原风险 (85|92) 分/)).toBeNull();
  fireEvent.click(screen.getByText("更早版本"));
  expect(await screen.findByText("历史版本暂不可用")).toBeInTheDocument();
  expect(screen.queryByText(/原风险/)).toBeNull();
  expect(apiClient.post).not.toHaveBeenCalled();
});
