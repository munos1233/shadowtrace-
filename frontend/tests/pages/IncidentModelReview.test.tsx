import { act, fireEvent, render, screen } from "@testing-library/react";
import { Link, MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, expect, it, vi } from "vitest";
import { CrossDomainDetailPage } from "../../src/pages/IncidentDetailPage";
import apiClient from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", () => ({ default: { get: vi.fn(), post: vi.fn() } }));

const get = vi.mocked(apiClient.get);
const post = vi.mocked(apiClient.post);
const reviewPath = "/incidents/cdinc-sample/model-review";
const fingerprint = "a".repeat(64);
const detail = {
  incident_id: "cdinc-sample", publication_version: 2, title: "上传待核案", account_id: "sample",
  sequence_ids: ["account-exfil-v1"], risk_level: "high", risk_score: 77,
  timeline: [{ source_id: "obs-1", action: "anomalous_login", relation: "同一会话", statement: "异常登录待核" }],
};
const preview = {
  publication_version: 2, case_version: "2", fingerprint, eligible: true, reason: null,
  can_confirm: true, review: null, simulated: false, in_progress: false,
  projection: { steps: [
    { index: 1, category: "anomalous_login", seconds: 0 },
    { index: 2, category: "sensitive_access", seconds: 20 },
    { index: 3, category: "egress", seconds: 40 },
  ], gaps: ["content_link_unconfirmed"] },
};
const review = {
  model_name: "fixture", conclusion: "suspicious", explanation: "出现有序证据",
  next_check: "核对上传授权", alternative: "可能为备份", case_version: "2",
  evidence_fingerprint: fingerprint, references: [1, 3], actor: "analyst",
  reason: "调查异常登录后的上传", simulated: false, created_at: "2026-12-22T10:00:00Z",
};

beforeEach(() => { vi.resetAllMocks(); });

async function open(data: unknown) {
  get.mockResolvedValueOnce({ data: detail }).mockResolvedValueOnce({ data });
  render(<MemoryRouter initialEntries={["/cross-domain-incidents/cdinc-sample"]}>
    <Link to="/cross-domain-incidents/cdinc-next">切换案件</Link>
    <Routes><Route path="/cross-domain-incidents/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
  </MemoryRouter>);
  const inspect = await screen.findByText("查看研判依据");
  expect(get).toHaveBeenCalledTimes(1);
  await act(async () => { fireEvent.click(inspect); });
  expect(get).toHaveBeenLastCalledWith(reviewPath, expect.objectContaining({ signal: expect.any(AbortSignal) }));
  expect(post).not.toHaveBeenCalled();
}

async function confirm() {
  fireEvent.click(await screen.findByText("发起只读研判"));
  const input = await screen.findByLabelText("审阅理由");
  const ok = screen.getByText("确认研判").closest("button")!;
  fireEvent.change(input, { target: { value: "    " } });
  expect(ok).toBeDisabled();
  fireEvent.change(input, { target: { value: "123%..." } });
  expect(ok).toBeDisabled();
  fireEvent.change(input, { target: { value: "  调查异常登录后的上传  " } });
  expect(ok).toBeEnabled();
  await act(async () => { fireEvent.click(ok); });
  return ok;
}

it("只在确认后提交当前版本、指纹和理由，展示引用但不进行处置", async () => {
  let finish!: () => void;
  post.mockImplementationOnce(() => new Promise(resolve => {
    finish = () => resolve({ data: { ...preview, review } });
  }));
  await open(preview);
  expect(await screen.findByText(/未证明上传内容来自本次读取/)).toBeInTheDocument();
  expect(screen.getByText(/\+40 秒/)).toBeInTheDocument();
  const ok = await confirm();
  fireEvent.click(ok);
  expect(post).toHaveBeenCalledTimes(1);
  expect(post).toHaveBeenCalledWith(reviewPath, {
    confirm: true, case_version: "2", fingerprint, reason: review.reason,
  }, expect.objectContaining({ signal: expect.any(AbortSignal) }));
  expect(screen.getByText(/正在研判/)).toBeInTheDocument();
  await act(async () => { finish(); });
  expect(await screen.findByText(/存在疑点/)).toBeInTheDocument();
  expect(screen.getAllByText("研判引用")).toHaveLength(2);
  expect(screen.getByText(/出现有序证据/)).toBeInTheDocument();
  expect(screen.getByText(/可能为备份/)).toBeInTheDocument();
  expect(screen.getByText(/核对上传授权/)).toBeInTheDocument();
  expect(screen.getByText(/审阅理由 · 调查异常登录后的上传/)).toBeInTheDocument();
  expect(screen.queryByText("发起只读研判")).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
});

it("无发起权时可查看同版模拟结果，撤权清除详情和研判建议", async () => {
  await open({ ...preview, can_confirm: false, review: { ...review, simulated: true } });
  expect(await screen.findByText("模拟研判")).toBeInTheDocument();
  expect(screen.queryByText(/发起.*研判/)).toBeNull();
  get.mockRejectedValueOnce({ status: 404 });
  fireEvent.click(screen.getByText("重新核对"));
  expect(await screen.findByText(/案件或研判权限已变化/)).toBeInTheDocument();
  expect(screen.queryByText(/可能为备份|上传待核案|异常登录待核|核对上传授权/)).toBeNull();
  expect(post).not.toHaveBeenCalled();
});

it.each([
  [{ ...preview, can_confirm: false }, /仅可查看/],
  [{ ...preview, can_confirm: false, reason: "assigned_elsewhere" }, /其他调查员领取/],
  [{ ...preview, eligible: false, reason: "untrusted_evidence" }, /证据来源或归属未通过核验/],
  [{ ...preview, in_progress: true }, /正在研判/],
  [{ ...preview, review, publication_version: 1 }, /证据版本已变化/],
  [{ ...preview, review: { ...review, references: [4] } }, /证据版本已变化/],
  [{ ...preview, review: { ...review, evidence_fingerprint: "different" } }, /证据版本已变化/],
] as const)("不对未授权、在途、缺证或异版结果开放确认 %#", async (data, label) => {
  await open(data);
  expect(await screen.findByText(label)).toBeInTheDocument();
  expect(screen.queryByText(/发起.*研判|存在疑点|核对上传授权/)).toBeNull();
  expect(post).not.toHaveBeenCalled();
});

it("慢响应超时后仅查询迟到的保存结果，不自动重试 POST", async () => {
  await open(preview);
  post.mockRejectedValueOnce({ error_code: "timeout" });
  await confirm();
  get.mockResolvedValueOnce({ data: { ...preview, review } });
  fireEvent.click(await screen.findByText("查询本版结果"));
  expect(await screen.findByText(/存在疑点/)).toBeInTheDocument();
  expect(screen.queryByText("发起只读研判")).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
});

it("POST 返回其他指纹的结论时清空研判依据并要求刷新", async () => {
  await open(preview);
  const changed = "b".repeat(64);
  post.mockResolvedValueOnce({ data: {
    ...preview, fingerprint: changed, review: { ...review, evidence_fingerprint: changed },
  } });
  await confirm();
  expect(await screen.findByText("刷新案件")).toBeInTheDocument();
  expect(screen.queryByText(/存在疑点|核对上传授权|脱敏证据|发起只读研判/)).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
});

it("确认冲突立即清理旧预览，刷新案件后必须重新取证", async () => {
  await open(preview);
  post.mockRejectedValueOnce({ status: 409 });
  await confirm();
  expect(await screen.findByText(/案件已变化或正在研判/)).toBeInTheDocument();
  expect(screen.queryByText(/发起只读研判|脱敏证据/)).toBeNull();
  get.mockResolvedValueOnce({ data: { ...detail, publication_version: 3, title: "上传已撤销" } });
  fireEvent.click(screen.getByText("刷新案件"));
  expect(await screen.findByText("上传已撤销")).toBeInTheDocument();
  expect(screen.queryByText(/发起只读研判|脱敏证据|上传待核案/)).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
});

it("切换案件后迟到的研判建议不能出现在新案件", async () => {
  let finish!: () => void;
  post.mockImplementationOnce(() => new Promise(resolve => {
    finish = () => resolve({ data: { ...preview, review } });
  }));
  await open(preview);
  await confirm();
  get.mockResolvedValueOnce({ data: { ...detail, incident_id: "cdinc-next", title: "另一案件" } });
  fireEvent.click(screen.getByText("切换案件"));
  expect(await screen.findByText("另一案件")).toBeInTheDocument();
  expect(post.mock.calls[0][2]?.signal?.aborted).toBe(true);
  await act(async () => { finish(); });
  expect(screen.queryByText(/存在疑点|核对上传授权|研判引用/)).toBeNull();
  expect(post).toHaveBeenCalledTimes(1);
});

it("历史模拟结论仅按撤销版本显示，不能重新确认", async () => {
  get.mockRejectedValueOnce({ status: 404 }).mockResolvedValueOnce({ data: {
    before: null,
    history: [{ revision: 2, current: false, reason: "withdrawn", retired_at: "2026-12-22T10:10:00Z",
      observation_ids: ["obs-1"], candidate_ids: [], review_conclusion: "suspicious", review_simulated: true }],
  } });
  render(<MemoryRouter initialEntries={["/cross-domain-incidents/cdinc-sample"]}>
    <Routes><Route path="/cross-domain-incidents/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
  </MemoryRouter>);
  fireEvent.click(await screen.findByText("查看历史版本"));
  expect(await screen.findByText(/版本 2.*已撤回.*历史模拟研判 存在疑点/)).toBeInTheDocument();
  expect(screen.queryByText(/查看研判依据|确认研判|发起.*研判/)).toBeNull();
  expect(post).not.toHaveBeenCalled();
});
