import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import { IncidentTimeline, PendingActivity } from "../../src/pages/IncidentListPage";
import apiClient from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", () => ({ default: { get: vi.fn(), post: vi.fn() } }));

const get = vi.mocked(apiClient.get);
const detail = {
  incident_id: "case-1", publication_version: 3, case_version: "new", title: "临时执行",
  device_id: "board", evidence_strength: "connect_confirmed", timeline: [],
  missing_steps: [], source_object_ids: [], security_event_ids: [], candidate_ids: [],
};
const review = {
  eligible: true, can_confirm: true, fingerprint: "digest", case_version: "new",
  review: { model_name: "test", case_version: "new", evidence_fingerprint: "digest",
    conclusion: "suspicious", references: [1, 2] },
};

describe("案件证据版本", () => {
  beforeEach(() => { vi.resetAllMocks(); });

  it("只从关联事件进入审批与回执页", async () => {
    get.mockResolvedValueOnce({ data: { ...detail, security_event_ids: ["evt-1"] } })
      .mockResolvedValueOnce({ data: review });
    render(<IncidentTimeline incidentId="case-1" />);
    expect(await screen.findByRole("link", { name: "审批与处置" }))
      .toHaveAttribute("href", "/events/evt-1#actions");
    expect(screen.getByRole("link", { name: "回执与复核" }))
      .toHaveAttribute("href", "/events/evt-1#writeback");
  });

  it.each([
    { ...review, case_version: "old" },
    { ...review, review: { ...review.review, case_version: "old" } },
    { ...review, review: { ...review.review, evidence_fingerprint: "different" } },
  ])("详情、准入和结论必须属于同一版本", async (stale) => {
    get.mockResolvedValueOnce({ data: detail }).mockResolvedValueOnce({ data: stale })
      .mockResolvedValueOnce({ data: detail }).mockResolvedValueOnce({ data: { ...review, can_confirm: false } });
    render(<IncidentTimeline incidentId="case-1" />);
    const refresh = await screen.findByText("刷新案件");
    expect(screen.queryByText(/存在疑点/)).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /研.*判/ })).not.toBeInTheDocument();
    fireEvent.click(refresh);
    expect(await screen.findByText(/存在疑点/)).toBeInTheDocument();
    expect(apiClient.post).not.toHaveBeenCalled();
  });
});

it("撤回后仅允许主动查看历史结论", async () => {
  vi.resetAllMocks();
  get.mockRejectedValueOnce(new Error("404")).mockResolvedValueOnce({
    data: {
      before: null,
      history: [{
        revision: 1, current: false, reason: "withdrawn", retired_at: "2026-12-14T14:00:00Z",
        observation_ids: ["obs-1", "obs-2"], candidate_ids: [], review_conclusion: "suspicious",
      }],
    },
  });
  render(<IncidentTimeline incidentId="case-1" />);
  const button = await screen.findByText("查看历史版本");
  expect(get).toHaveBeenCalledTimes(1);
  fireEvent.click(button);
  expect(await screen.findByText(/已撤回.*历史研判 存在疑点/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /确认研判/ })).not.toBeInTheDocument();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("跨域弱线索独立翻页，撤权后清除旧证据", async () => {
  const { CrossDomainDetailPage } = await import("../../src/pages/IncidentDetailPage");
  const { MemoryRouter, Route, Routes } = await import("react-router-dom");
  const current = {
    incident_id: "cd-1", title: "异常会话", account_id: "example", publication_version: 1,
    timeline: [{ statement: "业务主证据", relation: "同一会话", action: "login" }],
    sequence_ids: ["example"],
    risk_score: 86, risk_level: "high", risk_reasons: ["new_destination"],
    baseline_state: { status: "established", sample_count: 3, kinds: ["device"] },
    identity_scope: { authority: "realm/east", session_instance: "instance-a",
      device_fingerprints: ["fp-device-a"], authorization_mode: "explicit_devices" },
  };
  const response = (statement: string, next: string) => ({ data: {
    ...current, weak_context: [{ source_id: statement, statement, action: "execute" }],
    weak_context_next: next,
  } });
  vi.resetAllMocks();
  get.mockResolvedValueOnce(response("首批记录", "c1"))
    .mockResolvedValueOnce(response("次批记录", "c2"))
    .mockRejectedValueOnce(new Error("revoked"));
  render(<MemoryRouter initialEntries={["/cross-domain-incidents/cd-1"]}>
    <Routes><Route path="/cross-domain-incidents/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
  </MemoryRouter>);
  expect(await screen.findByText(/首批记录/)).toBeInTheDocument();
  fireEvent.click(screen.getByText("下一批线索"));
  expect(await screen.findByText(/次批记录/)).toBeInTheDocument();
  expect(screen.queryByText(/首批记录/)).toBeNull();
  expect(get).toHaveBeenLastCalledWith("/cross-domain-incidents/cd-1", { params: { weak_after: "c1" } });
  expect(screen.getByText(/业务主证据/)).toBeInTheDocument();
  expect(screen.getByText(/会话实例 instance-a.*设备指纹 1 个.*已按设备授权过滤/)).toBeInTheDocument();
  expect(screen.getByText(/风险 high 86.*基线 已建立/)).toBeInTheDocument();
  fireEvent.click(screen.getByText("下一批线索"));
  expect(await screen.findByText(/跨域案件不可用/)).toBeInTheDocument();
  expect(screen.queryByText(/业务主证据|次批记录|异常会话/)).toBeNull();
  expect(apiClient.post).not.toHaveBeenCalled();
});


it("上传待核保留数量，缺端侧证据不推断行为人", async () => {
  const { CrossDomainDetailPage } = await import("../../src/pages/IncidentDetailPage");
  const { MemoryRouter, Route, Routes } = await import("react-router-dom");
  vi.resetAllMocks();
  get.mockResolvedValueOnce({data: {
    incident_id: "r", title: "上传待核", account_id: "example", sequence_ids: ["account-transfer-review-v1"],
    timeline: [{action: "egress_review", relation: "同一会话", statement: "微量上传，待核",
      evidence: {audit_issuer:"storage", upload_bytes:1}}],
  }}).mockResolvedValue({data:{history:[]}});
  render(<MemoryRouter initialEntries={["/cases/r"]}>
    <Routes><Route path="/cases/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
  </MemoryRouter>);
  expect(await screen.findByText(/微量上传，待核/)).toBeInTheDocument();
  expect(screen.getByText(/无法确认本地行为人/)).toBeInTheDocument();
  expect(screen.getByText(/签发方 storage.*1 字节/)).toBeInTheDocument();
  expect(screen.queryByText(/上传成功/)).not.toBeInTheDocument();
  expect(apiClient.post).not.toHaveBeenCalled();
});

if (process.env.EDR_AUDIT_VIEW) {
  it("渲染 TLS 补传及签发服务实际生成的案件响应", async () => {
    const { CrossDomainDetailPage } = await import("../../src/pages/IncidentDetailPage");
    const { MemoryRouter, Route, Routes } = await import("react-router-dom");
    const view = JSON.parse(readFileSync(process.env.EDR_AUDIT_VIEW!, "utf8"));
    vi.resetAllMocks();
    get.mockImplementation(async url => ({data: url.endsWith("/revisions") ? {history:[]} : view}));
    render(<MemoryRouter initialEntries={[`/cases/${view.incident_id}`]}>
      <Routes><Route path="/cases/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
    </MemoryRouter>);
    expect(await screen.findByText("已关联端侧会话证据")).toBeInTheDocument();
    expect(screen.getByText("端侧执行")).toBeInTheDocument();
    expect(screen.getByText(/签发方 integration.*基线 52 条/)).toBeInTheDocument();
    expect(screen.getByText(/敏感对象.*读取 30 项/)).toBeInTheDocument();
    expect(screen.getByText(/新目的地.*65536 字节/)).toBeInTheDocument();
    expect(screen.getByText(/是否一致仍需核实/)).toBeInTheDocument();
    expect(apiClient.post).not.toHaveBeenCalled();
    console.log("TRUSTED_BUSINESS_UI_PASS");
  });
}

it("分开显示原判、重解释与复核理由，缺证据不显示为良性", async () => {
  const { default: Panel } = await import("../../src/components/event/ProbeGradePanel");
  const grade = {
    original: "high", reported: "high", current: "medium", version: "ohos-signal-v2",
    status: "reclassified" as const, event_name: "TRANSPORT_BEHAVIOR",
    facts: { outcome: "success" }, reason: "阶段成功不代表上传成功",
  };
  const view = render(<Panel grade={grade} />);
  expect(screen.getByText("原判 高危")).toBeInTheDocument();
  expect(screen.getByText("当前解释 中危")).toBeInTheDocument();
  expect(screen.getByText("规则 ohos-signal-v2")).toBeInTheDocument();
  expect(screen.getByText(grade.reason)).toBeInTheDocument();
  view.rerender(<Panel grade={{...grade, current:null, status:"review", event_name:"PERSIST_PARAM_MODIFIED",
    reason:"授权需独立核对", facts:{paramKey:"persist.hdc.mode",paramTransition:"risk_enabled",
      paramObserver:"SYSPARA_WATCHER",paramPreviousRisk:"off",paramRisk:"on",paramCandidatePid:90}}} />);
  expect(screen.getByText("当前解释 待核")).toBeInTheDocument();
  expect(screen.getByText(/观察方 SYSPARA_WATCHER.*操作者未确认/)).toBeInTheDocument();
  expect(screen.getByText(/风险开启/)).toBeInTheDocument();
  expect(screen.getByText(/命令行候选 PID 90/)).toBeInTheDocument();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("待核一批保留全部来源翻页，失去权限后不展示旧页", async () => {
  vi.resetAllMocks();
  get.mockResolvedValueOnce({ data: { total: 576, items: [{
    observed_at: "2026-12-17T00:00:00Z", file_path: "/data/local/tmp/a", observation_id: "w7",
    source_object_id: "raw-7", reason: "fd_candidate",
  }] } }).mockRejectedValueOnce(new Error("404"));
  render(<PendingActivity note={{
    device_id: "board", note_id: "batch", file_path: "/data/local/tmp", observation_ids: ["w7"],
    reason_counts: { fd_candidate: 114, object_only: 85, missing_file_identity: 377 },
    observation_count: 576, distinct_objects: 85, reason: "fd_candidate", relation: "待核关联",
    admission_reason: "pending_correlation", established: false,
  }} />);
  expect(get).not.toHaveBeenCalled();
  expect(screen.getByText(/观察 576 条 · 识别对象 85 个/)).toBeInTheDocument();
  fireEvent.click(screen.getByText("查看全部来源"));
  expect(await screen.findByText(/raw-7/)).toBeInTheDocument();
  fireEvent.click(screen.getByText("下一页"));
  expect(await screen.findByText(/无权限/)).toBeInTheDocument();
  expect(screen.queryByText(/raw-7/)).toBeNull();
  expect(get).toHaveBeenLastCalledWith("/incidents/pending/batch", { params: { page: 2, page_size: 32 } });
});

it("同毫秒共现的顺序、处置身份和对象版本分别提示", async () => {
  vi.resetAllMocks();
  get.mockResolvedValueOnce({ data: {
    ...detail, evidence_strength: "cooccurrence", order_status: "coincident",
    timeline: [{ source_id: "o", relation: "执行", relation_code: "execution",
      identity_status: "generation", object_status: "path_only" }],
  } }).mockResolvedValueOnce({ data: {
    eligible: false, can_confirm: false, reason: "order_unconfirmed", review: null,
  } });
  render(<IncidentTimeline incidentId="case-1" />);
  expect(await screen.findByText(/同毫秒共现/)).toBeInTheDocument();
  expect(screen.getByText(/处置需独立核验/)).toBeInTheDocument();
  expect(screen.getByText(/文件版本待核/)).toBeInTheDocument();
  expect(await screen.findByText(/缺少可靠的事件顺序/)).toBeInTheDocument();
  expect(screen.queryByRole("button", { name: /确认研判/ })).not.toBeInTheDocument();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("统一队列按后台授权排序，筛选清空失效资料，设备和会话可辨识", async () => {
  const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
  const { MemoryRouter } = await import("react-router-dom");
  vi.resetAllMocks();
  get.mockResolvedValueOnce({ data: {
    queue_order: ["cdinc-2", "case-1"], incidents: [detail], pending: [],
    cross_domain: [{ incident_id: "cdinc-2", title: "新设备人工核实", account_id: "member",
      identity_scope: { session_instance: "signed-instance", device_ids: ["devA"] },
      sequence_ids: ["new-device-restricted-upload-review-v1"],
      work: { state: "investigating", owner: "operatorA", risk_level: "high", risk_score: 80, overdue: true } }],
  } }).mockRejectedValueOnce(new Error("revoked"));
  render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
  const title = await screen.findByText("新设备人工核实");
  expect(title.compareDocumentPosition(screen.getByText("临时执行")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(screen.getByText(/会话 signed-instance/)).toBeInTheDocument();
  expect(screen.getByText(/devA/)).toBeInTheDocument();
  expect(screen.getByText("已超时")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("设备"), { target: { value: "devA" } });
  fireEvent.click(screen.getByRole("button", { name: /筛.*选/ }));
  await screen.findByText("案件列表加载失败");
  expect(get).toHaveBeenLastCalledWith("/incidents", { params: {
    priority: true, device: "devA", page: 1, page_size: 20,
  } });
  expect(screen.queryByText(/新设备人工核实|operatorA|signed-instance/)).toBeNull();
});

it("跨域调查领取冻结证据与操作版本，撤权后不保留旧详情", async () => {
  const { CrossDomainDetailPage } = await import("../../src/pages/IncidentDetailPage");
  const { MemoryRouter, Route, Routes } = await import("react-router-dom");
  const { App } = await import("antd");
  vi.resetAllMocks();
  get.mockResolvedValueOnce({ data: {
    incident_id: "cdinc-1", publication_version: 7, title: "待领取样本", account_id: "alice",
    sequence_ids: [], work: { state: "open", revision: 0, can_work: true,
      due_at: "2026-12-20T08:14:00Z", history: [] },
  } }).mockRejectedValueOnce(new Error("revoked"));
  vi.mocked(apiClient.post).mockRejectedValueOnce(new Error("revoked"));
  render(<App><MemoryRouter initialEntries={["/cases/cdinc-1"]}>
    <Routes><Route path="/cases/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
  </MemoryRouter></App>);
  fireEvent.click(await screen.findByText("领取调查"));
  await screen.findByText(/跨域案件不可用/);
  expect(apiClient.post).toHaveBeenCalledWith("/incidents/cdinc-1/work",
    { operation: "claim", revision: 0, publication_version: 7, reason: "" });
  expect(screen.queryByText(/待领取样本|alice/)).toBeNull();
});

it("审计时效按案件设备单独加载，迟到入库不会掩盖过期，撤权后清空", async () => {
  const { CrossDomainDetailPage } = await import("../../src/pages/IncidentDetailPage");
  const { MemoryRouter, Route, Routes } = await import("react-router-dom");
  vi.resetAllMocks();
  get.mockResolvedValueOnce({ data: {
    incident_id: "cdinc-A", publication_version: 2, title: "审计回放", account_id: "alice",
    identity_scope: { device_ids: ["board"] },
  } }).mockResolvedValueOnce({ data: { sources: { account_audit: {
    status: "observed", last_occurred_at: "2026-12-12T10:00:00Z", last_ingested_at: "2026-12-18T10:00:00Z",
    delayed_device_sources: 1,
    coverage_by_issuer: { integration: { expected: 1, observed: 1, stale: 1, expected_interval_seconds: 3600 } },
  } } } }).mockRejectedValue(new Error("revoked"));
  render(<MemoryRouter initialEntries={["/cases/cdinc-A"]}>
    <Routes><Route path="/cases/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
  </MemoryRouter>);
  fireEvent.click(await screen.findByText("核对 board"));
  expect(await screen.findByText("超过预期周期")).toBeInTheDocument();
  expect(screen.getByText("最近入库含迟到数据")).toBeInTheDocument();
  expect(get).toHaveBeenCalledWith("/cross-domain-incidents/cdinc-A/coverage",
    { params: { device: "board", publication_version: 2 } });
  fireEvent.click(screen.getByText("核对 board"));
  await screen.findByText(/跨域案件不可用/);
  expect(screen.queryByText(/超过预期周期|迟到数据|审计回放/)).toBeNull();
});
