import { readFileSync } from "node:fs";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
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
  get.mockImplementation(async (url: string) => {
    if (url === "/incidents/pending") return { data: { items: [], total: 0, page: 1, page_size: 20 } };
    if (get.mock.calls.filter(([u]) => u === "/incidents").length === 1) {
      return { data: {
        queue_order: ["cdinc-2", "case-1"], incidents: [detail], pending: [],
        cross_domain: [{ incident_id: "cdinc-2", title: "新设备人工核实", account_id: "member",
          identity_scope: { session_instance: "signed-instance", device_ids: ["devA"] },
          sequence_ids: ["new-device-restricted-upload-review-v1"],
          work: { state: "investigating", owner: "operatorA", risk_level: "high", risk_score: 80, overdue: true } }],
      } };
    }
    throw new Error("revoked");
  });
  render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
  const title = await screen.findByText("新设备人工核实");
  expect(title.compareDocumentPosition(screen.getByText("临时执行")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(screen.getByText(/会话 signed-instance/)).toBeInTheDocument();
  expect(screen.getByText(/devA/)).toBeInTheDocument();
  expect(screen.getByText("已超时")).toBeInTheDocument();
  fireEvent.change(screen.getByLabelText("设备"), { target: { value: "devA" } });
  fireEvent.click(screen.getByRole("button", { name: /筛.*选/ }));
  await screen.findByText("案件列表加载失败");
  const incidentCalls = get.mock.calls.filter(([u]) => u === "/incidents");
  expect(incidentCalls[incidentCalls.length - 1]).toEqual(["/incidents", { params: {
    priority: true, device: "devA", page: 1, page_size: 20, include_pending: false,
  } }]);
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

it("跨域历史保留原评分和有序来源修订，缺失旧依据明确标记且只读", async () => {
  const { IncidentHistory } = await import("../../src/pages/IncidentListPage");
  vi.resetAllMocks();
  get.mockResolvedValueOnce({ data: { before: null, history: [{
    revision: 3, current: false, reason: "replaced", retired_at: "2026-12-23T02:00:00Z",
    observation_ids: ["obs1", "obs2", "obs3"], candidate_ids: ["a", "b"],
    risk_level: "critical", risk_score: 90, risk_reasons: ["large_read", "large_upload"],
    unavailable_candidate_ids: ["b"],
    candidate_evidence: { a: {
      rule_id: "account-exfil-v1", rule_version: 1, execution_policy: { version: 3 },
      ordered_steps: [{ observation_id: "obs1", source_revision: 1 }, { observation_id: "obs3", source_revision: 2 }],
      trigger_refs: [{ observation_id: "obs1", source_revision: 1 }, { observation_id: "obs2", source_revision: 1 }],
    } },
  }] } });
  render(<IncidentHistory incidentId="old" />);
  fireEvent.click(screen.getByText("查看历史版本"));
  fireEvent.click(await screen.findByText(/查看原判依据 · 紧急 90 分/));
  expect(screen.getByText("大批读取、大额上传")).toBeVisible();
  expect(screen.getByText(/有序引用 obs1@1 → obs3@2/)).toBeVisible();
  expect(screen.getByText(/最早触发 obs1@1 → obs2@1/)).toBeVisible();
  expect(screen.getByText(/旧版缺少 1 条候选依据/)).toBeVisible();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("双板筛选沿用规则和完整路径，清晰展示优先值，导出前核对同编号的版本", async () => {
  const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
  const { MemoryRouter } = await import("react-router-dom");
  const rule = "ransomware_combined";
  const asset = "/data/local/tmp/soccheck23_YGmzFajn/sample/part24.bin";
  const work = { priority_level: "critical", priority_score: 95, revision: 0, state: "open",
    owner: null, due_at: "2026-12-23T13:00:00Z" };
  const alerts = ["a", "b"].map(id => ({ incident_id: "alert-" + id, event_id: id,
    title: rule, device_id: id, publication_version: 1, work,
    assessment_score: null, detection_severity: "critical" }));
  const data = { queue_order: alerts.map(a => a.incident_id), alerts, alert_total: 2,
    incidents: [], pending: [], cross_domain_total: 0 };
  const rows = alerts.map(a => ({ incident_id: a.incident_id, device_id: a.device_id, event_id: a.event_id, publication_version: 1,
    assessment_score: null, detection_severity: "critical", ...work }));
  const responses = [
    { data: { incidents: [], pending: [] } },
    { data },
    { data: { ...data, export_rows: rows } },
    { data: { ...data, export_rows: [rows[0], { ...rows[1], revision: 1 }] } },
    { data },
  ];
  let incidentCallIdx = 0;
  get.mockReset().mockImplementation(async (url: string) => {
    if (url === "/incidents/pending") return { data: { items: [], total: 0, page: 1, page_size: 20 } };
    return responses[incidentCallIdx++] ?? { data };
  });
  const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  const create = vi.fn(() => "blob:test");
  const original = URL.createObjectURL;
  URL.createObjectURL = create;
  try {
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    fireEvent.change(screen.getByLabelText("规则或关系码"), { target: { value: rule } });
    fireEvent.change(screen.getByLabelText("资产分类、别名或路径"), { target: { value: asset } });
    expect(screen.getByText("导出本页").closest("button")).toBeDisabled();
    fireEvent.click(screen.getByRole("button", { name: /筛.*选/ }));
    expect(await screen.findAllByText("紧急 · 优先值 95")).toHaveLength(2);
    expect(screen.getAllByText("检测等级 紧急 · 研判 未评估")).toHaveLength(2);
    fireEvent.click(screen.getByText("导出本页"));
    await waitFor(() => expect(download).toHaveBeenCalledTimes(1));
    expect(get).toHaveBeenLastCalledWith("/incidents", { params: expect.objectContaining({
      priority: true, rule, asset, export_page: true,
    }) });
    fireEvent.click(screen.getByText("导出本页"));
    expect(await screen.findByText(/导出已取消/)).toBeVisible();
    expect(create).toHaveBeenCalledTimes(1);
  } finally {
    download.mockRestore();
    URL.createObjectURL = original;
  }
});

it("单事件可领取，翻页携带快照，升级提示与撤权失败不保留旧资料", async () => {
  const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
  const { MemoryRouter } = await import("react-router-dom");
  const { App } = await import("antd");
  vi.resetAllMocks();
  const first = {
    queue_order: ["alert-e1"], queue_snapshot: "s".repeat(32), alert_total: 21,
    incidents: [], pending: [], alerts: [{
      incident_id: "alert-e1", event_id: "e1", title: "金丝雀变动", device_id: "board",
      publication_version: 2, work: { revision: 0, risk_level: "critical", risk_score: 95,
        state: "open", can_work: true, due_at: "2026-12-22T13:00:00Z" },
    }],
  };
  const incidentResponses: Array<() => Promise<{ data: unknown }>> = [
    async () => ({ data: first }),
    async () => ({ data: {
      ...first, queue_changed: true, queue_order: ["alert-e2"], alerts: [
        { ...first.alerts[0], incident_id: "alert-e2", event_id: "e2", title: "升级的执行告警" }],
    } }),
    async () => ({ data: {
      alerts: [{ ...first.alerts[0], incident_id: "alert-e2", event_id: "e2", title: "升级的执行告警" }],
    } }),
    async () => { throw new Error("revoked"); },
  ];
  let idx = 0;
  get.mockImplementation(async (url: string) => {
    if (url === "/incidents/pending") return { data: { items: [], total: 0, page: 1, page_size: 20 } };
    const fn = incidentResponses[idx++];
    return fn ? fn() : { data: { incidents: [], pending: [] } };
  });
  vi.mocked(apiClient.post).mockResolvedValueOnce({ data: {} });
  render(<App><MemoryRouter><IncidentListPage /></MemoryRouter></App>);
  expect(await screen.findByText("金丝雀变动")).toBeInTheDocument();
  fireEvent.click(screen.getByTitle("2"));
  const urgent = await screen.findByText("升级的执行告警");
  expect(get).toHaveBeenLastCalledWith("/incidents", { params: {
    priority: true, page: 2, page_size: 20, queue_snapshot: first.queue_snapshot, include_pending: false,
  } });
  expect(screen.getByText("查看最新排序")).toBeInTheDocument();
  fireEvent.click(urgent);
  expect((await screen.findByText("e2")).getAttribute("href")).toBe("/events/e2");
  expect(get).toHaveBeenLastCalledWith("/incidents", { params: {
    page: 1, page_size: 20, priority: true, event_id: "e2", include_pending: false,
  } });
  fireEvent.click(await screen.findByText("领取调查"));
  expect(apiClient.post).toHaveBeenCalledWith("/incidents/alert-e2/work",
    { operation: "claim", reason: "", publication_version: 2, revision: 0 });
  await screen.findByText("案件列表加载失败");
  expect(screen.queryByText("升级的执行告警")).toBeNull();
  expect(screen.queryByText("e2")).toBeNull();
});

it("背景分页单独校验版本，失败清空业务详情", async () => {
  const { CrossDomainDetailPage } = await import("../../src/pages/IncidentDetailPage");
  const { MemoryRouter, Route, Routes } = await import("react-router-dom");
  vi.resetAllMocks();
  get.mockResolvedValueOnce({ data: {
    incident_id: "cdinc-bg", title: "主证据保持", account_id: "alice", sequence_ids: [],
    publication_version: 1, background: { version: 4, total: 40, page: 1,
      summary: [{ action: "egress_failed", count: 40, first_seen: "2026-12-22T01:00:00Z",
        last_seen: "2026-12-22T01:10:00Z" }],
      items: [{ source_id: "attempt-1", action: "egress_failed", statement: "上传失败" }] },
  } }).mockRejectedValueOnce(new Error("context changed"));
  render(<MemoryRouter initialEntries={["/cases/cdinc-bg"]}>
    <Routes><Route path="/cases/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
  </MemoryRouter>);
  expect(await screen.findByText(/attempt-1/)).toBeInTheDocument();
  fireEvent.click(screen.getByText("下一页背景"));
  expect(await screen.findByText(/跨域案件不可用/)).toBeInTheDocument();
  expect(get).toHaveBeenLastCalledWith("/cross-domain-incidents/cdinc-bg",
    { params: { background_page: 2, context_version: 4 } });
  expect(screen.queryByText(/attempt-1|主证据保持/)).toBeNull();
});

it("区分累计读取、签发例外与目的地信任，不从计数推断内容一致", async () => {
  const { CrossDomainDetailPage } = await import("../../src/pages/IncidentDetailPage");
  const { MemoryRouter, Route, Routes } = await import("react-router-dom");
  vi.resetAllMocks();
  get.mockResolvedValueOnce({ data: {
    incident_id: "cd-2", account_id: "u", title: "传输待核", publication_version: 1,
    sequence_ids: ["cumulative-transfer-review-v1"], risk_reasons: ["untrusted_destination"],
    baseline_state: { review_only: true },
    timeline: [
      { source_id: "r", statement: "读取", action: "bulk_read", evidence: { resource_alias: "resource-abc",
        read_window: { seconds: 1800, read_count: 2, reported_quantity: 1200, distinct_resources: 1 } } },
      { source_id: "u", statement: "上传", action: "egress", evidence: { destination_new: true,
        upload_window: { seconds: 1800, upload_count: 8, reported_bytes: 1048576, estimated: true, mode: "legacy" },
        destination_trust: "untrusted", exception_declared: "vpn", exception_reason: "action_mismatch" } },
      { source_id: "delta", statement: "确认分片", action: "egress", evidence: { volume_kind: "delta",
        upload_window: { seconds: 1800, upload_count: 2, reported_bytes: 1048576, estimated: false, mode: "delta" } } },
      { source_id: "retry", statement: "重试记录", action: "egress", evidence: { volume_kind: "retry" } },
    ],
  } });
  render(<MemoryRouter initialEntries={["/cross-domain-incidents/cd-2"]}>
    <Routes><Route path="/cross-domain-incidents/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
  </MemoryRouter>);
  expect(await screen.findByText(/resource-abc.*2 次读取.*1200 项.*1 个资源别名，计数可能重复/)).toBeInTheDocument();
  expect(screen.getByText(/8 条上传记录，估算 1048576 字节，缺少分片标识/)).toBeInTheDocument();
  expect(screen.getByText(/分片增量.*2 条上传记录，分片去重合计 1048576 字节/)).toBeInTheDocument();
  expect(screen.getByText(/重试，未增加计量/)).toBeInTheDocument();
  expect(screen.getByText(/非信任目的地.*首次观察.*未应用例外 vpn.*动作不符/)).toBeInTheDocument();
  expect(screen.getByText(/尚未确认上传内容/)).toBeInTheDocument();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("权限时间线区分授予、读取时效力和实际使用，并显示限时兼容依据", async () => {
  const { CrossDomainDetailPage } = await import("../../src/pages/IncidentDetailPage");
  const { MemoryRouter, Route, Routes } = await import("react-router-dom");
  vi.resetAllMocks();
  const proof = { granted: true, effective_at_read: false, use_proven: false, reason: "revoked",
    grant_ref: { observation_id: "g", source_revision: 1 }, read_ref: { observation_id: "r", source_revision: 1 },
    counter_ref: { observation_id: "stop", source_revision: 2 } };
  get.mockResolvedValueOnce({ data: {
    incident_id: "p1", account_id: "alice", title: "签发审计", publication_version: 2, sequence_ids: [],
    timeline: [
      { source_id: "g", action: "privilege_change", statement: "权限变更", evidence: { privilege_check: proof } },
      { source_id: "a", action: "audit_exception", statement: "备份",
        evidence: { exception_declared: "authorized_backup", audit_exception: "authorized_backup",
          exception_reason: "signed_record", legacy_exception_until: "2026-12-24T00:00:00Z" } },
    ],
  } });
  render(<MemoryRouter initialEntries={["/cases/p1"]}>
    <Routes><Route path="/cases/:incidentId" element={<CrossDomainDetailPage />} /></Routes>
  </MemoryRouter>);
  expect(await screen.findByText("曾获授权")).toBeInTheDocument();
  expect(screen.getByText("读取时不适用")).toBeInTheDocument();
  expect(screen.getByText("使用未证实")).toBeInTheDocument();
  expect(screen.queryByText("有使用证明")).toBeNull();
  expect(screen.getByText(/收权或降权记录 stop@2/)).toBeInTheDocument();
  expect(screen.getByText(/旧签发方限时兼容.*兼容截止/)).toBeInTheDocument();
  expect(apiClient.post).not.toHaveBeenCalled();
});

it("历史版本显示当时的使用证明，不用当前状态改写", async () => {
  const { IncidentHistory } = await import("../../src/pages/IncidentListPage");
  vi.resetAllMocks();
  const proof = { granted: true, effective_at_read: true, use_proven: true, reason: "used",
    grant_ref: { observation_id: "g", source_revision: 1 }, read_ref: { observation_id: "r", source_revision: 2 } };
  get.mockResolvedValueOnce({ data: { before: null, history: [{
    revision: 1, current: false, reason: "replaced", retired_at: "2026-12-23T02:00:00Z",
    observation_ids: ["g", "r"], candidate_ids: ["x"], risk_level: "critical", risk_score: 91,
    baseline_state: { privilege_check: proof }, risk_reasons: ["privilege_granted", "privilege_used"],
    candidate_evidence: { x: { rule_id: "identity-exfil-v1", rule_version: 1,
      ordered_steps: [{ observation_id: "g", source_revision: 1, privilege_check: proof }], trigger_refs: [] } },
  }] } });
  render(<IncidentHistory incidentId="prior" />);
  fireEvent.click(screen.getByText("查看历史版本"));
  fireEvent.click(await screen.findByText(/查看原判依据 · 紧急 91 分/));
  expect(screen.getByText("读取时有效")).toBeVisible();
  expect(screen.getByText("有使用证明")).toBeVisible();
  expect(screen.getByText(/读取记录 r@2/)).toBeVisible();
  expect(apiClient.post).not.toHaveBeenCalled();
});
