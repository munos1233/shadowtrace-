import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import EventActionDraftPanel from "../../src/components/event/EventActionDraftPanel";
import { formatDispositionPreview } from "../../src/stores/approvalStore";

const api = vi.hoisted(() => ({ capability: vi.fn(), draft: vi.fn() }));
vi.mock("../../src/services/eventApi", () => ({
  getInvestigationCapability: api.capability,
  createActionDraft: api.draft,
}));

const catalog = {
  event_id: "e-1", connector_id: "external-A", configured: true, online: true,
  simulated: false, can_analyze: false, can_propose_response: false,
  response_operations: [
    { operation_code: "suspend_session", display_name: "暂停会话", target_type: "session", action_level: "l4" },
  ],
};

function mount() {
  const onCreated = vi.fn();
  render(<EventActionDraftPanel eventId="e-1" connectorId="external-A" onCreated={onCreated} />);
  return onCreated;
}

const reply = {
  action_id: "act-1",
  preview: {
    device_id: "external-A", operation_code: "suspend_session", target_type: "session", target: "sess",
    preview_hash: "c".repeat(64), expected_outcome: "只暂停当前会话", recovery_plan: "需要重新登录",
    validity_seconds: 30, requester: "analyst",
  },
};

async function openPreview() {
  fireEvent.change(await screen.findByLabelText("目标"), { target: { value: "sess" } });
  fireEvent.click(screen.getByRole("button", { name: "预览草案" }));
}

// 预览正文出现时，按钮的可访问名称可能仍包含加载图标。等待完整名称，再核验审批条件。
async function confirmationButton() {
  return screen.findByRole("button", { name: "确认提交审批" });
}

describe("逐事件操作目录", () => {
  afterEach(cleanup);
  beforeEach(() => {
    vi.resetAllMocks();
    api.capability.mockResolvedValue({ data: catalog });
    api.draft.mockResolvedValue({ data: reply });
  });

  it("按实际目录展示第三方操作，进行中的调查可独立申请人工审批", async () => {
    const done = mount();
    await openPreview();
    expect(await screen.findByText("只暂停当前会话")).toBeInTheDocument();
    expect(screen.getByText("暂停会话 · session · L4")).toBeInTheDocument();
    expect(screen.getByText("已在线")).toBeInTheDocument();
    expect(done).not.toHaveBeenCalled();
    const request = api.draft.mock.calls[0][1];
    expect(request).toMatchObject({
      device_id: "external-A", operation_code: "suspend_session", target_type: "session",
      target: "sess", preview_only: true,
    });
    const confirm = await confirmationButton();
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    await waitFor(() => expect(done).toHaveBeenCalledTimes(1));
    expect(api.draft).toHaveBeenLastCalledWith("e-1", {
      ...request, preview_only: false, preview_hash: "c".repeat(64),
    });
  });

  it("手填目标缺少业务依据时不能确认，补充依据后重新冻结预览", async () => {
    api.draft.mockResolvedValue({ data: {
      ...reply, preview: { ...reply.preview, target_evidence: "manual_unlinked",
        investigation_version: 2, current_readback: { status: "not_queried" } },
    } });
    const done = mount();
    await openPreview();
    expect(await screen.findByText(/手填目标，尚无本案证据关联/)).toBeInTheDocument();
    expect(screen.getByText("证据版本 2")).toBeInTheDocument();
    expect(screen.getByText(/影响范围未知/)).toBeInTheDocument();
    expect(await confirmationButton()).toBeDisabled();
    fireEvent.change(screen.getByLabelText("依据"), {target: {value: "外部工单已核实"}});
    expect(screen.queryByText("确认提交审批")).toBeNull();
    fireEvent.click(screen.getByRole("button", {name: "预览草案"}));
    const confirm = await confirmationButton();
    expect(confirm).toBeEnabled();
    fireEvent.click(confirm);
    await waitFor(() => expect(done).toHaveBeenCalledOnce());
    expect(api.draft.mock.calls[2][1].reason).toBe("外部工单已核实");
    expect(api.draft.mock.calls[2][1].request_id).toBe(api.draft.mock.calls[1][1].request_id);
  });

  it.each([
    { configured: false }, { online: false }, { simulated: undefined },
    { response_operations: [] }, { response_operations: [...catalog.response_operations, ...catalog.response_operations] },
  ])("通道或操作目录不完整不得提交 %j", async override => {
    api.capability.mockResolvedValue({ data: { ...catalog, ...override } });
    mount();
    expect(await screen.findByText(/仍可查看调查证据/)).toBeInTheDocument();
    expect(screen.queryByText("预览草案")).toBeNull();
    expect(api.draft).not.toHaveBeenCalled();
  });

  it("模拟通道保留模拟审批，变更依据后需重新预览", async () => {
    api.capability.mockResolvedValue({ data: { ...catalog, online: false, simulated: true } });
    mount();
    await openPreview();
    expect(await screen.findByText("确认提交审批")).toBeInTheDocument();
    expect(screen.getByText(/模拟通道/)).toBeInTheDocument();
    expect(screen.queryByText("已在线")).toBeNull();
    fireEvent.change(screen.getByLabelText("依据"), { target: { value: "更新依据" } });
    expect(screen.queryByText("确认提交审批")).toBeNull();
    expect(api.draft).toHaveBeenCalledTimes(1);
  });

  it("拒绝错配的事件能力与草案预览，不再回退到 local", async () => {
    api.capability.mockResolvedValueOnce({ data: { ...catalog, connector_id: "external-B" } });
    api.draft.mockResolvedValueOnce({ data: { ...reply, preview: { ...reply.preview, target: "other" } } });
    const done = mount();
    expect(await screen.findByText(/无法核实事件来源/)).toBeInTheDocument();
    expect(screen.queryByText("预览草案")).toBeNull();
    fireEvent.click(screen.getByText("刷新操作目录"));
    await openPreview();
    expect(await screen.findByText(/返回内容与草案不一致/)).toBeInTheDocument();
    expect(done).not.toHaveBeenCalled();
    expect(screen.queryByText("确认提交审批")).toBeNull();
  });

  it("审批来源仅呈现可展示标识", () => {
    const ref = { source_product: "new", connector_id: "external-A", source_object_id: "obj",
      source_concurrency_token: "hidden", opaque: { key: "hidden" } };
    const shown = formatDispositionPreview(ref);
    expect(shown).toContain("external-A");
    expect(shown).toContain("obj");
    expect(shown).not.toContain("hidden");
    expect(formatDispositionPreview({ token: "hidden" })).not.toContain("hidden");
  });
});
