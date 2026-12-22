import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import OperationCatalogPanel from "../../src/components/fleet/OperationCatalogPanel";
import ProbeEvidenceStatus from "../../src/components/event/ProbeEvidenceStatus";
import EventActionDraftPanel from "../../src/components/event/EventActionDraftPanel";
import { getProbeOperations } from "../../src/services/fleetApi";

vi.mock("../../src/services/fleetApi", () => ({ getProbeOperations: vi.fn() }));
afterEach(cleanup);

it("shows the failed response directory check without hiding independent operations", async () => {
  vi.mocked(getProbeOperations).mockResolvedValue({
    network: {}, app_users: [], evidence_inbox: false,
    endpoint_checks: [{ directory: "quarantine", stage: "label", errno: 13 }],
    operations: [{ op: "COLLECT_EVIDENCE", available: true, reason: null,
      manual_approval: true, rollback_supported: true, target_scope: null }],
  });
  render(<OperationCatalogPanel deviceId="board" revision={1} />);
  expect(await screen.findByText("隔离目录 · SELinux 标签校验失败（errno 13）")).toBeVisible();
  expect(screen.getByText("可申请")).toBeVisible();
  cleanup();
  render(<EventActionDraftPanel eventId="event" deviceId="board" />);
  fireEvent.click(await screen.findByText("发起草案"));
  fireEvent.mouseDown(await screen.findByRole("combobox"));
  await waitFor(() => expect(screen.getByTitle("processes")).toBeVisible());
  expect(screen.queryByTitle("file")).toBeNull();
});

it("only offers the individual privacy targets with fresh readback", async () => {
  vi.mocked(getProbeOperations).mockResolvedValue({
    network: {}, app_users: [], privacy_targets: ["CAMERA"],
    operations: [{ op: "SET_MUTE_POLICY", available: true, reason: null,
      manual_approval: true, rollback_supported: true, target_scope: null }],
  });
  render(<EventActionDraftPanel eventId="event" deviceId="board" />);
  fireEvent.click(await screen.findByText("发起草案"));
  fireEvent.mouseDown(await screen.findByRole("combobox"));
  const camera = await screen.findByTitle("CAMERA");
  expect(screen.queryByText("MICROPHONE")).toBeNull();
  fireEvent.click(camera);
  await waitFor(() => expect(within(screen.getByRole("dialog")).getByText("CAMERA")).toBeVisible());
});

it("shows blocked isolation and eligible manual native action with different constraints", async () => {
  vi.mocked(getProbeOperations).mockResolvedValue({
    network: { dual_stack: false, soc_tls: true, state: "unverified", fresh: true },
    app_users: [100, 101],
    operations: [
      { op: "ISOLATE_HOST", available: false, reason: "probe_dual_stack_unavailable",
        manual_approval: true, rollback_supported: true, target_scope: null },
      { op: "KILL_NATIVE_PROCESS", available: true, reason: null,
        manual_approval: true, rollback_supported: false, target_scope: null },
    ],
  });
  render(<OperationCatalogPanel deviceId="device-a" revision={0} />);
  const isolation = (await screen.findByText("ISOLATE_HOST")).closest("tr")!;
  expect(within(isolation).getByText("双栈规则未通过读取")).toBeVisible();
  expect(within(isolation).getByText("暂不可用")).toBeVisible();
  const kill = screen.getByText("KILL_NATIVE_PROCESS").closest("tr")!;
  expect(within(kill).getByText("可申请")).toBeVisible();
  expect(within(kill).getByText("人工审批")).toBeVisible();
  expect(within(kill).getByText("不可回滚")).toBeVisible();
  expect(screen.getByText("100、101")).toBeVisible();
});

it("retains SOC hash verification after the device is offline or download permission expires", () => {
  const step = {
    op: "COLLECT_EVIDENCE", success: true, readback_verified: true,
    evidence_integrity: "sha256_verified" as const,
  };
  const { rerender } = render(<ProbeEvidenceStatus step={{ ...step, evidence_availability: "device_offline" }} />);
  expect(screen.getByText("设备离线，暂不可取")).toBeVisible();
  expect(screen.getByText("SOC 已校验 SHA-256")).toBeVisible();
  rerender(<ProbeEvidenceStatus step={{ ...step, evidence_availability: "expired" }} />);
  expect(screen.getByText("下载授权已过期")).toBeVisible();
  expect(screen.getByText("SOC 已校验 SHA-256")).toBeVisible();
});

it("requires a delivery id and hash for staged collection but not for logs", async () => {
  vi.mocked(getProbeOperations).mockResolvedValue({
    network: {}, app_users: [], evidence_inbox: true,
    operations: [{ op: "COLLECT_EVIDENCE", available: true, reason: null,
      manual_approval: true, rollback_supported: true, target_scope: null }],
  });
  render(<EventActionDraftPanel eventId="event" deviceId="board" />);
  fireEvent.click(await screen.findByText("发起草案"));
  fireEvent.mouseDown(await screen.findByRole("combobox"));
  fireEvent.click(await screen.findByTitle("file"));
  // 弹窗动画期间标签已挂载，等待两个输入框均可见后再切换取证类型。
  await waitFor(() => {
    expect(screen.getByLabelText("投递凭条 ID")).toBeVisible();
    expect(screen.getByLabelText("副本 SHA-256")).toBeVisible();
  });
  fireEvent.mouseDown(screen.getByRole("combobox"));
  fireEvent.click(await screen.findByTitle("log"));
  await waitFor(() => expect(screen.queryByText("投递凭条 ID")).toBeNull());
  expect(screen.queryByText("副本 SHA-256")).toBeNull();
});
