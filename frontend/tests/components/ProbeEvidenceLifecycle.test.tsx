import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import ProbeEvidenceStatus from "../../src/components/event/ProbeEvidenceStatus";
import ProbeExecutionPanel from "../../src/components/event/ProbeExecutionPanel";
import CommandOutboxPage from "../../src/pages/CommandOutboxPage";
import {
  changeEvidenceCustody, downloadProbeEvidence, getReceipts, listConnectors, type ReceiptStep,
} from "../../src/services/fleetApi";

vi.mock("../../src/components/fleet/OperationCatalogPanel", () => ({ default: () => null }));
vi.mock("../../src/services/fleetApi", () => ({
  changeEvidenceCustody: vi.fn(), downloadProbeEvidence: vi.fn(), getReceipts: vi.fn(), listConnectors: vi.fn(),
}));
afterEach(() => { cleanup(); vi.clearAllMocks(); });

const step = {
  op: "COLLECT_EVIDENCE", success: true, evidence: { artifactId: "a".repeat(64) },
  legal_hold: false, evidence_availability: "device_reported" as const, evidence_state: "registered",
};

it("requires a verified download and explicit handoff", async () => {
  const onRefresh = vi.fn(async () => {});
  const { rerender } = render(<ProbeEvidenceStatus deviceId="d" onRefresh={onRefresh} step={step} />);
  expect(screen.getByText("申请保全")).toBeVisible();
  expect(screen.queryByText("确认接管")).toBeNull();
  const downloaded = { ...step, evidence_state: "downloaded", evidence_integrity: "sha256_verified" as const };
  rerender(<ProbeEvidenceStatus deviceId="d" onRefresh={onRefresh} step={downloaded} />);
  expect(screen.queryByText("确认接管")).toBeNull();
  rerender(<ProbeEvidenceStatus deviceId="d" onRefresh={onRefresh}
    step={{ ...downloaded, pending_download_ids: ["1".repeat(32)] }} />);
  fireEvent.click(screen.getByText("确认接管"));
  expect(changeEvidenceCustody).not.toHaveBeenCalled();
  fireEvent.click(await screen.findByText(/^(OK|确 定|确定)$/));
  await waitFor(() => expect(onRefresh).toHaveBeenCalledOnce());
  expect(changeEvidenceCustody).toHaveBeenCalledWith("d", "a".repeat(64), undefined, "1".repeat(32));
  expect(screen.queryByText("已接管")).toBeNull();
  rerender(<ProbeEvidenceStatus deviceId="d" onRefresh={onRefresh}
    step={{ ...downloaded, evidence_state: "handed_off", handoff_confirmed: true }} />);
  expect(await screen.findByText("已接管")).toBeVisible();
});

it("updates parent download eligibility only from the refreshed evidence projection", async () => {
  const onRefresh = vi.fn(async () => {});
  const panel = (fields: Partial<ReceiptStep>) => (
    <ProbeExecutionPanel eventStatus="open" onRefresh={onRefresh} receipts={[{
      device_id: "d", command_id: "cmd", all_succeeded: true, verified: true, timestamp_ms: 1,
      results: [{ ...step, evidence: { ...step.evidence, sha256: "b".repeat(64) }, ...fields }],
    }]} />
  );
  const expired = { evidence_availability: "expired" as const };
  const held = { evidence_availability: "preserved" as const, legal_hold: true };
  const { rerender } = render(panel(expired));
  fireEvent.click(screen.getByText("申请保全"));
  fireEvent.click(await screen.findByText(/^(OK|确 定|确定)$/));
  await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(1));
  expect(screen.queryByText("校验并下载")).toBeNull();
  expect(screen.queryByText("已保全")).toBeNull();
  rerender(panel(held));
  fireEvent.click(screen.getByText("校验并下载"));
  await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(2));
  expect(downloadProbeEvidence).toHaveBeenCalledWith("d", "cmd", "a".repeat(64), "b".repeat(64));
  expect(screen.queryByText("SOC 已校验 SHA-256")).toBeNull();
  rerender(panel({ ...held, evidence_integrity: "sha256_verified", evidence_state: "downloaded" }));
  expect(screen.getByText("SOC 已校验 SHA-256")).toBeVisible();
  fireEvent.click(screen.getByText("解除保全"));
  fireEvent.click(await screen.findByText(/^(OK|确 定|确定)$/));
  await waitFor(() => expect(onRefresh).toHaveBeenCalledTimes(3));
  expect(changeEvidenceCustody).toHaveBeenLastCalledWith("d", "a".repeat(64), false);
  rerender(panel(expired));
  expect(screen.queryByText("校验并下载")).toBeNull();
  expect(screen.getByText("下载授权已过期")).toBeVisible();
});

it("hides stale actions if refreshing after a mutation fails", async () => {
  render(<ProbeEvidenceStatus deviceId="d" step={step} onRefresh={async () => { throw Error(); }} />);
  fireEvent.click(screen.getByText("申请保全"));
  fireEvent.click(await screen.findByText(/^(OK|确 定|确定)$/));
  expect(await screen.findByText(/证据状态刷新失败/)).toBeVisible();
  expect(screen.queryByText("申请保全")).toBeNull();
});

it("reloads outbox receipts after download and ignores a late completion after switching devices", async () => {
  vi.mocked(listConnectors).mockResolvedValue(["one", "two"].map(id => ({
    connector_id: id, display_name: id, source_product: "ohos_probe", status: "connected", capabilities: {},
  })));
  vi.mocked(getReceipts).mockImplementation(async id => ({ total: 1, first: "head", next: null, receipts: [{
    device_id: id, command_id: `command-${id}`, timestamp_ms: 1, verified: true, all_succeeded: true,
    results: [{ ...step, evidence: { ...step.evidence, sha256: "b".repeat(64) },
      evidence_state: vi.mocked(getReceipts).mock.calls.length > 1 ? "downloaded" : "registered" }],
  }] }));
  render(<CommandOutboxPage />);
  fireEvent.click(await screen.findByText("下载取证"));
  expect(await screen.findByText("已下载")).toBeVisible();
  expect(getReceipts).toHaveBeenCalledTimes(2);
  let finish!: () => void;
  vi.mocked(downloadProbeEvidence).mockImplementationOnce(() => new Promise<void>(resolve => { finish = resolve; }));
  fireEvent.click(screen.getByText("下载取证"));
  fireEvent.mouseDown(screen.getByRole("combobox"));
  fireEvent.click(await screen.findByTitle("two"));
  expect(await screen.findByText("command-two")).toBeVisible();
  await act(async () => { finish(); });
  expect(getReceipts).toHaveBeenCalledTimes(3);
  expect(screen.queryByText("command-one")).toBeNull();
});

it("distinguishes logical expiry, pending deletion and confirmed removal", () => {
  const pending = { ...step, evidence_state: "pending_endpoint_delete", evidence_availability: "expired" as const };
  const { rerender } = render(<ProbeEvidenceStatus deviceId="d" step={pending} />);
  expect(screen.getByText("待端侧回收")).toBeVisible();
  expect(screen.queryByText("端侧删除已验证")).toBeNull();
  rerender(<ProbeEvidenceStatus deviceId="d" step={{ ...pending, evidence_state: "endpoint_removal_unverified" }} />);
  expect(screen.getByText("删除待复核")).toBeVisible();
  expect(screen.queryByText("申请保全")).toBeNull();
  rerender(<ProbeEvidenceStatus deviceId="d" step={{ ...pending, evidence_state: "endpoint_removed_verified" }} />);
  expect(screen.getByText("端侧删除已验证")).toBeVisible();
  expect(screen.queryByText("确认接管")).toBeNull();
});

it("shows the verified copy identity and separate recovery id only after verification", () => {
  const stage = "b".repeat(64);
  const quarantine = "c".repeat(64);
  const panel = (verified: boolean) => (
    <ProbeExecutionPanel eventStatus="open" onRefresh={vi.fn()} receipts={[{
      device_id: "d", command_id: "cmd", all_succeeded: true, verified, timestamp_ms: 1,
      results: [{ op: "QUARANTINE_FILE", success: true, readback_verified: true, object_scope: "inbox_staged",
        evidence: { targetLeaf: "incident.txt", sha256: "a".repeat(64), stagingId: stage,
          quarantineId: quarantine, copyDev: "42", copyIno: "101" } }],
    }]} />
  );
  const { rerender } = render(panel(false));
  expect(screen.queryByText(stage)).toBeNull();
  rerender(panel(true));
  fireEvent.click(screen.getByText("核对副本与恢复凭据"));
  expect(screen.getByText(stage)).toBeVisible();
  expect(screen.getByText(quarantine)).toBeVisible();
  expect(screen.getByText("副本设备号 42 · inode 101")).toBeVisible();
  expect(screen.getByText("仅 inbox 副本")).toBeVisible();
});

it("离线命令按服务端游标翻页，冲突时清空旧页并提示刷新", async () => {
  vi.mocked(listConnectors).mockResolvedValue([{ connector_id: "board", source_product: "ohos_probe",
    display_name: "board", status: "offline", capabilities: {} }]);
  const row = { device_id: "board", command_id: "old", timestamp_ms: 1000, verified: true, all_succeeded: true,
    results: [{ op: "ISOLATE_HOST", success: true, latest_readback: {
      status: "unknown", checked_at_ms: 800, clock_quality: "before_execution" } }] };
  vi.mocked(getReceipts).mockResolvedValueOnce({ receipts: [row], total: 21, first: "head", next: "cursor" })
    .mockResolvedValueOnce({ receipts: [{ ...row, command_id: "tail" }], total: 21, first: "head", next: null })
    .mockRejectedValueOnce(new Error("409"));
  render(<CommandOutboxPage />);
  expect(await screen.findByText(/早于执行/)).toBeVisible();
  fireEvent.click(screen.getByText("下一页"));
  expect(await screen.findByText("tail")).toBeVisible();
  expect(getReceipts).toHaveBeenLastCalledWith("board", "cursor");
  fireEvent.click(screen.getByText("上一页"));
  expect(getReceipts).toHaveBeenLastCalledWith("board", "head");
  expect(await screen.findByText(/归档已更新/)).toBeVisible();
  expect(screen.queryByText("tail")).toBeNull();
});
