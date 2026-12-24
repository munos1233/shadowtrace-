import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import AuditSourcePanel from "../../src/components/fleet/AuditSourcePanel";
import { getAuditSourceHealth, listConnectors } from "../../src/services/fleetApi";

vi.mock("../../src/services/fleetApi", () => ({ listConnectors: vi.fn(), getAuditSourceHealth: vi.fn() }));
afterEach(cleanup);

it("无案件时仍能从设备授权进入三源覆盖，撤权后清除旧值", async () => {
  vi.mocked(listConnectors).mockResolvedValue([{ connector_id: "rk3.2", source_product: "ohos_probe",
    display_name: "rk", status: "online", capabilities: {} }]);
  vi.mocked(getAuditSourceHealth).mockResolvedValueOnce({
    device_id: "rk3.2", status: "incomplete", sampled_at: "2026-12-01T02:00:00Z",
    sources: {
      account_audit: { status: "unconfigured" },
      business_audit: { status: "stale", devices: [{ issuer: "business", device_id: "rk3.2",
        status: "stale", expected_interval_seconds: 60, gap_since: "2026-12-01T00:00:00Z" }] },
      upload_audit: { status: "not_observed" },
    },
  }).mockRejectedValueOnce(new Error("403"));
  render(<AuditSourcePanel />);
  fireEvent.click(screen.getByText("查看业务审计源覆盖"));
  expect(await screen.findByText(/账号审计 · 未配置签发源/)).toBeVisible();
  expect(getAuditSourceHealth).toHaveBeenCalledWith("rk3.2", expect.anything());
  expect(screen.getByText(/疑似缺口/)).toBeVisible();
  expect(screen.getByText(/上传审计 · 已配置/)).toBeVisible();
  fireEvent.click(screen.getByText("刷新审计覆盖"));
  expect(await screen.findByText(/无法读取审计覆盖/)).toBeVisible();
  expect(screen.queryByText(/疑似缺口/)).toBeNull();
});
