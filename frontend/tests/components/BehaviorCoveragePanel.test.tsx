import { render, screen } from "@testing-library/react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import BehaviorCoveragePanel from "../../src/components/fleet/BehaviorCoveragePanel";
import apiClient from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", () => ({ default: { get: vi.fn() } }));

describe("BehaviorCoveragePanel", () => {
  beforeEach(() => {
    vi.mocked(apiClient.get).mockReset();
  });

  it("设备页仅请求选中设备的行为覆盖", async () => {
    vi.mocked(apiClient.get).mockResolvedValue({
      data: { items: { telemetry: { status: "backfill", label: "补算中" } } },
    });
    render(<BehaviorCoveragePanel deviceId="board-a" />);
    expect(await screen.findByText(/遥测分桶 · 补算中/)).toBeInTheDocument();
    expect(apiClient.get).toHaveBeenCalledWith(
      "/incidents/behavior-coverage",
      expect.objectContaining({ params: { device: "board-a" } }),
    );
  });

  it("缺签发源时明确无法判断成功外传，并分别显示各类状态", async () => {
    vi.mocked(apiClient.get).mockResolvedValue({
      data: {
        transfer_judgment: "当前无法判断成功外传",
        sampled_at: "2026-12-24T06:00:00Z",
        items: {
          account_audit: { status: "unconfigured", label: "未接入" },
          business_audit: { status: "unconfigured", label: "未接入" },
          upload_audit: { status: "unconfigured", label: "未接入" },
          endpoint_object_chain: { status: "observed", label: "正常" },
          model: { status: "observed", label: "正常", detail: "替身运行" },
          shadow_rules: { status: "unconfigured", label: "未接入", detail: "未运行" },
          telemetry: { status: "ready", label: "正常", detail: "已完成分桶" },
        },
      },
    });
    render(<BehaviorCoveragePanel />);
    expect(await screen.findByText(/账号审计 · 未接入/)).toBeInTheDocument();
    expect(screen.getByText(/上传 · 未接入/)).toBeInTheDocument();
    expect(screen.getByText(/影子规则 · 未接入 · 未运行/)).toBeInTheDocument();
    expect(screen.getByText(/遥测分桶 · 正常 · 已完成分桶/)).toBeInTheDocument();
    expect(screen.getByText(/当前无法判断成功外传/)).toBeInTheDocument();
  });
});
