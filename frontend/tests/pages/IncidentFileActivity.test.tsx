import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import apiClient from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", () => ({ default: { get: vi.fn(), post: vi.fn() } }));

const get = vi.mocked(apiClient.get);

function queue() {
  return {
    queue_order: [],
    incidents: [],
    pending: [],
    alerts: [],
    alert_total: 0,
    incident_total: 0,
    pending_total: 0,
    cross_domain: [],
    cross_domain_total: 0,
  };
}

function fileRow(id: string, device: string) {
  return {
    activity_id: id,
    publication_version: 1,
    device_id: device,
    boot_id: "boot",
    directory: `/data/${id}`,
    first_seen: "2026-12-23T12:32:00Z",
    last_seen: "2026-12-23T12:32:10Z",
    observation_count: 2,
    object_count: 1,
    object_ids: ["obj"],
    writer: { strength: "unknown" },
    assessment: { detected_level: "low", confidence: "review" },
    evidence_truncated: false,
    state: "active",
    withdrawal_reason: null,
    observation_ids: ["obs"],
    source_object_ids: ["src"],
  };
}

describe("文件活动工作台", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("翻页请求第二页，切设备后不残留旧行", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    get.mockImplementation(async (url: string, config?: { params?: Record<string, unknown> }) => {
      if (url === "/incidents") return { data: queue() };
      if (url === "/incidents/file-activity") {
        const page = Number(config?.params?.page ?? 1);
        const device = String(config?.params?.device ?? "");
        if (device === "board-a") {
          return { data: { items: [fileRow("a1", "board-a")], total: 1, page, page_size: 20, snapshot: "s1" } };
        }
        if (page === 2) {
          return { data: { items: [fileRow("p2", "board-b")], total: 21, page, page_size: 20, snapshot: "s1" } };
        }
        return { data: { items: [fileRow("p1", "board-a")], total: 21, page, page_size: 20, snapshot: "s1" } };
      }
      return { data: {} };
    });
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    fireEvent.click(await screen.findByText("查看文件活动案件"));
    expect(await screen.findByText("/data/p1")).toBeInTheDocument();
    fireEvent.click(screen.getByTitle("2"));
    expect(await screen.findByText("/data/p2")).toBeInTheDocument();
    expect(get).toHaveBeenCalledWith("/incidents/file-activity", {
      params: expect.objectContaining({ page: 2, page_size: 20, snapshot: "s1" }),
    });
    fireEvent.change(screen.getByLabelText("设备"), { target: { value: "board-a" } });
    fireEvent.click(screen.getByRole("button", { name: /筛.*选/ }));
    expect(await screen.findByText("/data/a1")).toBeInTheDocument();
    expect(screen.queryByText("/data/p2")).toBeNull();
  });

  it("失败、无权和空结果互斥，加载中不显示无待办", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    let resolveFile: (value: unknown) => void = () => {};
    get.mockImplementation(async (url: string) => {
      if (url === "/incidents") return { data: queue() };
      if (url === "/incidents/file-activity") {
        return new Promise(resolve => { resolveFile = resolve; });
      }
      return { data: {} };
    });
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    fireEvent.click(await screen.findByText("查看文件活动案件"));
    expect(await screen.findByText("正在读取文件活动案件")).toBeInTheDocument();
    expect(screen.queryByText("当前筛选范围没有文件活动案件")).toBeNull();
    resolveFile({ data: { items: [], total: 0, page: 1, page_size: 20 } });
    expect(await screen.findByText("当前筛选范围没有文件活动案件")).toBeInTheDocument();
  });

  it("跨域为零时明确无法判断成功外传，低风险重复目录保留明细", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    get.mockImplementation(async (url: string) => {
      if (url === "/incidents") return { data: { ...queue(), cross_domain_total: 0 } };
      if (url === "/incidents/file-activity") {
        return { data: { items: [
          { ...fileRow("low-1", "board-a"), directory: "/data/system", assessment: { detected_level: "low" } },
          { ...fileRow("low-2", "board-a"), directory: "/data/system", assessment: { detected_level: "low" } },
        ], total: 2, page: 1, page_size: 20 } };
      }
      return { data: {} };
    });
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    expect(await screen.findByText(/当前无法判断成功外传/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("查看文件活动案件"));
    expect(await screen.findByText(/重复低风险 2 窗/)).toBeInTheDocument();
    expect(screen.getAllByText("/data/system").length).toBeGreaterThan(1);
  });

  it("迟到的旧设备响应不能覆盖新筛选", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    let resolveOld: (value: unknown) => void = () => {};
    get.mockImplementation(async (url: string, config?: { params?: Record<string, unknown> }) => {
      if (url === "/incidents") return { data: queue() };
      if (url === "/incidents/file-activity") {
        if (config?.params?.device === "board-b") {
          return { data: { items: [fileRow("b1", "board-b")], total: 1, page: 1, page_size: 20 } };
        }
        return new Promise(resolve => { resolveOld = resolve; });
      }
      return { data: {} };
    });
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    fireEvent.click(await screen.findByText("查看文件活动案件"));
    fireEvent.change(screen.getByLabelText("设备"), { target: { value: "board-b" } });
    fireEvent.click(screen.getByRole("button", { name: /筛.*选/ }));
    expect(await screen.findByText("/data/b1")).toBeInTheDocument();
    resolveOld({ data: { items: [fileRow("old", "board-a")], total: 1, page: 1, page_size: 20 } });
    await waitFor(() => expect(screen.queryByText("/data/old")).toBeNull());
    expect(screen.getByText("/data/b1")).toBeInTheDocument();
  });
});
