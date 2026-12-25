import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import apiClient from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", () => ({ default: { get: vi.fn(), post: vi.fn() } }));
vi.mock("../../src/components/storyline/ProbeTimelinePanel", () => ({
  default: ({ sourceRecordId }: { sourceRecordId: string }) => <div>原始详情 {sourceRecordId}</div>,
}));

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

function fileRow(id: string, device: string, sources: string[]) {
  return {
    activity_id: id,
    publication_version: 3,
    device_id: device,
    boot_id: "boot",
    directory: `/data/${id}`,
    first_seen: "2026-12-23T12:32:00Z",
    last_seen: "2026-12-23T12:32:10Z",
    observation_count: sources.length,
    object_count: 1,
    source_object_count: sources.length,
    object_ids: ["obj"],
    writer: { strength: "unknown" },
    assessment: { detected_level: "high", confidence: "review" },
    evidence_truncated: sources.length > 1,
    state: "active",
    withdrawal_reason: null,
    observation_ids: sources.map(item => `obs-${item}`),
    source_object_ids: sources.slice(0, 1),
    truncation: {
      sources: { total: sources.length, returned: 1, truncated: sources.length > 1 },
    },
  };
}

describe("文件证据弹窗", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("展示完整数预览数，并能翻到下一页和打开原始详情", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    const sources = Array.from({ length: 3 }, (_, index) => `src-a-${index}`);
    get.mockImplementation(async (url: string, config?: { params?: Record<string, unknown> }) => {
      if (url === "/incidents") return { data: queue() };
      if (url === "/incidents/file-activity") {
        return { data: { items: [fileRow("case-a", "board-a", sources)], total: 1, page: 1, page_size: 20 } };
      }
      if (url === "/incidents/file-activity/case-a") return { data: fileRow("case-a", "board-a", sources) };
      if (url === "/incidents/file-activity/case-a/evidence") {
        const page = Number(config?.params?.page ?? 1);
        const items = page === 1 ? sources.slice(0, 2) : sources.slice(2);
        return {
          data: {
            activity_id: "case-a",
            publication_version: 3,
            device_id: "board-a",
            kind: "sources",
            total: 3,
            page,
            items,
            records: items.map(id => ({ id, source_object_id: id, source_record_id: `src-${id}` })),
            truncated: page === 1,
            has_more: page === 1,
          },
        };
      }
      return { data: {} };
    });
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    fireEvent.click(await screen.findByText("查看文件活动案件"));
    fireEvent.click(await screen.findByText("查看证据"));
    expect(await screen.findByText(/来源完整 3/)).toBeInTheDocument();
    expect(screen.getAllByText(/预览 1/).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByText("续查来源"));
    expect(await screen.findByText("src-a-0")).toBeInTheDocument();
    expect(screen.getByText(/已加载 2 \/ 完整 3/)).toBeInTheDocument();
    fireEvent.click(screen.getByText("下一页"));
    expect(await screen.findByText("src-a-2")).toBeInTheDocument();
    expect(screen.getByText(/已加载 3 \/ 完整 3/)).toBeInTheDocument();
    fireEvent.click(screen.getAllByText("打开原始详情")[0]);
    expect(await screen.findByText("原始详情 src-src-a-0")).toBeInTheDocument();
  });

  it("切换案件后旧来源和旧冲突都不能写进新弹窗", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    let releaseOld: (value: unknown) => void = () => {};
    let rejectOld: (reason: unknown) => void = () => {};
    get.mockImplementation(async (url: string) => {
      if (url === "/incidents") return { data: queue() };
      if (url === "/incidents/file-activity") {
        return {
          data: {
            items: [fileRow("case-b", "board-b", ["src-b-0", "src-b-1"]), fileRow("case-a", "board-a", ["src-a-0"])],
            total: 2,
            page: 1,
            page_size: 20,
          },
        };
      }
      if (url === "/incidents/file-activity/case-b") return { data: fileRow("case-b", "board-b", ["src-b-0", "src-b-1"]) };
      if (url === "/incidents/file-activity/case-a") return { data: fileRow("case-a", "board-a", ["src-a-0"]) };
      if (url === "/incidents/file-activity/case-b/evidence") {
        return new Promise((resolve, reject) => {
          releaseOld = resolve;
          rejectOld = reject;
        });
      }
      if (url === "/incidents/file-activity/case-a/evidence") {
        return {
          data: {
            activity_id: "case-a",
            publication_version: 3,
            device_id: "board-a",
            kind: "sources",
            total: 1,
            page: 1,
            items: ["src-a-0"],
            records: [{ id: "src-a-0", source_record_id: "src-a-0" }],
            has_more: false,
          },
        };
      }
      return { data: {} };
    });
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    fireEvent.click(await screen.findByText("查看文件活动案件"));
    fireEvent.click((await screen.findAllByText("查看证据"))[0]);
    expect((await screen.findAllByText("/data/case-b")).length).toBeGreaterThan(0);
    fireEvent.click(screen.getByText("续查来源"));
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    fireEvent.click((await screen.findAllByText("查看证据"))[1]);
    expect((await screen.findAllByText("/data/case-a")).length).toBeGreaterThan(0);
    expect(screen.queryByText("src-b-0")).toBeNull();
    releaseOld({
      data: {
        activity_id: "case-b",
        publication_version: 3,
        device_id: "board-b",
        kind: "sources",
        total: 2,
        page: 1,
        items: ["src-b-0", "src-b-1"],
        records: [
          { id: "src-b-0", source_record_id: "src-b-0" },
          { id: "src-b-1", source_record_id: "src-b-1" },
        ],
      },
    });
    await waitFor(() => expect(screen.queryByText("src-b-0")).toBeNull());
    expect(screen.getAllByText("/data/case-a").length).toBeGreaterThan(0);
    fireEvent.click(screen.getByText("续查来源"));
    expect(await screen.findByText("src-a-0")).toBeInTheDocument();
    rejectOld({ status: 409, name: "ApiError" });
    await waitFor(() => expect(screen.getByText("src-a-0")).toBeInTheDocument());
    expect(screen.queryByText("文件活动证据版本已变化，请重新读取")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    fireEvent.click((await screen.findAllByText("查看证据"))[0]);
    expect((await screen.findAllByText("/data/case-b")).length).toBeGreaterThan(0);
    expect(screen.queryByText("src-a-0")).toBeNull();
  });

  it("迟到的详情和 403 不能改写当前案件", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    let releaseDetail: (value: unknown) => void = () => {};
    let rejectEvidence: (reason: unknown) => void = () => {};
    get.mockImplementation(async (url: string) => {
      if (url === "/incidents") return { data: queue() };
      if (url === "/incidents/file-activity") {
        return {
          data: {
            items: [
              fileRow("case-a", "board-a", ["src-a-0"]),
              fileRow("case-b", "board-b", ["src-b-0"]),
            ],
            total: 2,
            page: 1,
            page_size: 20,
          },
        };
      }
      if (url === "/incidents/file-activity/case-a") {
        return new Promise(resolve => { releaseDetail = resolve; });
      }
      if (url === "/incidents/file-activity/case-b") return { data: fileRow("case-b", "board-b", ["src-b-0"]) };
      if (url === "/incidents/file-activity/case-a/evidence") {
        return new Promise((_, reject) => { rejectEvidence = reject; });
      }
      if (url === "/incidents/file-activity/case-b/evidence") {
        return {
          data: {
            activity_id: "case-b",
            publication_version: 3,
            device_id: "board-b",
            kind: "sources",
            total: 1,
            page: 1,
            items: ["src-b-0"],
            records: [{ id: "src-b-0", source_record_id: "src-b-0" }],
          },
        };
      }
      return { data: {} };
    });
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    fireEvent.click(await screen.findByText("查看文件活动案件"));
    fireEvent.click((await screen.findAllByText("查看证据"))[0]);
    fireEvent.click((await screen.findAllByText("查看证据"))[1]);
    expect((await screen.findAllByText("/data/case-b")).length).toBeGreaterThan(0);
    releaseDetail({ data: fileRow("case-a", "board-a", ["src-a-0", "src-a-1"]) });
    await waitFor(() => expect(screen.getByRole("dialog")).toHaveTextContent("/data/case-b"));
    expect(screen.getByRole("dialog")).not.toHaveTextContent("/data/case-a");
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    get.mockImplementation(async (url: string) => {
      if (url === "/incidents") return { data: queue() };
      if (url === "/incidents/file-activity") {
        return {
          data: {
            items: [
              fileRow("case-a", "board-a", ["src-a-0"]),
              fileRow("case-b", "board-b", ["src-b-0"]),
            ],
            total: 2,
            page: 1,
            page_size: 20,
          },
        };
      }
      if (url === "/incidents/file-activity/case-a") return { data: fileRow("case-a", "board-a", ["src-a-0"]) };
      if (url === "/incidents/file-activity/case-b") return { data: fileRow("case-b", "board-b", ["src-b-0"]) };
      if (url === "/incidents/file-activity/case-a/evidence") {
        return new Promise((_, reject) => { rejectEvidence = reject; });
      }
      if (url === "/incidents/file-activity/case-b/evidence") {
        return {
          data: {
            activity_id: "case-b",
            publication_version: 3,
            device_id: "board-b",
            kind: "sources",
            total: 1,
            page: 1,
            items: ["src-b-0"],
            records: [{ id: "src-b-0", source_record_id: "src-b-0" }],
          },
        };
      }
      return { data: {} };
    });
    fireEvent.click((await screen.findAllByText("查看证据"))[0]);
    expect(await screen.findByRole("dialog")).toHaveTextContent("/data/case-a");
    fireEvent.click(screen.getByText("续查来源"));
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    fireEvent.click((await screen.findAllByText("查看证据"))[1]);
    expect(await screen.findByRole("dialog")).toHaveTextContent("/data/case-b");
    fireEvent.click(screen.getByText("续查来源"));
    expect(await screen.findByText("src-b-0")).toBeInTheDocument();
    rejectEvidence({ status: 403, name: "ApiError" });
    await waitFor(() => expect(screen.getByText("src-b-0")).toBeInTheDocument());
    expect(screen.queryByText("当前账号无权查看该案件证据")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    fireEvent.click((await screen.findAllByText("查看证据"))[0]);
    expect(await screen.findByRole("dialog")).toHaveTextContent("/data/case-a");
    expect(screen.queryByText("src-b-0")).toBeNull();
  });

  it("B 详情未返回时只切到 A 筛选，不能再打开 B 弹窗", async () => {
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    let releaseDetail: (value: unknown) => void = () => {};
    get.mockImplementation(async (url: string, config?: { params?: Record<string, unknown> }) => {
      if (url === "/incidents") return { data: queue() };
      if (url === "/incidents/file-activity") {
        const device = config?.params?.device;
        const items = device === "board-a"
          ? [fileRow("case-a", "board-a", ["src-a-0"])]
          : [fileRow("case-b", "board-b", ["src-b-0"]), fileRow("case-a", "board-a", ["src-a-0"])];
        return { data: { items, total: items.length, page: 1, page_size: 20 } };
      }
      if (url === "/incidents/file-activity/case-b") {
        return new Promise(resolve => { releaseDetail = resolve; });
      }
      if (url === "/incidents/file-activity/case-a") {
        return { data: fileRow("case-a", "board-a", ["src-a-0"]) };
      }
      return { data: {} };
    });
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    fireEvent.click(await screen.findByText("查看文件活动案件"));
    fireEvent.click((await screen.findAllByText("查看证据"))[0]);
    fireEvent.change(screen.getByLabelText("设备"), { target: { value: "board-a" } });
    fireEvent.click(screen.getByRole("button", { name: /筛.*选/ }));
    expect(await screen.findByText("/data/case-a")).toBeInTheDocument();
    releaseDetail({ data: fileRow("case-b", "board-b", ["src-b-0", "src-b-1"]) });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.queryByText("/data/case-b")).toBeNull();
    expect(screen.queryByText("src-b-0")).toBeNull();
  });
});
