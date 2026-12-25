import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { App as AntApp } from "antd";
import apiClient from "../../src/services/apiClient";
import RealtimeStatus from "../../src/components/RealtimeStatus";

const mockMode = {
  current: { connected: true, mode: "polling" as "connecting" | "realtime" | "polling" | "disconnected", scope: "none" as const, reason: "not authorized for global broadcasts" },
};
const mockRetry = vi.fn();

vi.mock("../../src/services/apiClient", async () => {
  const actual = await vi.importActual<typeof import("../../src/services/apiClient")>("../../src/services/apiClient");
  return { ...actual, default: { get: vi.fn(), post: vi.fn() } };
});
vi.mock("../../src/services/socketClient", () => ({
  socketClient: {
    connect: vi.fn(),
    ensureGlobalRoom: vi.fn(),
    disconnect: vi.fn(),
    subscribe: vi.fn(),
    retry: () => mockRetry(),
    onEvent: () => () => {},
    onStatus: (h: (c: boolean) => void) => {
      h(mockMode.current.connected);
      return () => {};
    },
    onMode: (h: (s: typeof mockMode.current) => void) => {
      h(mockMode.current);
      return () => {};
    },
    get state() {
      return mockMode.current;
    },
    get isConnected() {
      return mockMode.current.connected;
    },
    endpoint: "http://127.0.0.1:5182",
  },
}));

const get = vi.mocked(apiClient.get);

describe("201daf7 复审前端收口", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    mockMode.current = {
      connected: true,
      mode: "polling",
      scope: "none",
      reason: "not authorized for global broadcasts",
    };
  });

  it("原始来源 503 时保留持久错误与重试按钮，不得误显示为空列表", async () => {
    const { default: EventListPage } = await import("../../src/pages/EventListPage");
    get.mockRejectedValueOnce(new Error("Service Unavailable"));
    render(
      <AntApp>
        <MemoryRouter initialEntries={["/events?view=all"]}>
          <Routes>
            <Route path="/events" element={<EventListPage />} />
          </Routes>
        </MemoryRouter>
      </AntApp>,
    );
    expect(await screen.findByTestId("raw-sources-error")).toBeInTheDocument();
    expect(screen.getByText("原始来源加载失败")).toBeInTheDocument();
    expect(screen.queryByText("当前筛选范围内没有来源记录")).toBeNull();

    get.mockResolvedValueOnce({
      data: {
        total: 1,
        page: 1,
        page_size: 20,
        items: [
          {
            source_record_id: "src-r1",
            source_object_id: "obj-r1",
            device_id: "board-a",
            source_product: "ohos_probe",
            event_name: "PROC_FORK",
            event_type: "A1_PROCESS",
            severity: "low",
            seen_at: "2026-12-25T02:00:00Z",
            occurrence_count: 1,
          },
        ],
      },
    });
    fireEvent.click(screen.getByRole("button", { name: /重\s*试/ }));
    await waitFor(() => expect(screen.getByText("PROC_FORK")).toBeInTheDocument());
    expect(screen.queryByTestId("raw-sources-error")).toBeNull();
  });

  it("RealtimeStatus 准确展示轮询降级与重试入口", () => {
    render(<RealtimeStatus />);
    expect(screen.getByTestId("realtime-status")).toHaveTextContent("已降级为轮询更新");
    fireEvent.click(screen.getByRole("button", { name: /重\s*试/ }));
    expect(mockRetry).toHaveBeenCalledTimes(1);
  });
});
