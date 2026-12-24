import { cleanup, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import MainLayout from "../../src/layouts/MainLayout";

vi.mock("../../src/components/search/GlobalSearchBox", () => ({ default: () => null }));
vi.mock("../../src/components/RealtimeStatus", () => ({ default: () => null }));
vi.mock("../../src/services/accessApi", () => ({
  getAccess: async () => ({
    data: {
      pages: {
        events: true, incidents: true, approvals: true, fleet: true, commands: true,
        tools_audit: true, knowledge: true, governance: true, dashboard: true, ops: false,
      },
    },
  }),
}));
vi.mock("../../src/stores/approvalStore", () => {
  const state = { unreadCount: 0, clearUnread: vi.fn(), initGlobalListener: vi.fn(), stopPolling: vi.fn() };
  return { useApprovalStore: (selector: (s: typeof state) => unknown) => selector(state) };
});

describe("MainLayout menu", () => {
  afterEach(cleanup);

  it.each([
    ["/fleet", "设备 Fleet"],
    ["/commands?device=board", "命令回执"],
    ["/events/event-1", "事件看板"],
  ])("selects the menu for %s", async (path, label) => {
    render(
      <MemoryRouter initialEntries={[path]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <MainLayout />
      </MemoryRouter>,
    );
    const items = await screen.findAllByRole("menuitem");
    const selected = items.filter((item) => item.classList.contains("ant-menu-item-selected"));
    expect(selected).toHaveLength(1);
    expect(selected[0]).toHaveTextContent(label);
  });
});
