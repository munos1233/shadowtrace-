import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import apiClient from "../../src/services/apiClient";

vi.mock("../../src/services/apiClient", () => ({ default: { get: vi.fn(), post: vi.fn() } }));
vi.mock("../../src/components/storyline/ProbeTimelinePanel", () => ({
  default: () => <div>原始详情</div>,
}));
vi.mock("../../src/components/fleet/AuditSourcePanel", () => ({ default: () => null }));

const get = vi.mocked(apiClient.get);

describe("第三批调查闭环", () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it("同一主任务展示两个阶段和只读研判状态", async () => {
    get.mockImplementation(async (url: string) => {
      if (url === "/incidents") {
        return {
          data: {
            queue_order: ["alert-crit-cross"],
            incidents: [],
            pending: [],
            incident_total: 0,
            pending_total: 0,
            cross_domain: [],
            cross_domain_total: 0,
            alert_total: 1,
            alerts: [{
              incident_id: "alert-crit-cross",
              event_id: "crit-cross",
              device_id: "board-a",
              publication_version: 1,
              title: "RANSOMWARE_ACTIVITY (ransomware_combined)",
              detection_severity: "critical",
              assessment_score: null,
              first_seen: "2026-12-24T07:43:50Z",
              last_seen: "2026-12-24T07:43:50Z",
              stage_count: 2,
              stages: [
                { event_id: "high-cross", incident_id: "alert-high-cross", title: "high", severity: "high", rule_id: "ransomware_bulk_rename", publication_version: 1 },
                { event_id: "crit-cross", incident_id: "alert-crit-cross", title: "critical", severity: "critical", rule_id: "ransomware_combined", publication_version: 1 },
              ],
              readonly_review: {
                review_id: "ror-1",
                version: 2,
                status: "adopted",
                status_label: "只读研判已完成",
                reason: "readonly_review:critical_aggregate",
                attempt_count: 1,
                automatic_action_allowed: false,
                expected: 12,
                arrived: 12,
              },
              work: {
                state: "open", owner: null, mine: false, revision: 0, can_work: true,
                due_at: "2026-12-24T08:00:00Z", overdue: false, risk_level: "critical",
                priority_level: "critical", priority_score: 95,
              },
            }],
          },
        } as never;
      }
      return { data: { items: [], total: 0 } } as never;
    });
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    expect(await screen.findByText("主任务 · 2 个阶段")).toBeTruthy();
    expect(screen.getByText(/只读研判已完成/)).toBeTruthy();
    expect(screen.getByText(/代表来源 12\/12/)).toBeTruthy();
    fireEvent.click(screen.getByText("展开阶段"));
    expect(screen.getByText(/ransomware_bulk_rename/)).toBeTruthy();
    fireEvent.click(screen.getByText("RANSOMWARE_ACTIVITY (ransomware_combined)"));
    await waitFor(() => expect(screen.getByText("拆分主任务")).toBeTruthy());
    expect(screen.getByText(/不产生处置/)).toBeTruthy();
  });

  it("只读研判关闭时显示未启用需人工", async () => {
    get.mockImplementation(async (url: string) => {
      if (url === "/incidents") {
        return {
          data: {
            queue_order: ["alert-crit-off"],
            incidents: [],
            pending: [],
            incident_total: 0,
            pending_total: 0,
            cross_domain: [],
            cross_domain_total: 0,
            alert_total: 1,
            alerts: [{
              incident_id: "alert-crit-off",
              event_id: "crit-off",
              device_id: "board-a",
              publication_version: 1,
              title: "关闭研判",
              detection_severity: "critical",
              first_seen: "2026-12-24T07:43:50Z",
              last_seen: "2026-12-24T07:43:50Z",
              stage_count: 1,
              stages: [],
              readonly_review: {
                review_id: "ror-off",
                version: 1,
                status: "manual_required",
                status_label: "未启用，需人工",
                reason: "readonly_disabled",
                attempt_count: 0,
                automatic_action_allowed: false,
              },
              work: {
                state: "open", owner: null, mine: false, revision: 0, can_work: true,
                due_at: "2026-12-24T08:00:00Z", overdue: false, risk_level: "critical",
                priority_level: "critical", priority_score: 95,
              },
            }],
          },
        } as never;
      }
      return { data: { items: [], total: 0 } } as never;
    });
    const { default: IncidentListPage } = await import("../../src/pages/IncidentListPage");
    render(<MemoryRouter><IncidentListPage /></MemoryRouter>);
    expect(await screen.findByText("未启用，需人工")).toBeTruthy();
  });
});
