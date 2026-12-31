import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import EffectReviewQueue from "../../src/components/approval/EffectReviewQueue";
import { ActionOutcome } from "../../src/components/event/ActionOutcome";
import { unknownActions } from "../../src/utils/eventTodos";
import type { Action } from "../../src/types/action";

const request = vi.hoisted(() => vi.fn());
vi.mock("../../src/services/apiClient", () => ({default: {get: request}}));

const accepted = "2026-12-01T09:00:00Z";
const review = "2026-12-01T09:15:00Z";
const action: Action = {
  action_id: "act1", event_id: "event-25", execution_job_id: "job1",
  action_level: "l4", action_category: "response", action_name: "disable",
  tool_name: "disable_account", execution_phase: "immediate", target_type: "account",
  target: "alice", parameters: {}, status: "unknown", updated_at: review,
  entity_accepted_at: accepted, effect_review_since: review, effect_verification_status: "unverifiable",
  writeback_status: "accepted",
};

afterEach(() => {
  cleanup();
  request.mockReset();
});

describe("独立实体读回", () => {
  it("keeps admission, unresolved outcome and eventual effect distinct", () => {
    const page = render(<ActionOutcome action={action}/>);
    expect(screen.getByText(/已受理/)).toBeVisible();
    expect(screen.getByText("unknown")).toBeVisible();
    expect(screen.getByText("效果未核实")).toBeVisible();
    expect(screen.getByText(/待复核/)).toBeVisible();
    expect(unknownActions([action])).toEqual([]);
    expect(unknownActions([{...action, effect_review_since: null}])).toHaveLength(1);
    page.rerender(<ActionOutcome action={{
      ...action, status: "success", effect_review_since: null, effect_verification_status: "verified"
    }}/>);
    expect(screen.getByText("效果已验证")).toBeVisible();
    expect(screen.getByText("success")).toBeVisible();
    expect(screen.queryByText(/待复核/)).not.toBeInTheDocument();
    expect(screen.queryByText(/写回已确认/)).not.toBeInTheDocument();
  });

  it("loads only when opened, scopes to the event and retires a reviewed job on refresh", async () => {
    const user = userEvent.setup();
    request.mockResolvedValueOnce({data:{total: 1, items:[{
      ...action, job_id: "job1", accepted_at: accepted, review_since: review
    }]}}).mockResolvedValueOnce({data:{total:0,items:[]}});
    render(<MemoryRouter><EffectReviewQueue eventId="event-25" /></MemoryRouter>);
    expect(request).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", {name:"超期效果复核"}));
    expect(await screen.findByText(/来源写回 尚未确认/)).toBeInTheDocument();
    expect(request).toHaveBeenCalledWith("/actions/effect-review", expect.objectContaining({
      params: {event_id:"event-25",page:1,page_size:20}
    }));
    expect(screen.getByRole("link")).toHaveAttribute("href","/events/event-25#actions");
    expect(screen.queryByRole("button",{name:/重发|裁决/})).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", {name:"刷新复核列表"}));
    expect(await screen.findByText("暂无待复核的超期读回")).toBeInTheDocument();
    expect(screen.queryByText(/job1/)).not.toBeInTheDocument();
  });
});
