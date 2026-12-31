import { renderHook } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { message } from "antd";
import type { Action } from "../../src/types/action";
import { useApprovalFeedback } from "../../src/hooks/useApprovalFeedback";

afterEach(() => { vi.restoreAllMocks(); });

it("discards late approvals across rounds, route changes and page unmounts", () => {
  const open = vi.fn();
  const destroy = vi.fn();
  vi.spyOn(message, "useMessage").mockReturnValue(
    [{ open, destroy }, null] as unknown as ReturnType<typeof message.useMessage>,
  );
  const { result, rerender, unmount } = renderHook(({ scope, round }) => useApprovalFeedback(
    scope, [{ action_id: "act-1", approval_id: round, status: "waiting_approval" } as Action],
  ), { initialProps: { scope: "evt-1", round: "r1" } });
  const old = result.current.bind("act-1", "r1");
  rerender({ scope: "evt-1", round: "r2" });
  expect(destroy).toHaveBeenCalledWith("act-1");
  old.success("late");
  expect(open).not.toHaveBeenCalled();

  const current = result.current.bind("act-1", "r2");
  old.release();
  current.warning("unknown");
  expect(open).toHaveBeenCalledWith(expect.objectContaining({ type: "warning", content: "unknown" }));
  rerender({ scope: "evt-2", round: "r2" });
  current.success("previous event");
  const pending = result.current.bind("act-1", "r2");
  unmount();
  pending.success("after unmount");
  expect(open).toHaveBeenCalledTimes(1);
});
