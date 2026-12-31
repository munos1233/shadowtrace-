import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { renderHook, act, waitFor } from "@testing-library/react";

const mockGetTask = vi.fn();
const mockIntent = vi.fn();
function taskReply(task_id:string, state:string, revision=1) {
  return {data:{event_id:"evt-1",task_id, state, task_mode:"celery",intent_id:"iin-test",
    revision,intent_status:state==="SUCCESS"?"terminal":state==="RETRY"?"retry":"started",event_status:"new"}};
}
const mockCapability = vi.fn();

vi.mock("../../src/services/eventApi", () => ({
  getInvestigationCapability: (...args: unknown[]) => mockCapability(...args),
  getInvestigationIntent: (...args:unknown[]) => mockIntent(...args),
  getTask: (...args: unknown[]) => mockGetTask(...args),
}));

import { useInvestigationTasks } from "../../src/hooks/useCeleryInvestigationTasks";

describe("useInvestigationTasks", () => {
  beforeEach(() => {
    mockCapability.mockReset();
    mockGetTask.mockReset();
    mockIntent.mockReset();
    sessionStorage.clear();
    vi.useFakeTimers({ shouldAdvanceTime: true });
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("polls getTask every 3s until terminal state", async () => {
    mockGetTask.mockResolvedValueOnce(taskReply("t1", "STARTED"));
    mockIntent.mockResolvedValue(taskReply("t1", "SUCCESS"));

    const { result } = renderHook(() => useInvestigationTasks(true));

    act(() => {
      result.current.registerTrack({
        event_id: "evt-1",
        task_id: "t1",
        intent_id: null,
      });
    });

    await waitFor(() => expect(mockGetTask).toHaveBeenCalled());
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    await waitFor(() =>
      expect(result.current.tracksByEventId.get("evt-1")?.state).toBe("SUCCESS"),
    );

    expect(mockIntent).toHaveBeenCalledWith("iin-test");
    const callsAtTerminal = mockGetTask.mock.calls.length + mockIntent.mock.calls.length;
    await act(async () => {
      await vi.advanceTimersByTimeAsync(6_000);
    });
    expect(mockGetTask.mock.calls.length + mockIntent.mock.calls.length).toBe(callsAtTerminal);
  });

  it("marks poll_interrupted after repeated getTask failures but keeps polling", async () => {
    mockGetTask.mockRejectedValue(new Error("503"));

    const { result } = renderHook(() => useInvestigationTasks(true));

    act(() => {
      result.current.registerTrack({
        event_id: "evt-1",
        task_id: "t1",
      });
    });

    await waitFor(() => expect(mockGetTask.mock.calls.length).toBeGreaterThanOrEqual(1));

    for (let i = 0; i < 5; i += 1) {
      await act(async () => {
        await vi.advanceTimersByTimeAsync(3_000);
      });
    }

    await waitFor(() =>
      expect(result.current.tracksByEventId.get("evt-1")?.poll_interrupted).toBe(true),
    );
    expect(result.current.tracksByEventId.get("evt-1")?.state).toBe("PENDING");

    mockGetTask.mockResolvedValue(taskReply("t1","SUCCESS"));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });
    await waitFor(() =>
      expect(result.current.tracksByEventId.get("evt-1")?.state).toBe("SUCCESS"),
    );
    expect(result.current.tracksByEventId.get("evt-1")?.poll_interrupted).toBe(false);
  });

  it("does not regress terminal state on stale poll response", async () => {
    let resolveSlow: (value: { data: { task_id: string; state: string } }) => void;
    const slowPromise = new Promise<{ data: { task_id: string; state: string } }>(
      (resolve) => {
        resolveSlow = resolve;
      },
    );

    mockGetTask
      .mockResolvedValueOnce(taskReply("t1","SUCCESS"))
      .mockReturnValueOnce(slowPromise);

    const { result } = renderHook(() => useInvestigationTasks(true));

    act(() => {
      result.current.registerTrack({
        event_id: "evt-1",
        task_id: "t1",
        state: "STARTED",
      });
    });

    await waitFor(() =>
      expect(result.current.tracksByEventId.get("evt-1")?.state).toBe("SUCCESS"),
    );

    await act(async () => {
      await vi.advanceTimersByTimeAsync(3_000);
    });

    resolveSlow!(taskReply("t1","STARTED"));
    await act(async () => {
      await vi.advanceTimersByTimeAsync(0);
    });

    expect(result.current.tracksByEventId.get("evt-1")?.state).toBe("SUCCESS");
  });

  it("resumes nonterminal tasks only after rechecking the current event mode", async () => {
    sessionStorage.setItem("soc.investigation.tracks", JSON.stringify([
      {event_id: "evt-1", task_id: "active", state: "STARTED"},
      {event_id: "evt-2", task_id: "old", state: "STARTED"},
      {event_id: "evt-3", task_id: "finished", state: "SUCCESS"},
    ]));
    mockCapability.mockImplementation(async (event_id: string) => ({
      data: { event_id, can_review_evidence: true, task_mode: event_id === "evt-1" ? "celery" : "background" },
    }));
    mockGetTask.mockResolvedValue(taskReply("active","SUCCESS"));
    const {result} = renderHook(() => useInvestigationTasks(true));
    expect(result.current.tracksByEventId.size).toEqual(0);
    await waitFor(() => expect(result.current.tracksByEventId.get("evt-1")?.state).toBe("SUCCESS"));
    expect(result.current.tracksByEventId.size).toEqual(1);
    expect(mockGetTask.mock.calls).toEqual([["active"]]);
  });

  it("does not replace a newer task with an older task's late response", async () => {
    let resolvePoll!: (result: unknown) => void;
    mockGetTask.mockReturnValueOnce(new Promise(resolve => { resolvePoll = resolve; }));
    const {result} = renderHook(() => useInvestigationTasks(true));
    act(() => { result.current.registerTrack({event_id: "evt-1", task_id: "old"}); });
    await waitFor(() => expect(mockGetTask).toHaveBeenCalledWith("old"));
    act(() => { result.current.registerTrack({event_id: "evt-1", task_id: "new"}); });
    await act(async () => {
      resolvePoll({data: {event_id: "evt-1", task_id: "old", state: "FAILURE"}});
      await vi.advanceTimersByTimeAsync(0);
    });
    expect(result.current.tracksByEventId.get("evt-1")).toMatchObject({task_id: "new", state: "PENDING"});
  });

  it("changes task ids only for a newer revision of the same intent", async () => {
    mockIntent.mockResolvedValueOnce(taskReply("seq-1", "RETRY"))
      .mockResolvedValueOnce(taskReply("seq-2", "STARTED", 2))
      .mockResolvedValueOnce(taskReply("seq-1", "SUCCESS"))
      .mockResolvedValueOnce(taskReply("seq-2", "SUCCESS", 2));
    const { result } = renderHook(() => useInvestigationTasks(true));
    act(() => result.current.registerTrack({event_id: "evt-1", task_id:"seq-1", intent_id:"iin-test"}));
    await waitFor(() => expect(result.current.tracksByEventId.get("evt-1")?.state).toBe("RETRY"));
    for (const state of ["STARTED","STARTED","SUCCESS"]) {
      await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
      expect(result.current.tracksByEventId.get("evt-1")).toMatchObject({task_id:"seq-2",revision:2,state});
    }
    expect(mockGetTask).not.toHaveBeenCalled();
    expect(sessionStorage.getItem("soc.investigation.tracks")).toBe("[]");
  });

  it("drops revoked or mismatched tracks without accepting the wrong success", async () => {
    const { ApiError } = await import("../../src/services/apiClient");
    const { result } = renderHook(() => useInvestigationTasks(true));
    mockIntent.mockRejectedValueOnce(new ApiError({ error_code:"forbidden", error_message:"denied" },403))
      .mockResolvedValueOnce(taskReply("seq-1","SUCCESS"))
      .mockResolvedValueOnce({data: {...taskReply("seq-1","SUCCESS").data, event_id: "wrong"}});
    for (const id of ["iin-test","another","iin-test"]) {
      await act(async () => {result.current.registerTrack({event_id:"evt-1",task_id:"seq-1",intent_id:id});});
      expect(result.current.tracksByEventId.size).toBe(0);
      expect(sessionStorage.getItem("soc.investigation.tracks")).toBe("[]");
    }
  });

  it("one slow read cannot block a different event or force a stale terminal refresh", async () => {
    const refresh = vi.fn();
    mockIntent.mockReturnValueOnce(new Promise(() => {})).mockResolvedValue(taskReply("seq-1","SUCCESS"));
    const { result } = renderHook(() => useInvestigationTasks(true, refresh));
    await act(async () => {
      result.current.registerTrack({event_id:"slow",task_id:"slow-task",intent_id:"slow-intent"});
      result.current.registerTrack({event_id:"evt-1",task_id:"seq-1",intent_id:"iin-test"});
    });
    expect(result.current.tracksByEventId.get("evt-1")?.state).toBe("SUCCESS");
    await act(async () => { await vi.advanceTimersByTimeAsync(3000); });
    expect(refresh).toHaveBeenCalledTimes(1);
  });
});
