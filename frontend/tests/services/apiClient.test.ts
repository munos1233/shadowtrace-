/** apiClient + eventApi integration tests (ISSUE-067). */

import { describe, it, expect, vi, beforeEach } from "vitest";
import {
  ApiError,
  setApiErrorToastHandler,
  showApiErrorToast,
} from "../../src/services/apiClient";
import * as eventApi from "../../src/services/eventApi";

const mockGet = vi.fn();
const mockPost = vi.fn();
const mockPut = vi.fn();

vi.mock("../../src/services/apiClient", async () => {
  const actual = await vi.importActual<
    typeof import("../../src/services/apiClient")
  >("../../src/services/apiClient");
  return {
    ...actual,
    default: {
      get: (...args: unknown[]) => mockGet(...args),
      post: (...args: unknown[]) => mockPost(...args),
      put: (...args: unknown[]) => mockPut(...args),
    },
    apiClient: {
      get: (...args: unknown[]) => mockGet(...args),
      post: (...args: unknown[]) => mockPost(...args),
      put: (...args: unknown[]) => mockPut(...args),
    },
  };
});

describe("ApiError", () => {
  it("carries error_code and message from payload", () => {
    const err = new ApiError({
      error_code: "not_found",
      error_message: "Event not found",
    });
    expect(err.error_code).toBe("not_found");
    expect(err.message).toBe("Event not found");
    expect(err.name).toBe("ApiError");
  });
});

describe("apiClient toast handler", () => {
  it("uses injectable handler for error messages", () => {
    const toast = vi.fn();
    setApiErrorToastHandler(toast);
    showApiErrorToast("test error");
    expect(toast).toHaveBeenCalledWith("test error");
  });
});

describe("eventApi", () => {
  beforeEach(() => {
    mockGet.mockReset();
    mockPost.mockReset();
    mockPut.mockReset();
    mockGet.mockResolvedValue({ data: {} });
    mockPost.mockResolvedValue({ data: {} });
    mockPut.mockResolvedValue({ data: {} });
  });

  it("listEvents calls GET /events", async () => {
    await eventApi.listEvents({ page: 1 });
    expect(mockGet).toHaveBeenCalledWith("/events", { params: { page: 1 } });
  });

  it("getEvent calls GET /events/:id", async () => {
    await eventApi.getEvent("evt-1");
    expect(mockGet).toHaveBeenCalledWith("/events/evt-1");
  });

  it("getSourceRecord calls GET /source-records/:id", async () => {
    await eventApi.getSourceRecord("sr-1");
    expect(mockGet).toHaveBeenCalledWith("/source-records/sr-1");
  });

  it("getExecutionJob calls GET /execution-jobs/:id without global error toast", async () => {
    await eventApi.getExecutionJob("job-1");
    expect(mockGet).toHaveBeenCalledWith("/execution-jobs/job-1", {
      skipGlobalErrorToast: true,
    });
  });

  it("getReport skips global error toast", async () => {
    await eventApi.getReport("evt-1");
    expect(mockGet).toHaveBeenCalledWith("/events/evt-1/report", {
      skipGlobalErrorToast: true,
    });
  });

  it("generateReport uses a long timeout for LLM generation", async () => {
    await eventApi.generateReport("evt-1", { force: true });
    expect(mockPost).toHaveBeenCalledWith("/events/evt-1/report", undefined, {
      params: { force: true },
      skipGlobalErrorToast: true,
      timeout: eventApi.REPORT_REQUEST_TIMEOUT_MS,
    });
  });

  it("getTask calls GET /tasks/:id without global error toast", async () => {
    await eventApi.getTask("task-1");
    expect(mockGet).toHaveBeenCalledWith("/tasks/task-1", {
      skipGlobalErrorToast: true,
    });
  });

  it("resolveUnknownAction calls POST /actions/:id/resolve-unknown", async () => {
    const body = {
      resolution: "manual_confirmed" as const,
      comment: "verified manually",
    };
    await eventApi.resolveUnknownAction("act-1", body);
    expect(mockPost).toHaveBeenCalledWith(
      "/actions/act-1/resolve-unknown",
      body,
    );
  });

  it("approveAction calls POST /actions/:id/approve", async () => {
    const body = { decision_id: "dec-1", comment: "LGTM" };
    await eventApi.approveAction("act-1", body);
    expect(mockPost).toHaveBeenCalledWith("/actions/act-1/approve", body, {
      skipGlobalErrorToast: true,
    });
  });

  it("rejectAction calls POST /actions/:id/reject", async () => {
    const body = { decision_id: "dec-2", comment: "not safe" };
    await eventApi.rejectAction("act-1", body);
    expect(mockPost).toHaveBeenCalledWith("/actions/act-1/reject", body, {
      skipGlobalErrorToast: true,
    });
  });

  it("binds the per-event policy and evidence versions to the investigation request", async () => {
    await eventApi.getInvestigationCapability("evt-1");
    expect(mockGet).toHaveBeenCalledWith("/events/evt-1/investigation-capability", {
      skipGlobalErrorToast: true,
    });
    await eventApi.triggerInvestigation("evt-1", { evidenceVersion: 7, policyVersion: "scope-v1" });
    expect(mockPost).toHaveBeenCalledWith(
      "/events/evt-1/investigate",
      { include_response_execution: false, generate_report: true, evidence_version: 7, policy_version: "scope-v1" },
      { skipGlobalErrorToast: true },
    );
  });

  it("triggerInvestigation skips global error toast for page-local handling", async () => {
    await eventApi.triggerInvestigation("evt-1", { includeResponseExecution: true });
    expect(mockPost).toHaveBeenCalledWith(
      "/events/evt-1/investigate",
      { include_response_execution: true, generate_report: true },
      { skipGlobalErrorToast: true },
    );
  });
});

describe("chatApi", () => {
  beforeEach(() => {
    mockPost.mockReset();
    mockPost.mockResolvedValue({ data: { answer: "ok", references: [] } });
  });

  it("askEventQuestion waits beyond the 30s Axios default for glm Q&A", async () => {
    const { askEventQuestion, EVENT_CHAT_TIMEOUT_MS } = await import(
      "../../src/services/chatApi"
    );
    await askEventQuestion("evt-1", { question: "为什么高危", history: [] });
    expect(EVENT_CHAT_TIMEOUT_MS).toBe(180_000);
    expect(mockPost).toHaveBeenCalledWith(
      "/events/evt-1/chat",
      { question: "为什么高危", history: [] },
      { timeout: 180_000, skipGlobalErrorToast: true },
    );
  });
});
