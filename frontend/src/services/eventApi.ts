/** Event API — all /api/v1/events endpoints (ISSUE-067). */

import apiClient from "./apiClient";
import type {
  AttackStoryline,
  EventCloseRequest,
  EventCloseResponse,
  EventDetailResponse,
  EventEvidenceResponse,
  EventListParams,
  EventListResponse,
  EventType,
  GraphOutput,
  ConnectorsResponse,
  DispositionListResponse,
  ExecutionJobResponse,
  InvestigateResponse,
  SearchParams,
  SearchResponse,
  SourceRecordResponse,
  TaskResponse,
  WritebackResponse,
} from "../types/event";
import type {
  ActionListResponse,
  ActionOperationResponse,
  ResolveUnknownRequest,
  ResolveWritebackRequest,
} from "../types/action";
import type { InvestigationReport } from "../types/report";
import type { AgentTrace, AuditLog } from "../types/trace";

// ------------------------------------------------------------------ //
// Events
// ------------------------------------------------------------------ //

export function listEvents(params?: EventListParams, signal?: AbortSignal) {
  return apiClient.get<EventListResponse>("/events", { params, ...(signal && { signal }) });
}

export function getEvent(eventId: string) {
  return apiClient.get<EventDetailResponse>(`/events/${eventId}`);
}

export interface ClassificationUpdateRequest {
  event_type: EventType;
  reason: string;
  reinvestigate?: boolean;
}

export interface ClassificationUpdateResponse {
  event_id: string;
  event_type: EventType;
  classification_source: "human";
  previous_event_type?: EventType | null;
  reinvestigate_requested: boolean;
  reinvestigate_started: boolean;
  investigation: InvestigateResponse | null;
  side_effects: string[];
}

export function patchEventClassification(
  eventId: string,
  body: ClassificationUpdateRequest,
) {
  return apiClient.patch<ClassificationUpdateResponse>(
    `/events/${encodeURIComponent(eventId)}/classification`,
    body,
    { skipGlobalErrorToast: true },
  );
}

export function getTimeline(eventId: string) {
  return apiClient.get<AttackStoryline>(`/events/${eventId}/timeline`, {
    skipGlobalErrorToast: true,
  });
}

export function getGraph(eventId: string) {
  return apiClient.get<GraphOutput>(`/events/${eventId}/graph`, {
    skipGlobalErrorToast: true,
  });
}

export function getEventEvidence(eventId: string) {
  return apiClient.get<EventEvidenceResponse>(`/events/${eventId}/evidence`);
}

export function triggerInvestigation(
  eventId: string,
  options?: {
    includeResponseExecution?: boolean;
    generateReport?: boolean;
    evidenceVersion?: number;
    policyVersion?: string;
  },
) {
  return apiClient.post<InvestigateResponse>(
    `/events/${encodeURIComponent(eventId)}/investigate`,
    {
      include_response_execution: options?.includeResponseExecution ?? false,
      generate_report: options?.generateReport ?? true,
      ...(options?.evidenceVersion ? { evidence_version: options.evidenceVersion } : {}),
      ...(options?.policyVersion ? { policy_version: options.policyVersion } : {}),
    },
    { skipGlobalErrorToast: true },
  );
}

export interface ResponseOperation {
  operation_code: string;
  target_type: string;
  display_name: string;
  action_level: string;
}

export interface InvestigationCapability {
  event_id: string;
  connector_id?: string | null;
  configured?: boolean;
  online?: boolean;
  simulated?: boolean;
  response_operations?: ResponseOperation[];
  can_analyze: boolean;
  can_review_evidence: boolean;
  can_propose_response: boolean;
  evidence_mode?: "existing_only" | "partial" | "active" | "simulated";
  available_queries?: string[];
  required_queries?: string[];
  missing_queries?: string[];
  analysis_mode: string;
  model_state: string;
  task_mode: "background" | "celery";
  active_task: TaskResponse | null;
  orchestration_mode?: string;
  approval_policy_version?: string;
  auto_response_enabled?: boolean;
  disabled_reasons: string[];
  evidence_version: number;
  policy_version: string;
}

export function getInvestigationCapability(eventId: string) {
  return apiClient.get<InvestigationCapability>(
    `/events/${encodeURIComponent(eventId)}/investigation-capability`,
    { skipGlobalErrorToast: true },
  );
}

export function getInvestigationIntent(intentId: string) {
  return apiClient.get<TaskResponse>(`/investigation-intents/${encodeURIComponent(intentId)}`, {
    skipGlobalErrorToast: true,
  });
}

export function getTask(taskId: string) {
  return apiClient.get<TaskResponse>(`/tasks/${encodeURIComponent(taskId)}`, {
    skipGlobalErrorToast: true,
  });
}

export function getHealth() {
  return apiClient.get<{ status: string }>("/health");
}

export function closeEvent(eventId: string, body: EventCloseRequest) {
  return apiClient.post<EventCloseResponse>(`/events/${eventId}/close`, body, {
    // Callers (EventTodoBar) surface close-gate errors locally.
    skipGlobalErrorToast: true,
  });
}

// ------------------------------------------------------------------ //
// Report & traces
// ------------------------------------------------------------------ //

export function getReport(eventId: string) {
  return apiClient.get<{ report: InvestigationReport }>(`/events/${eventId}/report`, {
    skipGlobalErrorToast: true,
  });
}

/** POST /events/{id}/report — on-demand generation with ISSUE-212 quality gate.
 * 422 report_quality_incomplete → force=true archives a degraded report;
 * 409 report_quality_conflict → confirm_downgrade=true overwrites a complete one. */
export const REPORT_REQUEST_TIMEOUT_MS = 300_000;

export function generateReport(
  eventId: string,
  params?: { force?: boolean; confirm_downgrade?: boolean },
) {
  return apiClient.post<{ report: InvestigationReport }>(
    `/events/${eventId}/report`,
    undefined,
    {
      params,
      // Quality-gate errors are handled locally by the report tab.
      skipGlobalErrorToast: true,
      timeout: REPORT_REQUEST_TIMEOUT_MS,
    },
  );
}

export function getTraces(eventId: string) {
  return apiClient.get<{ total: number; page: number; page_size: number; items: AgentTrace[] }>(
    `/events/${eventId}/traces`,
    { params: { page: 1, page_size: 100 } },
  );
}

export function getAuditLogs(eventId: string) {
  return apiClient.get<{ total: number; page: number; page_size: number; items: AuditLog[] }>(
    `/events/${eventId}/audit-logs`,
  );
}

// ------------------------------------------------------------------ //
// Actions
// ------------------------------------------------------------------ //

export function listActions(
  eventId: string,
  params?: { page?: number; page_size?: number; status?: string },
) {
  return apiClient.get<ActionListResponse>(`/events/${eventId}/actions`, {
    params,
  });
}

export function approveAction(
  actionId: string,
  body?: { comment?: string; decision_id?: string; approval_id?: string },
) {
  return apiClient.post<ActionOperationResponse>(
    `/actions/${actionId}/approve`,
    body ?? {},
    // Callers surface decision errors (incl. 403 role hints) — avoid double toast.
    { skipGlobalErrorToast: true },
  );
}

export function rejectAction(
  actionId: string,
  body: { comment?: string; decision_id?: string; approval_id?: string },
) {
  return apiClient.post<ActionOperationResponse>(
    `/actions/${actionId}/reject`,
    body,
    { skipGlobalErrorToast: true },
  );
}

// ------------------------------------------------------------------ //
// Source records & connectors
// ------------------------------------------------------------------ //

export function getSourceRecord(sourceRecordId: string) {
  return apiClient.get<SourceRecordResponse>(
    `/source-records/${sourceRecordId}`,
  );
}

export function listConnectors() {
  return apiClient.get<ConnectorsResponse>("/connectors");
}

// ------------------------------------------------------------------ //
// Execution jobs
// ------------------------------------------------------------------ //

export function getExecutionJob(jobId: string) {
  return apiClient.get<ExecutionJobResponse>(`/execution-jobs/${jobId}`, {
    skipGlobalErrorToast: true,
  });
}

// ------------------------------------------------------------------ //
// Dispositions
// ------------------------------------------------------------------ //

export function listDispositions(eventId: string) {
  return apiClient.get<DispositionListResponse>(`/events/${eventId}/dispositions`);
}

export function getDisposition(dispositionId: string) {
  return apiClient.get<unknown>(`/dispositions/${dispositionId}`);
}

export function selectDispositionSource(
  eventId: string,
  sourceLocator: Record<string, unknown>,
) {
  return apiClient.put(`/events/${eventId}/disposition-source`, sourceLocator);
}

// ------------------------------------------------------------------ //
// Writebacks
// ------------------------------------------------------------------ //

export function getWriteback(writebackId: string) {
  return apiClient.get<WritebackResponse>(`/writebacks/${writebackId}`);
}

export function retryWriteback(writebackId: string) {
  return apiClient.post(`/writebacks/${writebackId}/retry`);
}

// ------------------------------------------------------------------ //
// Admin-only resolve actions
// ------------------------------------------------------------------ //

export function resolveUnknownAction(
  actionId: string,
  body: ResolveUnknownRequest,
) {
  return apiClient.post(`/actions/${actionId}/resolve-unknown`, body);
}

export function resolveWriteback(
  writebackId: string,
  body: ResolveWritebackRequest,
) {
  return apiClient.post(`/writebacks/${writebackId}/resolve`, body);
}

// ------------------------------------------------------------------ //
// Search (ISSUE-084)
// ------------------------------------------------------------------ //

export function search(params: SearchParams) {
  return apiClient.get<SearchResponse>("/search", { params });
}

export interface ActionDraftPreview {
  device_id: string;
  requester: string;
  preview_hash: string;
  parameters: Record<string, unknown>;
  operation_code: string;
  target_type: string;
  target: string;
  target_evidence: "entity_match" | "manual_unlinked";
  investigation_version: number;
  impact_users: number[];
  validity_seconds: number;
  current_readback: Record<string, unknown>;
  expected_outcome: string;
  reversibility: string;
  recovery_plan: string;
}

export function createActionDraft(
  eventId: string,
  body: {
    request_id: string;
    preview_only: boolean;
    preview_hash?: string;
    device_id: string;
    operation_code: string;
    target_type: string;
    target: string;
    parameters: Record<string, unknown>;
    reason?: string;
  },
) {
  return apiClient.post<{ action_id: string; preview: ActionDraftPreview; idempotent: boolean }>(
    `/events/${encodeURIComponent(eventId)}/action-drafts`,
    body,
  );
}
