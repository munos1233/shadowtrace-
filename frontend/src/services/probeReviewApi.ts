import { apiClient } from "./apiClient";

export type Finding = "supports" | "contradicts" | "inconclusive";
export type ReviewMode = "checkpoint" | "analyse";
export interface ReviewSnapshot {
  facts: Array<{
    id: string;
    time: string;
    name: string;
    category: string;
    relation: "same_execution" | "same_process" | "parent_child" | "shared_context" | "anchor";
    dimensions: string[];
    observations?: string[];
    seal: string;
  }>;
  gaps: string[];
  collections: Array<{
    id: string;
    command_id: string;
    status: "pending" | "reported" | "unverified" | "conflict";
    digest_verified?: boolean;
    finding?: Finding;
    reviewer?: string;
  }>;
}

interface Delta {
  added: string[];
  changed: string[];
  removed: string[];
  resolved: string[];
  new_gaps: string[];
  collection_changed: boolean;
}

export interface ReviewState {
  fingerprint: string;
  revision: number;
  can_review: boolean;
  can_request: boolean;
  model: string | null;
  model_state?: string;
  price_status?: string;
  attestable: string[];
  current: ReviewSnapshot;
  delta: Delta;
  gap_labels: Record<string, string>;
  history: Array<{
    revision: number;
    principal: string;
    created_at: string;
    fingerprint: string;
    snapshot: ReviewSnapshot;
    delta: Delta | null;
    assessment: null | {
      conclusion: "insufficient" | "suspicious" | "likely_benign";
      explanation: string;
      alternative: string;
      next_check: string;
      references: number[];
      model: string;
    };
  }>;
}

const url = (eventId: string) => `/events/${encodeURIComponent(eventId)}/evidence-reviews`;

export async function getProbeReview(eventId: string, signal: AbortSignal) {
  return (await apiClient.get<ReviewState>(url(eventId), { signal, skipGlobalErrorToast: true })).data;
}

export async function submitProbeReview(eventId: string, state: ReviewState, mode: ReviewMode,
                                        findings: Record<string, Finding>) {
  return (await apiClient.post<{ revision: number; reused: boolean }>(
    url(eventId), { revision: state.revision, fingerprint: state.fingerprint, mode, findings },
    { timeout: 120_000, skipGlobalErrorToast: true },
  )).data;
}
