import apiClient from "./apiClient";
import type { Action } from "../types/action";

export interface PendingApproval extends Action {
  plan_revision: number;
  deadline: string | null;
  revision_decided: number;
  revision_total: number;
}

export interface PendingApprovalPage {
  items: PendingApproval[];
  total: number;
  page: number;
  page_size: number;
}

export const APPROVAL_PAGE_SIZE = 20;

export async function listPendingApprovals(page: number, eventId: string | null) {
  const { data } = await apiClient.get<PendingApprovalPage>("/approvals/pending", {
    params: { page, page_size: APPROVAL_PAGE_SIZE, ...(eventId && { event_id: eventId }) },
    skipGlobalErrorToast: true,
  });
  return data;
}
