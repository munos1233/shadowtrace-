import apiClient from "./apiClient";
import type { EventListParams, EventStatus, EventType, Severity } from "../types/event";

export type GroupCategory = "alerts" | "telemetry";
export type BoardParams = Pick<
  EventListParams, "page" | "page_size" | "status" | "severity" | "event_type" | "start_time"
>;
export type RawSourceParams = BoardParams & {
  cursor?: string;
  snapshot_at?: string;
  include_total?: boolean;
};

interface Page<T> {
  total: number;
  page: number;
  page_size: number;
  items: T[];
}

export interface RawSourcePage {
  total: number | null;
  page: number;
  page_size: number;
  has_more?: boolean;
  next_cursor?: string | null;
  snapshot_at?: string | null;
  items: RawSourceRecord[];
}

export interface BoardTotalResponse {
  total: number;
  snapshot_at?: string | null;
}

export interface AlertGroup {
  group_id: string;
  tenant_id: string;
  device_id: string;
  source_product: string;
  event_type: EventType;
  event_name: string;
  rule_id: string | null;
  subject: string | null;
  severity: Severity;
  event_count: number;
  boot_count?: number;
  process_instance_count?: number;
  open_count?: number;
  representative_event_id?: string | null;
  occurrence_count: number;
  first_seen: string;
  last_seen: string;
}

export interface AlertGroupPage extends Page<AlertGroup> {
  category: GroupCategory;
  bucket_seconds: number;
}

export interface GroupMember {
  parameter_key?: string | null;
  parameter_sequence?: number | null;
  parameter_batch?: number | null;
  parameter_transition?: string | null;
  parameter_risk?: string | null;
  command_role?: "parent" | "child" | "single" | null;
  command_generation?: string | null;
  explicit_option?: boolean | null;
  event_id: string;
  title: string;
  status?: EventStatus | null;
  severity: Severity;
  seen_at: string;
  occurrence_count: number;
}

export interface RawSourceRecord {
  source_record_id: string;
  source_object_id: string;
  device_id: string;
  source_product: string;
  event_name: string;
  event_type: string;
  severity: string;
  seen_at: string;
  occurrence_count: number;
  security_event_id?: string | null;
}

export function listAlertGroups(category: GroupCategory, params: BoardParams, signal: AbortSignal) {
  return apiClient.get<AlertGroupPage>("/events/alert-groups", {
    params: { ...params, category }, signal,
  });
}

export function listRawSources(params: RawSourceParams, signal?: AbortSignal) {
  return apiClient.get<RawSourcePage>("/events/raw-sources", { params, signal });
}

export function getRawSourcesTotal(
  params: Omit<RawSourceParams, "page" | "page_size" | "cursor" | "include_total">,
  signal?: AbortSignal,
) {
  return apiClient.get<BoardTotalResponse>("/events/raw-sources/total", { params, signal });
}

export function listGroupMembers(groupId: string, params: BoardParams, signal: AbortSignal) {
  return apiClient.get<Page<GroupMember>>(
    `/events/alert-groups/${encodeURIComponent(groupId)}/members`,
    { params, signal },
  );
}
