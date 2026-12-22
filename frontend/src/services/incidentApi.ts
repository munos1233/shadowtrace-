import apiClient from "./apiClient";

export const statusText: Record<string, string> = {
  open: "待领取", reopened: "重新调查", investigating: "调查中", escalated: "待升级处理",
  reviewed: "已复核", resolved: "已办结",
};
export const riskText: Record<string, string> = {
  critical: "紧急", high: "高", medium: "中", low: "低",
};
export type Operation = "claim" | "release" | "review" | "resolve" | "escalate" | "reopen";
export interface CaseWork {
  state: string; owner: string | null; mine: boolean; can_work: boolean; overdue: boolean;
  revision: number; due_at: string; risk_score: number; risk_level: string;
  history?: { operation: Operation; actor: string; reason: string; at: string; revision: number }[];
}
export function updateIncidentWork(id: string, body: {
  operation: Operation; publication_version: number; revision: number; reason: string;
}) {
  return apiClient.post(`/incidents/${encodeURIComponent(id)}/work`, body);
}
export type QueueFilters = Partial<Record<
  "event_id" | "device" | "asset" | "account" | "rule" | "risk" | "state" | "investigator" | "since" | "until", string
>> & { overdue?: boolean; priority?: boolean };

export interface IncidentSummary {
  work?: CaseWork;
  publication_version?: number;
  incident_id: string;
  title: string;
  device_id: string;
  first_seen: string;
  last_seen: string;
  evidence_strength: string;
  relation_codes?: string[];
  order_status?: "ordered" | "coincident" | null;
  missing_steps: string[];
}

export interface IncidentDetail extends IncidentSummary {
  case_version?: string;
  file_path: string;
  boot_id: string;
  timeline: {
    source_id: string | null;
    source_object_id?: string | null;
    observed_at: string | null;
    action: string | null;
    object_path: string;
    subject_strength: string | null;
    attribution_id?: string;
    attributed_at?: string;
    relation: string;
    relation_code?: string;
    subject_code?: string;
    execution_status?: string;
    identity_status?: string;
    object_status?: string;
    order_status?: string;
    detail: string | null;
  }[];
  observation_ids: string[];
  source_object_ids: string[];
  security_event_ids: string[];
  context_limited?: boolean;
  context_alerts?: { event_id: string; observed_at: string; relation: string }[];
  candidate_ids: string[];
}

export interface PendingCorrelation {
  note_id: string;
  activity?: string;
  first_seen?: string;
  last_seen?: string;
  boot_id?: string;
  reason_counts?: Record<string, number>;
  observation_count?: number;
  distinct_objects?: number;
  device_id: string;
  file_path: string;
  reason: string;
  observation_ids: string[];
  relation: "待核关联";
  admission_reason: "pending_correlation";
  established: false;
}

export interface IncidentModelReview {
  eligible: boolean;
  reason: string | null;
  can_confirm: boolean;
  network?: "connect_confirmed" | "connect_unverified" | null;
  fingerprint?: string | null;
  case_version?: string | null;
  review: {
    model_name: string;
    conclusion: string;
    references: number[];
    evidence_fingerprint: string;
    case_version: string;
  } | null;
}

export interface BusinessStep {
  source_id?: string;
  source_object_id?: string;
  observed_at?: string;
  action: string | null;
  relation: string;
  statement: string;
  evidence?: {
    audit_issuer?: string;
    device_fingerprint?: string;
    binding_status?: string;
    binding_until?: string;
    baseline_samples?: number;
    quantity?: number;
    object_class?: string;
    destination_trust?: string;
    upload_bytes?: number;
    object_count?: number;
    result?: string;
    review_reason?: string;
  };
}

interface SourceCoverage {
  status: string;
  last_ingested_at?: string | null;
  last_occurred_at?: string | null;
  delayed_device_sources?: number;
  coverage_by_issuer?: Record<string, {
    expected: number; observed: number; stale: number; expected_interval_seconds: number | null;
  }>;
}
export interface AuditCoverage { status: string; sources?: Record<string, SourceCoverage> }

export function getCaseCoverage(id: string, version: number, device: string) {
  return apiClient.get<AuditCoverage>(`/cross-domain-incidents/${encodeURIComponent(id)}/coverage`,
    { params: { device, publication_version: version } });
}

export interface CrossDomainCase {
  work?: CaseWork;
  last_seen?: string;
  first_seen?: string;
  publication_version?: number;
  incident_id: string;
  title: string;
  account_id: string;
  sequence_ids: string[];
  risk_score?: number;
  risk_level?: "critical" | "high" | "medium" | "low";
  risk_reasons?: string[];
  baseline_state?: { status?: string; sample_count?: number; kinds?: string[];
    read_samples?: number; median_read_quantity?: number; unique_facts?: number; review_only?: boolean };
  identity_scope?: {
    authority?: string | null;
    session_instance?: string | null;
    trusted_device_fingerprint?: string | null;
    device_fingerprints?: string[];
    device_ids?: string[];
    probe_device_fingerprints?: string[];
    strength?: string;
    authorization_mode?: "explicit_devices" | "tenant_wide";
  };
  security_event_ids?: string[];
  timeline?: BusinessStep[];
  weak_context?: {
    source_id?: string;
    observed_at?: string;
    action: string | null;
    relation: string;
    statement: string;
  }[];
  weak_context_count?: number;
  weak_context_next?: string | null;
}

export function listIncidents(tenantId?: string, page = 1, pageSize = 20, filters: QueueFilters = {}) {
  return apiClient.get<{
    incidents: IncidentSummary[];
    queue_order?: string[];
    pending: PendingCorrelation[];
    incident_total?: number;
    pending_total?: number;
    cross_domain_total?: number;
    cross_domain?: CrossDomainCase[];
  }>("/incidents", {
    params: { ...filters, page, page_size: pageSize, ...(tenantId ? { tenant_id: tenantId } : {}) },
  });
}

export function getCrossDomainIncident(incidentId: string, after?: string) {
  const path = `/cross-domain-incidents/${encodeURIComponent(incidentId)}`;
  return after
    ? apiClient.get<CrossDomainCase>(path, { params: { weak_after: after } })
    : apiClient.get<CrossDomainCase>(path);
}

export function getIncident(incidentId: string) {
  return apiClient.get<IncidentDetail>(`/incidents/${encodeURIComponent(incidentId)}`);
}

export function getIncidentModelReview(incidentId: string) {
  return apiClient.get<IncidentModelReview>(`/incidents/${encodeURIComponent(incidentId)}/model-review`);
}

export function confirmIncidentModelReview(incidentId: string, fingerprint: string, caseVersion: string) {
  return apiClient.post<IncidentModelReview>(`/incidents/${encodeURIComponent(incidentId)}/model-review`, {
    confirm: true,
    fingerprint,
    case_version: caseVersion,
  });
}

export interface IncidentRevision {
  revision: number;
  current: false;
  reason: "replaced" | "withdrawn";
  retired_at: string;
  observation_ids: string[];
  candidate_ids: string[];
  review_conclusion: string | null;
  work_state?: string;
}

export function listIncidentRevisions(incidentId: string, before?: number) {
  return apiClient.get<{ history: IncidentRevision[]; before: number | null }>(
    `/incidents/${encodeURIComponent(incidentId)}/revisions`,
    { params: { before, limit: 20 } },
  );
}

export interface PendingSources {
  total: number;
  items: {
    file_path: string; reason: string; source_object_id: string; observation_id: string; observed_at: string;
  }[];
}

export function getPendingSources(batchId: string, page: number) {
  return apiClient.get<PendingSources>(`/incidents/pending/${encodeURIComponent(batchId)}`, {
    params: { page, page_size: 32 },
  });
}
