import apiClient from "./apiClient";

export const statusText: Record<string, string> = {
  open: "待领取", reopened: "重新调查", investigating: "调查中", escalated: "待升级处理",
  reviewed: "已复核", resolved: "已办结",
};
export const riskReasons: Record<string, string> = {
  trusted_audit_partition: "受信签发", anomalous_login: "异常登录", new_device_review: "新设备待核",
  restricted_object: "受限对象", sensitive_object: "敏感对象", large_read: "大批读取",
  above_read_baseline: "达到历史读取中位数四倍", privilege_change: "权限变更",
  shared_device_explained: "已解释共享设备，保留独立风险",
  location_explained: "位置异常已解释，保留登录事实",
  privilege_used: "已核实本次读取使用授权", privilege_active_at_read: "读取时授权有效",
  privilege_unproven: "曾获授权，未核实本次使用",
  privilege_direction_unknown: "权限变化方向待核", privilege_granted: "权限已授予或提升", admin_granted: "涉及管理权限",
  untrusted_destination: "明确不受信目的地", destination_needs_review: "目标信任待补证",
  cumulative_upload: "同一目标的上传量达到阈值", estimated_upload: "分片计量待核",
  transfer_scope_incomplete: "任务或会话实例不完整，仅作共现线索",
  resource_cooccurrence_only: "不同资源仅在会话中共现，未合量",
  cumulative_read_may_repeat: "窗口读取量可能重复", exception_out_of_scope: "例外不适用",
  new_destination: "新目的地", egress_confirmed: "审计记录上传成功", large_upload: "大额上传",
  bound_endpoint: "端侧进程已绑定", trusted_minimal_transfer: "可信目的地微量传输",
  transfer_unconfirmed: "上传待核", content_link_unconfirmed: "未证明上传内容来自本次读取",
  baseline_cold_start: "登录历史样本不足",
};
export const riskText: Record<string, string> = {
  critical: "紧急", high: "高", medium: "中", low: "低",
};
export type Operation = "claim" | "release" | "review" | "resolve" | "escalate" | "reopen" | "withdraw" | "reassign" | "takeover";
export type WorkOutcome = "no_action" | "risk_accepted" | "response_required";
export interface WorkEntry {
  operation: Operation; actor: string; reason: string; at: string; revision: number;
  owner?: string; state?: string;
  details?: {
    from_owner?: string; assignee?: string; outcome?: WorkOutcome | "legacy"; reviewer?: string;
    previous_owner?: string; previous_assignee?: string; previous_sender?: string;
    follow_up_owner?: string; follow_up_ticket?: string; takeover_basis?: "overdue" | "assignment_unavailable";
    prior_version?: number; prior_revision?: number;
  };
}
export async function workHistory(id: string, version: number, before?: number) {
  const { data } = await apiClient.get<{history: WorkEntry[]; before: number | null}>(
    `/incidents/${encodeURIComponent(id)}/work-history`, { params: { version, before } });
  return data;
}
export interface CaseWork {
  assignee?: string | null;
  state: string; owner: string | null; mine: boolean; can_work: boolean; overdue: boolean;
  revision: number; due_at: string; risk_score: number; risk_level: string;
  history?: WorkEntry[];
  sender?: string | null;
  operations?: Operation[];
  can_nominate?: boolean;
  takeover_basis?: "overdue" | "assignment_unavailable";
  review_outcome?: WorkOutcome | "legacy" | null;
}
export function verifyWorkAssignee(
  id: string, body: { publication_version: number; revision: number; assignee: string },
) {
  return apiClient.post<{ assignee: string }>(`/incidents/${encodeURIComponent(id)}/work-assignee`, body);
}
export function updateIncidentWork(id: string, body: {
  operation: Operation; publication_version: number; revision: number; reason: string;
  assignee?: string; outcome?: WorkOutcome; follow_up_self?: boolean; follow_up_ticket?: string;
}) {
  return apiClient.post(`/incidents/${encodeURIComponent(id)}/work`, body);
}
export type QueueFilters = Partial<Record<
  "queue_snapshot" | "event_id" | "device" | "asset" | "account" | "rule" | "risk" | "state" | "investigator" | "since" | "until", string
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

export const admissionLabel: Record<string, string> = {
  order_unconfirmed: "缺少可靠的事件顺序，不能进入模型",
  telemetry_only: "普通遥测、进程生命周期或采集缺口不能进入模型",
  weak_attribution: "单条高危记录的归因或证据不足，不能进入模型",
  pending_correlation: "待核关联不能进入模型",
  connect_unverified: "外联未证实的不完整案件不能进入模型",
  shadow_candidate: "尚未形成强案件的检测候选不能进入模型",
  shared_context: "仅共享上下文的时间线不能进入模型",
  single_event: "单条安全事件不能进入模型",
  low_risk: "本版风险未达到研判准入要求",
  untrusted_evidence: "证据来源或归属未通过核验",
  evidence_unavailable: "缺少有效证据，暂不能研判",
  evidence_limit: "本版证据超出可复核范围，请先人工核对",
  evidence_changed: "证据已变化，需刷新案件",
  resolved: "本版案件已办结",
  assigned_elsewhere: "该案件已由其他调查员领取，仅可查看本版研判",
  model_unavailable: "当前模型不可用",
  not_strong_case: "只有强证据案件可以进入模型",
};

export const conclusionLabel: Record<string, string> = {
  insufficient: "证据不足",
  suspicious: "存在疑点",
  likely_benign: "倾向正常",
};

export interface IncidentModelReview {
  publication_version: number;
  in_progress: boolean;
  called: boolean;
  reused: boolean;
  simulated: boolean;
  projection: {
    steps: { index: number; category: string; seconds: number }[];
    gaps: string[];
  } | null;
  eligible: boolean;
  reason: string | null;
  can_confirm: boolean;
  network?: "connect_confirmed" | "connect_unverified" | null;
  fingerprint: string | null;
  case_version: string;
  review: {
    model_name: string;
    explanation: string;
    alternative: string;
    next_check: string;
    actor: string;
    reason: string;
    created_at: string;
    simulated: boolean;
    conclusion: string;
    references: number[];
    evidence_fingerprint: string;
    case_version: string;
  } | null;
}

export interface AuditReference {
  observation_id: string;
  source_revision: number;
}

export interface PrivilegeCheck {
  granted: boolean;
  effective_at_read: boolean | null;
  use_proven: boolean;
  reason: string;
  grant_ref: AuditReference;
  read_ref: AuditReference;
  counter_ref?: AuditReference;
  closed_at?: string;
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
    destination_new?: boolean;
    destination_confidence?: string;
    resource_alias?: string;
    destination_alias?: string;
    task_alias?: string;
    approval_alias?: string;
    privilege_alias?: string;
    privilege_direction?: string;
    privilege_level?: string;
    grant_alias?: string;
    privilege_resource_alias?: string;
    privilege_valid_from?: string;
    privilege_valid_until?: string;
    used_grant_alias?: string;
    used_privilege_alias?: string;
    decision_alias?: string;
    use_attested?: boolean;
    privilege_check?: PrivilegeCheck;
    approval_valid_from?: string;
    approval_valid_until?: string;
    legacy_exception_until?: string;
    device_exception?: string;
    location_exception?: string;
    exception_declared?: string;
    exception_reason?: string;
    audit_exception?: string;
    excepted_action?: string;
    read_window?: { seconds: number; read_count: number; reported_quantity: number; distinct_resources: number;
      lower_bound: boolean; first_at: string; last_at: string; session_only?: boolean };
    upload_window?: { seconds: number; upload_count: number; reported_bytes: number; estimated: boolean;
      mode: "delta" | "legacy"; first_at: string; last_at: string };
    volume_kind?: "snapshot" | "retry" | "delta";
    transfer_alias?: string;
    part_alias?: string;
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
  baseline_state?: { privilege_check?: PrivilegeCheck; status?: string; sample_count?: number; kinds?: string[];
    scored_observation_ids?: string[]; read_samples?: number; median_read_quantity?: number; unique_facts?: number; review_only?: boolean };
  identity_scope?: {
    authority?: string | null;
    session_instance?: string | null;
    trusted_device_fingerprint?: string | null;
    device_fingerprints?: string[];
    device_ids?: string[];
    strength?: string;
    authorization_mode?: "explicit_devices" | "tenant_wide";
  };
  security_event_ids?: string[];
  timeline?: BusinessStep[];
  background?: {
    version: number;
    total: number;
    page: number;
    summary: { action: string; count: number; first_seen: string; last_seen: string }[];
    items: BusinessStep[];
  };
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
    queue_snapshot?: string | null;
    queue_changed?: boolean;
    pending: PendingCorrelation[];
    incident_total?: number;
    pending_total?: number;
    cross_domain_total?: number;
    cross_domain?: CrossDomainCase[];
  }>("/incidents", {
    params: { ...filters, page, page_size: pageSize, ...(tenantId ? { tenant_id: tenantId } : {}) },
  });
}

export function getCrossDomainIncident(incidentId: string, after?: string, background?: {page: number; version: number}) {
  const path = `/cross-domain-incidents/${encodeURIComponent(incidentId)}`;
  return after || background
    ? apiClient.get<CrossDomainCase>(path, { params: {
      ...(after ? { weak_after: after } : {}),
      ...(background ? { background_page: background.page, context_version: background.version } : {}),
    } })
    : apiClient.get<CrossDomainCase>(path);
}

export function getIncident(incidentId: string) {
  return apiClient.get<IncidentDetail>(`/incidents/${encodeURIComponent(incidentId)}`);
}

export function getIncidentModelReview(incidentId: string, signal?: AbortSignal) {
  return apiClient.get<IncidentModelReview>(`/incidents/${encodeURIComponent(incidentId)}/model-review`, {
    skipGlobalErrorToast: true, signal, headers: { "Cache-Control": "no-cache" },
  });
}

export function confirmIncidentModelReview(incidentId: string, fingerprint: string, caseVersion: string,
  reason: string, signal?: AbortSignal) {
  return apiClient.post<IncidentModelReview>(`/incidents/${encodeURIComponent(incidentId)}/model-review`, {
    confirm: true,
    fingerprint,
    case_version: caseVersion,
    reason: reason.trim(),
  }, { skipGlobalErrorToast: true, signal });
}

export interface IncidentRevision {
  revision: number;
  current: false;
  reason: "replaced" | "withdrawn";
  retired_at: string;
  observation_ids: string[];
  candidate_ids: string[];
  risk_score?: number | null;
  risk_level?: string | null;
  risk_reasons?: string[];
  policy_version?: number | null;
  revision_causes?: string[];
  review_conclusion: string | null;
  review_simulated?: boolean | null;
  work_state?: string | null;
}

export function listIncidentRevisions(incidentId: string, before?: number, signal?: AbortSignal) {
  return apiClient.get<{ history: IncidentRevision[]; before: number | null }>(
    `/incidents/${encodeURIComponent(incidentId)}/revisions`,
    { params: { before, limit: 20 }, signal, skipGlobalErrorToast: true,
      headers: { "Cache-Control": "no-cache" } },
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
