/** Core enumerations — must stay in sync with backend app/models/enums.py */

export type EventStatus =
  | "new"
  | "triaging"
  | "collecting_evidence"
  | "analyzing"
  | "scoring"
  | "planning_response"
  | "waiting_approval"
  | "executing_response"
  | "verifying"
  | "replanning"
  | "contained"
  | "failed"
  | "reporting"
  | "closed";

export type Severity = "low" | "medium" | "high" | "critical";

export type FinalVerdict =
  | "none"
  | "possible_false_positive"
  | "false_positive"
  | "confirmed_threat";

export type EventType =
  | "A1_PROCESS"
  | "A2_FILE"
  | "A3_NETWORK"
  | "A4_MEM_INJECT"
  | "A5_PERSISTENCE"
  | "A7_BASELINE"
  | "A8_HAP_PERM"
  | "A9_SYS_LOG"
  | "B1_DSOFTBUS";

export type ClassificationSource = "source" | "heuristic" | "llm_fallback" | "human";

export type DispositionPolicy = "required" | "not_required";

export type WritebackReadiness =
  | "not_required"
  | "ready"
  | "source_unresolved"
  | "not_configured"
  | "capability_unknown"
  | "capability_unsupported"
  | "permission_denied"
  | "connector_unavailable";

export type WritebackStatus =
  | "pending"
  | "sending"
  | "accepted"
  | "confirmed"
  | "partial"
  | "failed"
  | "conflict"
  | "unknown";

export type ActionStatus =
  | "pending"
  | "waiting_approval"
  | "approved"
  | "rejected"
  | "executing"
  | "partial_success"
  | "success"
  | "failed"
  | "unknown"
  | "superseded"
  | "rolled_back";

export type ActionLevel = "l0" | "l1" | "l2" | "l3" | "l4" | "l5";

export type ExecutionOwner = "xdr_managed" | "direct_tool";

export type ActionCategory =
  | "system"
  | "response"
  | "verification"
  | "rollback";

export type EvidenceSource =
  | "identity"
  | "endpoint"
  | "network_flow"
  | "data_security"
  | "dns"
  | "asset"
  | "threat_intel"
  | "false_positive_match";

export type CollectionStatus =
  | "completed"
  | "partial_done"
  | "degraded"
  | "failed";

export type VerificationOverallStatus =
  | "success"
  | "partial"
  | "failed"
  | "waiting"
  | "manual_resolution";

export type ScoringMode = "llm_and_rule" | "rule_only";

export type ResponsePlanGeneratedBy = "llm" | "template";

export type EffectStatus = "verified" | "failed" | "skipped" | "unverifiable";

export type ActionExecutionPhase = "immediate" | "post_verify";

export type ExecutionJobStatus =
  | "queued"
  | "running"
  | "partial_success"
  | "success"
  | "failed"
  | "timed_out"
  | "cancelled"
  | "unknown";

export type OutboxDeliveryStatus =
  | "ready"
  | "leased"
  | "waiting_retry"
  | "delivered"
  | "paused"
  | "dead_letter";

export type SideEffectScope = "gate_applicable" | "background_detached";

export type SideEffectConvergencePolicy =
  | "terminal_writeback"
  | "independent_entity_effect"
  | "execution_job_only";

export type SideEffectConvergenceReason =
  | "in_flight_job"
  | "executing_action"
  | "effect_unverified"
  | "terminal_writeback_unconfirmed"
  | "outbox_not_confirmed"
  | "outbox_undelivered";

/** Outstanding side effect row — aligned with OpenAPI OutstandingSideEffectView. */
export interface OutstandingSideEffectView {
  action_id: string;
  scope: SideEffectScope;
  action_status: ActionStatus;
  execution_phase: ActionExecutionPhase;
  writeback_applicable: boolean;
  convergence_policy?: SideEffectConvergencePolicy | null;
  job_status?: ExecutionJobStatus | null;
  outbox_delivery_status?: OutboxDeliveryStatus | null;
  outbox_writeback_status?: WritebackStatus | null;
  plan_revision: number;
  superseded?: boolean;
  blocking_reason?: SideEffectConvergenceReason | null;
}

/** Side-effect convergence projection shared by EventDetailResponse / EventCloseResponse. */
export interface SideEffectConvergenceProjection {
  background_side_effects_pending?: boolean;
  outstanding_side_effect_count?: number;
  gate_applicable_outstanding_count?: number;
  outstanding_side_effects?: OutstandingSideEffectView[];
}

/* ------------------------------------------------------------------ */
/*  Entity models (aligned with backend app/models/entities.py)       */
/* ------------------------------------------------------------------ */

export interface EntitySourceReference {
  source_product: string;
  source_tenant_id?: string;
  connector_id: string;
  source_kind: string;
  source_object_type?: string | null;
  source_object_id: string;
  source_status_raw?: string | null;
}

export interface BaseEntity {
  entity_id: string;
  source_refs?: EntitySourceReference[];
  attributes?: Record<string, unknown>;
}

export interface AccountEntity extends BaseEntity {
  entity_type: "account";
  username?: string | null;
  domain?: string | null;
  display_name?: string | null;
}

export interface HostEntity extends BaseEntity {
  entity_type: "host";
  hostname?: string | null;
  ip?: string | null;
  os?: string | null;
}

export interface IpEntity extends BaseEntity {
  entity_type: "ip";
  address?: string | null;
  scope?: "external" | "internal" | "unknown";
}

export interface DomainEntity extends BaseEntity {
  entity_type: "domain";
  fqdn?: string | null;
}

export interface ProcessEntity extends BaseEntity {
  entity_type: "process";
  name?: string | null;
  pid?: number | null;
  command_line?: string | null;
  hash?: string | null;
}

export interface FileEntity extends BaseEntity {
  entity_type: "file";
  path?: string | null;
  name?: string | null;
  hash?: string | null;
}

export type EntityItem =
  | AccountEntity
  | HostEntity
  | IpEntity
  | DomainEntity
  | ProcessEntity
  | FileEntity;

export interface EntitySet {
  accounts: AccountEntity[];
  hosts: HostEntity[];
  ips: IpEntity[];
  domains: DomainEntity[];
  processes: ProcessEntity[];
  files: FileEntity[];
}

/* ------------------------------------------------------------------ */
/*  Source / disposition models                                       */
/* ------------------------------------------------------------------ */

export interface SourceReference {
  source_product: string;
  source_tenant_id: string;
  connector_id: string;
  source_kind: string;
  source_object_type?: string | null;
  source_object_id: string;
  parent_source_object_id?: string | null;
  source_status_raw?: string | null;
  source_disposition?: string;
  source_concurrency_token?: string | null;
  source_updated_at?: string | null;
  schema_version?: string;
  ingested_at?: string | null;
  raw_payload_hash?: string | null;
}

export interface SourceObjectLocator {
  source_product: string;
  source_tenant_id: string;
  connector_id: string;
  source_kind: string;
  source_object_type?: string | null;
  source_object_id: string;
}

export interface DispositionReceipt {
  writeback_id: string;
  sequence: number;
  disposition_id: string;
  action_id: string;
  source_record_id: string;
  status: WritebackStatus;
  confirmation_evidence: string | null;
  provider_record_id?: string | null;
  provider_job_id?: string | null;
  provider_code?: string | null;
  provider_message?: string | null;
  observed_at?: string | null;
  submitted_at: string | null;
  confirmed_at: string | null;
  target_results?: TargetWritebackResult[];
  raw_result?: Record<string, unknown>;
  truncated?: boolean;
  simulated: boolean;
}

export interface TargetWritebackResult {
  canonical_target: string;
  status: string;
  provider_code?: string | null;
  message_code?: string | null;
  artifact_ref?: string | null;
}

export interface DispositionCommand {
  disposition_id: string;
  action_id: string;
  closure_cycle: number;
  intent_kind: string;
  source_locator: SourceObjectLocator;
  operation_code: string;
  operation_params: Record<string, unknown>;
  target_results: Record<string, unknown>[];
  operator_id: string;
  idempotency_key: string;
  source_concurrency_token?: string | null;
  execution_owner: ExecutionOwner;
  parent_disposition_id?: string | null;
  supersedes_disposition_id?: string | null;
}

export interface DispositionResponse {
  disposition: DispositionCommand;
  writeback_status: WritebackStatus | null;
}

export interface DispositionListResponse {
  event_id: string;
  items: DispositionResponse[];
}

export interface WritebackSummary {
  event_id: string;
  closure_cycle: number;
  disposition_policy: DispositionPolicy;
  required_action_count: number;
  applicable_action_count: number;
  blocked_action_ids: string[];
  readiness_counts: Record<string, number>;
  aggregate_readiness: WritebackReadiness;
  writeback_counts: Record<string, number>;
  aggregate_status: WritebackStatus | null;
  terminal_event_action_id: string | null;
  terminal_event_writeback_id: string | null;
  terminal_event_disposition: string | null;
  terminal_event_confirmed: boolean;
  external_unsynced: boolean;
  updated_at: string | null;
}

/* ------------------------------------------------------------------ */
/*  Evidence models                                                   */
/* ------------------------------------------------------------------ */

export interface Evidence {
  evidence_id: string;
  event_id: string;
  source: EvidenceSource;
  evidence_type: string;
  description: string;
  confidence: number;
  timestamp: string | null;
  related_entities?: string[];
  source_ref?: SourceReference | null;
  /** Removed from ordinary API responses (ISSUE-269); kept optional for legacy clients. */
  raw_data?: Record<string, unknown>;
  /** Compact sanitized source-record fields (ISSUE-269); never the raw blob. */
  observation_fields?: Record<string, string>;
  schema_version?: string;
  mitre_technique?: string | null;
  is_conflicting: boolean;
}

export interface EvidenceConflict {
  conflict_id: string;
  event_id: string;
  description: string;
  evidence_ids: string[];
  sources: EvidenceSource[];
  detail?: Record<string, unknown>;
}

export interface EvidenceGap {
  event_id: string;
  missing_source: EvidenceSource;
  reason: string;
  detail?: Record<string, unknown>;
}

export interface EvidenceOutput {
  evidence_list: Evidence[];
  conflicts: EvidenceConflict[];
  gaps: EvidenceGap[];
  success_sources: string[];
  failed_sources: string[];
  overall_confidence: number;
  collection_status: CollectionStatus;
}

export interface EvidenceQuerySummaryItem {
  tool_name: string;
  source: string;
  status: string;
  execution_time_ms: number;
  records_count: number;
  gap_reason?: string | null;
  /** ISSUE-249: tool_ok | tool_ok_empty | tool_failed | source_skipped */
  tool_outcome?: string | null;
  provider_status?: string | null;
}

export interface EvidenceTriageContext {
  degraded: boolean;
  degradation_reasons: string[];
  entity_rejection_summary: Record<string, unknown>;
}

export interface EventEvidenceResponse extends EvidenceOutput {
  event_id: string;
  query_summary: EvidenceQuerySummaryItem[];
  triage_context?: EvidenceTriageContext | null;
}

/* ------------------------------------------------------------------ */
/*  Attack storyline models                                           */
/* ------------------------------------------------------------------ */

export type StorylineGeneratedBy = "llm" | "rule";

export type StorylinePhaseName =
  | "initial_access"
  | "collection"
  | "staging"
  | "exfiltration"
  | "post_action";

export interface TimelineEntry {
  timestamp: string;
  description: string;
  evidence_id: string;
  technique_id?: string | null;
  severity_hint?: Severity | null;
}

export interface StorylinePhase {
  phase_order: number;
  phase_name: StorylinePhaseName;
  tactic?: string | null;
  narrative: string;
  entries: TimelineEntry[];
}

export type StorylineGroundingStatus =
  | "evidence_grounded"
  | "legacy_evidence_grounded"
  | "claim_refs_unavailable"
  | "ungrounded";

export interface StorylineClaimRef {
  claim_id: string;
  proposition_kind: "timeline_entry" | "phase_summary";
  evidence_ids: string[];
  schema_version?: string;
  ordinal: number;
}

export interface AttackStoryline {
  storyline_id: string;
  event_id: string;
  narrative_summary: string;
  phases: StorylinePhase[];
  generated_by: StorylineGeneratedBy;
  schema_version?: string;
  claim_refs?: StorylineClaimRef[];
  grounding_status?: StorylineGroundingStatus;
}

/* ------------------------------------------------------------------ */
/*  Entity graph models                                               */
/* ------------------------------------------------------------------ */

export type GraphEntityType =
  | "account"
  | "host"
  | "ip"
  | "domain"
  | "process"
  | "file";

export type GraphRelationType =
  | "logged_in_from"
  | "logged_in_to"
  | "executed"
  | "accessed"
  | "connected_to"
  | "resolved"
  | "requested"
  | "uploaded_to";

export interface GraphNode {
  node_id: string;
  event_id: string;
  entity_type: GraphEntityType;
  entity_value: string;
  properties: Record<string, unknown>;
}

export interface GraphEdge {
  edge_id: string;
  event_id: string;
  source_node_id: string;
  target_node_id: string;
  relation_type: GraphRelationType;
  evidence_id: string;
  occurred_at: string | null;
}

export interface GraphOutput {
  nodes: GraphNode[];
  edges: GraphEdge[];
  central_entities: string[];
  attack_path_candidates: string[][];
  cross_event_paths?: CrossEventPath[];
  degraded?: boolean;
  degraded_reason?: string | null;
}

export interface CrossEventPath {
  path_id: string;
  related_event_ids: string[];
  shared_entities: string[];
  path_nodes: string[];
  risk_hint: string;
}

/* ------------------------------------------------------------------ */
/*  Risk models                                                       */
/* ------------------------------------------------------------------ */

export interface RiskFactor {
  factor_name: string;
  weight: number;
  raw_score: number;
  weighted_score: number;
  reasoning: string;
}

export interface RiskAssessment {
  risk_score: number;
  severity: Severity;
  confidence: number;
  risk_factors: RiskFactor[];
  possible_false_positive: boolean;
  scoring_mode: ScoringMode;
  evidence_limited?: boolean;
  severity_floor_applied?: boolean;
  source_risk_baseline?: number | null;
  /** ISSUE-241: structured demotion / adjudication reason codes (not CoT). */
  verdict_reason_codes?: string[];
}

export interface SourceSyncState {
  disposition?: string;
  source_status_raw?: string;
  source_concurrency_token?: string | null;
  last_observed_at?: string | null;
  [key: string]: unknown;
}

export interface RagCitationTechnique {
  technique_id: string;
  technique_name?: string;
}

/** API-facing RAG citation strip (bounded; never full rag_output). */
export interface RagCitations {
  retrieved: boolean;
  degraded?: boolean;
  fp_case_id?: string | null;
  playbook_ids?: string[] | null;
  attack_techniques?: RagCitationTechnique[] | null;
}

export interface EventContextSnapshot {
  source_snapshot?: Record<string, unknown> | null;
  source_sync_state?: SourceSyncState | null;
  evidence_output?: EvidenceOutput | null;
  storyline?: AttackStoryline | null;
  risk_assessment?: RiskAssessment | null;
  /** ISSUE-330: bounded triage severity for explicit dual-source disclosure. */
  triage_severity?: Severity | null;
  org_context_matches?: Array<{ kind?: string; matched_value?: string }> | null;
  fp_adjudication?: { recommendation?: string; matched_window_id?: string } | null;
  /** ISSUE-254 bounded RAG hits. Missing key = retrieval not finished. */
  rag_citations?: RagCitations | null;
  execution_jobs?: ExecutionJobResponse[];
  execution_summary?: {
    jobs?: ExecutionJobResponse[];
    writeback_ids?: string[];
    [key: string]: unknown;
  } | null;
  triage_result?: {
    degraded?: boolean;
    degradation_reasons?: string[];
    entity_rejection_summary?: Record<string, unknown>;
  } | null;
  disposition_commands?: DispositionCommand[];
  disposition_receipts?: DispositionReceipt[];
  writeback_summary?: WritebackSummary | null;
  report?: Record<string, unknown> | null;
  report_generated?: boolean;
  report_quality?: string | null;
  state_history?: Record<string, unknown>[];
  [key: string]: unknown;
}

/* ------------------------------------------------------------------ */
/*  API response models                                               */
/* ------------------------------------------------------------------ */

export interface EventListItem {
  assessment_score?: number | null;
  event_id: string;
  event_type: EventType;
  title: string;
  status: EventStatus;
  severity: Severity;
  risk_score: number;
  final_verdict: FinalVerdict;
  writeback_required: boolean;
  writeback_readiness: WritebackReadiness;
  writeback_overall_status: WritebackStatus | null;
  confirmation_evidence?: string | null;
  pending_writeback_count: number;
  created_at: string | null;
  updated_at: string | null;
  occurred_at: string | null;
  classification_source?: ClassificationSource;
  /** ISSUE-241: projected from risk_assessment when available. */
  evidence_limited?: boolean;
  scoring_mode?: ScoringMode | null;
  verdict_reason_codes?: string[];
}

export interface EventListResponse {
  total: number;
  page: number;
  page_size: number;
  items: EventListItem[];
}

export interface EventListParams {
  page?: number;
  page_size?: number;
  status?: EventStatus;
  severity?: Severity;
  event_type?: EventType;
  final_verdict?: FinalVerdict;
  keyword?: string;
  start_time?: string;
  end_time?: string;
  sort_by?: string;
  sort_order?: "asc" | "desc";
}

export interface SecurityEvent {
  event_id: string;
  event_type: EventType;
  title: string;
  description: string;
  status: EventStatus;
  severity: Severity;
  risk_score: number;
  confidence: number;
  final_verdict: FinalVerdict;
  entities: EntitySet;
  attributes?: Record<string, unknown>;
  device_id?: string | null;
  creation_source_ref: SourceReference;
  source_reference_snapshots: SourceReference[];
  current_primary_source_record_id: string | null;
  disposition_source_ref: SourceObjectLocator | null;
  disposition_policy: DispositionPolicy;
  raw_alert_ids: string[];
  raw_alert_snapshot: Record<string, unknown> | null;
  source_type: string | null;
  occurred_at: string | null;
  created_at: string | null;
  updated_at: string | null;
  closed_at: string | null;
  replan_count: number;
  degraded_flags: string[];
  escalated: boolean;
  external_unsynced: boolean;
  event_context_snapshot: EventContextSnapshot | null;
  row_version: number;
  classification_source?: ClassificationSource | null;
}

export type ResponsePhaseState =
  | "not_started"
  | "analysis_in_progress"
  | "analysis_complete_deferred"
  | "response_planning"
  | "awaiting_approval"
  | "executing"
  | "complete";

export type NextRecommendedAction =
  | "none"
  | "approve_actions"
  | "close";

export type ExecutionSubstate =
  | "none"
  | "waiting_approval"
  | "waiting_execution"
  | "waiting_writeback"
  | "manual_resolution";

export interface DetectionContextSnapshotSummary {
  snapshot_id: string;
  revision: number;
  content_hash: string;
  promotion_id: string;
  promotion_link_revision: number;
  event_revision: number;
  created_at?: string | null;
}

export interface DetectionContextProjectionErrorSummary {
  promotion_id: string;
  reason: string;
  message: string;
  recorded_at?: string | null;
}

export interface EventCloseRequest {
  reason: string;
  final_verdict?: FinalVerdict;
  need_investigation?: boolean;
  force_local_close?: boolean;
}

export interface EventDetailResponse extends SideEffectConvergenceProjection {
  detection_severity?: Severity | null;
  assessment_score?: number | null;
  assessment_confidence?: number | null;
  event: SecurityEvent;
  writeback_required: boolean;
  writeback_readiness: WritebackReadiness;
  writeback_overall_status: WritebackStatus | null;
  pending_writeback_count: number;
  probe_grade?: {
    original: string;
    reported: string | null;
    current: string | null;
    status: "review" | "retained" | "reclassified";
    version: string;
    reason: string;
    event_name: string;
    facts: Record<string, string | number>;
  } | null;
  context_limited?: boolean;
  context_incidents?: { incident_id: string; relation: string }[];
  probe_scheduling?: import("../services/fleetApi").SchedulingItem[];
  probe_execution?: import("../services/fleetApi").ReceiptItem[] | null;
  detection_context_snapshot?: DetectionContextSnapshotSummary | null;
  detection_context_projection_error?: DetectionContextProjectionErrorSummary | null;
  analysis_only_complete?: boolean;
  execution_substate?: ExecutionSubstate;
  response_phase_state?: ResponsePhaseState;
  next_recommended_action?: NextRecommendedAction;
  full_loop_available?: boolean;
  phase_message?: string | null;
  investigation_capability?: import("../services/eventApi").InvestigationCapability;
}

/** POST /events/{event_id}/close — aligned with OpenAPI EventCloseResponse. */
export interface EventCloseResponse extends SideEffectConvergenceProjection {
  event_id: string;
  status: EventStatus;
  final_verdict: FinalVerdict;
  external_unsynced?: boolean;
}

export interface InvestigationHealthConfig {
  orchestration_mode: string;
  full_loop_available: boolean;
  task_mode?: string;
  auto_investigate_enabled?: boolean;
  auto_response_enabled?: boolean;
  approval_policy_version?: string;
}

/** POST /events/{event_id}/investigate — aligned with OpenAPI InvestigateResponse. */
export interface InvestigateResponse {
  event_id: string;
  task_id: string;
  intent_id?: string | null;
  status: EventStatus;
  include_response_execution?: boolean;
  generate_report?: boolean;
  full_loop_available?: boolean;
}

/** GET /tasks/{task_id} — Celery task state when TASK_MODE=celery. */
export interface TaskResponse {
  task_id: string;
  /** Public Celery state (RETRY/REVOKED surfaced as UNKNOWN). */
  state: string;
  event_id?: string | null;
}

/** UI track for a durable investigation dispatched via celery. */
export interface CeleryInvestigationTrack {
  event_id: string;
  task_id: string;
  intent_id: string | null;
  state: string;
  /** Transient poll failures — not a backend terminal UNKNOWN. */
  poll_interrupted?: boolean;
}

export interface InvestigationResult {
  event_id: string;
  final_status: EventStatus;
  final_verdict: FinalVerdict;
  escalated: boolean;
  external_unsynced: boolean;
  report_id: string | null;
  writeback_required: boolean;
  writeback_readiness: WritebackReadiness;
  writeback_overall_status: WritebackStatus | null;
  pending_writeback_ids: string[];
}

export interface ExecutionJob {
  job_id: string;
  event_id: string;
  action_id: string;
  status: string;
  result: Record<string, unknown> | null;
  created_at: string | null;
  completed_at: string | null;
}

export interface WritebackRecord {
  writeback_id: string;
  event_id: string;
  disposition_id: string;
  status: WritebackStatus;
  confirmation_evidence: string | null;
  submitted_at: string | null;
  confirmed_at: string | null;
  retry_count: number;
  error_detail: string | null;
}

export interface SourceRecordResponse {
  source_record_id: string;
  reference: SourceReference;
  normalized?: Record<string, unknown>;
  current_source_disposition?: string;
  source_sync_state?: string | null;
}

export interface ExecutionJobResponse {
  job_id: string;
  event_id: string;
  action_id: string;
  status: string;
  attempt?: number;
  target_results?: Record<string, unknown>[];
  /** True when no persisted ActionTargetResult rows exist for this attempt. */
  legacy_target_results?: boolean;
}

export interface ConnectorPublic {
  connector_id: string;
  source_product: string;
  display_name: string;
  device_type?: string | null;
  status: string;
  capabilities: Record<string, string>;
  disposition_policy_default?: DispositionPolicy | null;
  last_sync_at?: string | null;
}

export interface ConnectorsResponse {
  items: ConnectorPublic[];
}

export interface WritebackResponse {
  writeback_id: string;
  disposition_id: string;
  action_id: string;
  status: WritebackStatus;
  confirmation_evidence: string | null;
  evidence_tier: "strong" | "medium" | "weak" | null;
  simulated: boolean;
  provider_code: string | null;
  message_code: string | null;
  target_results: TargetWritebackResult[];
}

/* ------------------------------------------------------------------ */
/*  Search models (ISSUE-084)                                         */
/* ------------------------------------------------------------------ */

export interface SearchResultItem {
  index: string;
  doc_id: string;
  highlight: string;
  source_summary: string;
  event_id: string | null;
  occurred_at: string | null;
}

export interface SearchResponse {
  items: SearchResultItem[];
  total: number;
  page: number;
  page_size: number;
  degraded: boolean;
}

export type SearchScope = "tool-calls" | "audit-logs" | "evidence" | "all";

export interface SearchParams {
  q: string;
  scope?: SearchScope;
  page?: number;
  page_size?: number;
}
