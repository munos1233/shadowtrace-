/** Fleet / command-readback API (F1/F2/F3). Exposes capability/health, never credentials. */

import { apiClient } from "./apiClient";

export interface ConnectorItem {
  connector_id: string;
  source_product: string;
  display_name: string;
  device_type?: string | null;
  status: string;
  health?: string | null;
  health_reasons?: string[];
  last_command_at_ms?: number | null;
  last_command_status?: "none" | "succeeded" | "failed" | "unknown" | null;
  os_version?: string | null;
  probe_build_version?: string | null;
  uptime_sec?: number | null;
  capabilities: Record<string, string>;
  last_sync_at?: string | null;
}

export interface CommandHistory {
  source: "heartbeat";
  reported_status: NonNullable<ConnectorItem["last_command_status"]>;
  reported_at_ms: number | null;
  archived: boolean | null;
  execution_result: "succeeded" | "failed" | "partial" | "unknown";
  executed_at_ms: number | null;
  review_status: "unknown" | "effective" | "superseded" | "stale" | "not_applicable" | "unverified";
  checked_at_ms: number | null;
  conflict: boolean;
}

export async function getCommandHistory(device: string, signal: AbortSignal): Promise<CommandHistory> {
  const { data } = await apiClient.get<CommandHistory>(
    `/connectors/${encodeURIComponent(device)}/last-command`, { signal, skipGlobalErrorToast: true },
  );
  return data;
}

export interface SchedulingItem {
  action_id: string;
  status: "awaiting_schedule";
  reason?: string | null;
  ready_age_s: number;
}

export interface ReceiptItem {
  archived_at?: string; delivery_count?: number;
  command_id: string;
  device_id: string;
  timestamp_ms: number;
  all_succeeded: boolean;
  results: ReceiptStep[];
  event_id?: string | null;
  orphan?: boolean;
  verified?: boolean;
  verification_reason?: string;
  event_status?: string;
  execution_status?: string;
  received_at?: string;
}

export interface ReceiptStep {
  op: string;
  success: boolean;
  readback_verified?: boolean;
  execution_status?: string;
  verification_reason?: string;
  evidence_availability?: "not_applicable" | "unverified" | "access_required" | "device_reported" | "device_offline" | "device_pending" | "expired" | "preserved";
  evidence_integrity?: "not_downloaded" | "sha256_verified" | "unverified";
  evidence_state?: string;
  legal_hold?: boolean;
  handoff_confirmed?: boolean;
  pending_download_ids?: string[];
  evidence_expires_at_ms?: number | null;
  evidence_last_failure?: "artifact_unavailable_or_changed";
  rollbackSupported?: boolean;
  object_scope?: "inbox_staged" | "host_network" | "watch_root";
  latest_readback?: {
    status: string; checked_at_ms: number | null;
    execution_at_ms?: number | null; clock_quality?: string; review_sequence?: number | null;
    network_state?: string | null; network_checked_at_ms?: number | null; reason?: string;
    expected_present?: boolean; actual_present?: boolean | null;
    root_version?: string; root_count?: number;
    target_count?: number; listed_count?: number; live_count?: number;
  };
  evidence?: {
    rootVersion?: string;
    checkedAtMs?: number;
    expectedPresent?: boolean;
    actualPresent?: boolean;
    artifactId?: string;
    targetLeaf?: string;
    quarantineId?: string;
    stagingId?: string;
    copyDev?: string;
    copyIno?: string;
    sha256?: string;
    bytes?: number;
    partial?: boolean;
  };
}

export interface DeviceOperationCatalog {
  endpoint_checks?: { directory: string; stage: string; errno: number }[];
  evidence_inbox?: boolean;
  app_users: number[];
  app_user_source?: "active_accounts" | "policy_readback" | "unknown";
  privacy_targets?: ("CAMERA" | "MICROPHONE")[];
  network: {
    dual_stack?: boolean | null;
    soc_tls?: boolean | null;
    state?: string | null;
    checked_at_ms?: number | null;
    fresh?: boolean;
  };
  operations: {
    op: string;
    available: boolean;
    reason: string | null;
    manual_approval: boolean;
    rollback_supported: boolean;
    reversibility?: string;
    suggested_parameters?: Record<string, unknown>;
    target_scope: "inbox_staged" | null;
  }[];
  entry_available?: boolean;
  display_hint?: "actionable" | "device_prerequisites_met";
}

export interface ActionDraftPreview {
  requester: string;
  device_id: string;
  preview_hash: string;
  parameters: Record<string, unknown>;
  operation_code: string;
  target_type: string;
  target: string;
  impact_users: number[];
  validity_seconds: number;
  current_readback: Record<string, unknown>;
  expected_outcome: string;
  reversibility: string;
  recovery_plan: string;
}

export interface ActionDraftResponse {
  action_id: string;
  preview: ActionDraftPreview;
  idempotent: boolean;
}

export interface ActionDraftRequest {
  request_id: string;
  preview_only: boolean;
  preview_hash?: string;
  device_id: string;
  operation_code: string;
  target_type: string;
  target: string;
  parameters?: Record<string, unknown>;
  reason?: string | null;
}

export async function createActionDraft(
  eventId: string,
  body: ActionDraftRequest,
): Promise<ActionDraftResponse> {
  const { data } = await apiClient.post<ActionDraftResponse>(
    `/events/${encodeURIComponent(eventId)}/action-drafts`,
    body,
  );
  return data;
}

export async function getProbeOperations(deviceId: string, signal?: AbortSignal, eventId?: string): Promise<DeviceOperationCatalog> {
  const { data } = await apiClient.get<DeviceOperationCatalog>(
    `/connectors/${encodeURIComponent(deviceId)}/operations`, { signal, params: eventId ? { event_id: eventId } : undefined },
  );
  return data;
}

export interface VerificationResult {
  verified: boolean;
  status: string;
  reason: string;
  device_id?: string | null;
  command_id?: string | null;
  event_id?: string | null;
  all_succeeded?: boolean;
  receipts: ReceiptItem[];
}

export async function listConnectors(
  signal?: AbortSignal,
  options?: { skipGlobalErrorToast?: boolean },
): Promise<ConnectorItem[]> {
  const { data } = await apiClient.get<{ items: ConnectorItem[] }>("/connectors", { signal, ...options });
  if (!Array.isArray(data?.items) || data.items.some((item) => typeof item?.connector_id !== "string")) {
    throw new Error("设备列表响应格式异常");
  }
  return data.items;
}

export interface InventoryDetail {
  software_inventory: Record<string, unknown>;
  asset_identity?: {
    scope: "device_user_install" | "mixed" | "device_aggregate";
    state: "complete" | "partial" | "unknown";
    asset_count: number;
    complete_count: number;
    partial_count: number;
    unknown_count: number;
    users: number[];
    duplicate_bundle_names: string[];
    missing_fields: Record<string, number>;
    assets: Record<string, unknown>[];
    stale?: boolean;
  };
  // 每个用户的安装实例。旧版本只有 bundles 时由页面降级为 unknown 用户。
  inventory_health?: {
    status: string;
    reason: string;
    collectorGap?: string;
    baselineComplete?: boolean;
    lastAttemptMs?: number;
    lastSuccessMs?: number;
    queryErrorCode?: number;
    diagnostics?: {
      stage: string; ipcEnabled?: boolean; attemptedAtMs?: number; queryCode?: number;
      pagesQueued?: number; returned?: number; bundleLimit?: number;
    };
    pending: { scanId: string; lastPageKnown: boolean; missingPages: number[] }[];
  };
}

export interface AuditSourceHealth {
  device_id?: string | null;
  status: string;
  sampled_at?: string;
  sources: Record<string, {
    status: string;
    last_ingested_at?: string | null;
    last_occurred_at?: string | null;
    devices?: { issuer: string; device_id: string; status: string; gap_since?: string | null;
      expected_interval_seconds?: number | null; last_ingest_lag_seconds?: number | null; delayed?: boolean;
      last_received_at?: string | null; last_occurred_at?: string | null;
      last_projected_at?: string | null; age_seconds?: number | null }[];
    coverage_by_issuer?: Record<string, { expected: number; observed: number; missing: number;
      stale: number; delayed: number; expected_interval_seconds?: number | null }>;
  }>;
}

export async function getAuditSourceHealth(
  deviceId: string, signal?: AbortSignal,
): Promise<AuditSourceHealth> {
  const { data } = await apiClient.get<AuditSourceHealth>(`/connectors/${encodeURIComponent(deviceId)}/audit-health`, {
    signal,
    skipGlobalErrorToast: true,
  });
  if (!data || data.device_id !== deviceId || typeof data.status !== "string" || !data.sources) {
    throw new Error("审计源健康响应格式异常");
  }
  return data;
}

export async function getInventory(deviceId: string, signal?: AbortSignal): Promise<InventoryDetail> {
  const { data } = await apiClient.get<InventoryDetail>(
    `/connectors/${encodeURIComponent(deviceId)}/inventory`, { signal, skipGlobalErrorToast: true },
  );
  if (!data?.software_inventory || typeof data.software_inventory !== "object"
    || (data.inventory_health && !Array.isArray(data.inventory_health.pending))) {
    throw new Error("软件清单响应格式异常");
  }
  return data;
}

export async function getNetSnapshot(deviceId: string, signal?: AbortSignal): Promise<Record<string, unknown>> {
  const { data } = await apiClient.get<{ net_snapshot: Record<string, unknown> | null }>(
    `/connectors/${encodeURIComponent(deviceId)}/net-snapshot`, { signal, skipGlobalErrorToast: true },
  );
  if (typeof data?.net_snapshot !== "object") throw new Error("网络快照响应格式异常");
  return data.net_snapshot ?? {};
}

export interface CoverageInterval {
  from_ms: number | null;
  to_ms: number | null;
  reason?: string | null;
  open?: boolean;
}

export interface SourceCoverage {
  source: string;
  state: string;
  freshness: string;
  data_age_ms: number | null;
  last_success_at_ms: number | null;
  work_state?: "active" | "paused" | "limited" | "verifying" | "degraded" | null;
  last_work_success_at_ms?: number | null;
  last_recovered_at_ms?: number | null;
  last_accepted_at_ms: number | null;
  last_gap: CoverageInterval | null;
  last_queue_drop: CoverageInterval | null;
  queue_dropped_total: number | null;
}

export interface HapRotation {
  target_ms: number;
  oldest_ms: number;
  peak_ms: number;
  waiting: number;
  overdue: number;
  never_admitted: number;
}

export interface FileWatchCoverage {
  available: boolean | null;
  sampled_at_ms: number | null;
  watch_limit: number | null;
  extended_watch_limit: number | null;
  last_patrol_ms?: number | null;
  next_patrol_ms?: number | null;
  invisible_roots?: string[];
  sampling_paused?: boolean | null;
  extended_watches: number | null;
  hap_reclaims?: number | null;
  loan_returns?: number | null;
  hap_users?: {
    user_id: string;
    observed_apps: number;
    branches?: number;
    watched_branches?: number;
    ordinary_directories?: number;
    watched_ordinary_directories?: number;
    patrol_quota_never_admitted?: number;
    patrol_quota_wait_ms?: number;
    patrol_rotation?: HapRotation;
    business_rotation?: HapRotation;
    watched_apps: number;
    observed_directories: number;
    watched_directories: number;
    business_directories: number;
    watched_business_directories: number;
    oldest_patrol_age_ms: number | null;
    uncovered_age_ms?: number;
    max_uncovered_ms?: number;
    business_quota?: number;
    business_denied?: number;
    business_missing?: number;
    business_failed?: number;
    business_pending?: number;
    last_business_recovery_ms?: number | null;
  }[];
  business_waits_omitted?: number | null;
  business_waits?: {
    user_id: string;
    app_id: number;
    directory_id: number;
    kind: string;
    state: "watched" | "recovered" | "quota" | "pending" | "missing" | "denied" | "failed";
    state_age_ms: number | null;
    uncovered_age_ms: number;
    max_uncovered_ms: number;
    app_uncovered_age_ms: number;
    app_max_uncovered_ms: number;
    recent_periods?: { state: "quota" | "denied" | "missing"; ended_ms: number; duration_ms: number }[];
    last_recovery_ms: number | null;
    error: number | null;
  }[];
  deferred_hap_scans?: number | null;
  pending_scans: number | null;
  truncated: boolean;
  roots: {
    root: string;
    status: string;
    open_error: number | null;
    watched_directories: number | null;
    watch_limit: number | null;
    depth_limit: number | null;
    generation?: number | null;
    borrow_limit?: number | null;
    borrowed?: number | null;
    observed_directories?: number | null;
    demand_complete?: boolean | null;
    label_state?: "expected" | "generic_el1" | "other" | "unverified" | null;
    label_error?: number | null;
    inventory_recheck_required?: boolean | null;
  }[];
  scopes: {
    root: string;
    user_id: string | null;
    entry: string | null;
    mount_id: number | null;
    device: number | null;
    watched_directories: number | null;
    max_watched_depth: number | null;
    watched_apps?: number;
    min_app_watches?: number;
    max_app_watches?: number;
  }[];
  last_failures: {
    root: string;
    entry: string | null;
    user_id: string | null;
    last_error: number;
    permission_denied: boolean;
  }[];
  canaries: {
    path: string;
    parent_watched: boolean | null;
    business?: boolean | null;
    seed_changed?: boolean | null;
    present: boolean | null;
    open_error: number | null;
  }[];
}

export interface AuditScope {
  file_enabled?: boolean | null;
  file_root?: string | null;
  image_root: string | null;
  image_enabled: boolean | null;
  exec_mmap_uid: number | null;
  exec_mmap_enabled: boolean | null;
  ptrace_attach: boolean | null;
  architectures: string[];
}

export interface AuditInterval extends CoverageInterval {
  state: string;
  error: number | null;
  window_ms: number | null;
  records_per_second: number | null;
  requested: AuditScope | null;
  effective: AuditScope | null;
}

interface IngestMetrics {
  recent_count: number;
  recent_realtime_count: number;
  recent_untrusted_count: number;
  recent_replay_count: number;
  recent_p95_event_to_commit_ms: number | null;
  last_soc_ingest_ms: number | null;
  recent_max_replay_age_ms: number | null;
  rule_only_total: number;
}

interface DeliveryMetrics {
  alert_ingest?: IngestMetrics;
  detection_counts?: { rules: number; indicators: number } | null;
}

export interface CollectionCoverage extends DeliveryMetrics {
  sampled_at_ms: number | null;
  received_at_ms: number | null;
  heartbeat_freshness: string;
  collector_unavailable?: boolean;
  clock_untrusted: boolean;
  sources_truncated: boolean;
  sources: SourceCoverage[];
  file_watch: FileWatchCoverage | null;
  audit_activity: {
    sampled_at_ms: number | null;
    wire?: {
      received: number;
      legacy_unicast: number;
      standard: number;
      invalid: number;
      truncated: number;
      sender_rejected: number;
      serial_records: number | null;
      invalid_records: number | null;
    } | null;
    current: AuditInterval;
    recent_intervals: AuditInterval[];
    older_intervals_omitted: number;
  } | null;
  uplink_gap: CoverageInterval | null;
  uplink_gap_reports?: Partial<Record<"active" | "pending" | "confirmed" | "rejected" | "unknown",
    CoverageInterval & {
      counts?: Record<string, number>; ack_at_ms?: number;
      gap_rejections?: Record<string, number>;
      gap_requeued?: Record<string, number>;
      boot_id?: string; process_observer_id?: string;
      loss_origin?: "multiple" | "capacity_exceeded" | "identity_unavailable" | "legacy_unknown";
    }>>;
  uplink_rejected?: Record<string, number>;
  uplink_loss_unacked?: boolean;
  uplink_loss_counts?: Record<string, number>;
  uplink_busy?: boolean;
  uplink_unavailable?: boolean;
  uplink_gap_storage?: {
    primary_rows: number;
    primary_bytes: number;
    journal_rows: number;
    journal_bytes: number;
    journal_row_limit: number;
    journal_byte_limit: number;
    evidence_rows?: number;
    evidence_row_limit?: number;
    evidence_bytes?: number;
    evidence_byte_limit?: number;
    stored: number;
    full: number;
    duplicates: number;
  } | null;
  uplink_last_disk_sample_ms?: number | null;
  uplink_last_disk_ages?: Record<string, number | null>;
  uplink_lanes: {
    lane: string;
    disk_pending: boolean | null;
    memory_pending: boolean | null;
    oldest_pending_age_ms: number | null;
  }[];
}

export interface CollectorGap {
  id: string;
  source: "KERNEL_INOTIFY" | "KERNEL_AUDIT";
  reason: string;
  recorded_ms: number | null;
  reported_ms: number | null;
  from_ms: number | null;
  to_ms: number | null;
  count?: number;
  unit?: string;
  lost_count_known?: boolean;
  legacy?: boolean;
  legacy_reported?: number;
  pressure?: number;
  capacity?: number;
  root?: string;
  directory?: string;
  generation?: number | null;
  operation?: string | null;
  error?: number | null;
  permission_denied?: boolean;
  location_truncated: boolean;
  state?: "opened" | "ongoing" | "changed" | "recovered";
  locations?: number;
  user_id?: string | null;
  samples?: string[];
  previous_error?: number | null;
  first_failure_ms?: number;
  last_failure_ms?: number;
  attempts?: number;
}

export interface CollectorGapView {
  items: CollectorGap[];
  truncated_sources: string[];
  limit_per_source: number;
}

export async function getCollectorGaps(deviceId: string, signal?: AbortSignal): Promise<CollectorGapView> {
  const { data } = await apiClient.get<CollectorGapView>(
    `/connectors/${encodeURIComponent(deviceId)}/collector-gaps`,
    { signal, skipGlobalErrorToast: true },
  );
  if (!Array.isArray(data?.items) || !Array.isArray(data.truncated_sources)
      || !Number.isSafeInteger(data.limit_per_source)
      || data.items.some((item) => !item || typeof item.id !== "string" || typeof item.reason !== "string")) {
    throw new Error("采集缺口响应格式异常");
  }
  return data;
}

export async function getCollectionCoverage(deviceId: string, signal?: AbortSignal): Promise<CollectionCoverage | null> {
  const { data } = await apiClient.get<DeliveryMetrics & { coverage_view: CollectionCoverage | null }>(
    `/connectors/${encodeURIComponent(deviceId)}/collection-coverage`,
    { signal, skipGlobalErrorToast: true },
  );
  const view = data?.coverage_view;
  if (view !== null && (!Array.isArray(view?.sources) || !Array.isArray(view?.uplink_lanes))) {
    throw new Error("采集覆盖响应格式异常");
  }
  return view && { ...view, alert_ingest: data.alert_ingest, detection_counts: data.detection_counts };
}

export interface TelemetryStatus {
  status: string;
  exact: boolean;
  sampled_at: string;
  read_mode: string;
  bucket_count: number;
  backfill: {
    state: string;
    processed_count: number | null;
    unstamped_count: number;
    updated_at?: string | null;
  };
  dirty: {
    bucket_count: number;
    oldest_at?: string | null;
    oldest_age_ms?: number | null;
  };
}

export async function getTelemetryStatus(signal?: AbortSignal): Promise<TelemetryStatus> {
  const { data } = await apiClient.get<TelemetryStatus>("/events/telemetry-status", {
    signal,
    skipGlobalErrorToast: true,
  });
  return data;
}

export async function getReceipts(deviceId: string, cursor?: string) {
  const { data } = await apiClient.get<{receipts: ReceiptItem[]; total: number; first: string; next: string | null}>(
    `/connectors/${encodeURIComponent(deviceId)}/receipts`, { params: { limit: 20, cursor } });
  return data;
}

export async function getVerification(
  deviceId: string,
  params: { command_id?: string; event_id?: string },
): Promise<VerificationResult> {
  const { data } = await apiClient.get(`/connectors/${encodeURIComponent(deviceId)}/verification`, {
    params,
  });
  return data as VerificationResult;
}

export async function downloadProbeEvidence(
  deviceId: string, commandId: string, artifactId: string, expectedDigest: string,
): Promise<void> {
  const { data, headers } = await apiClient.post<Blob>(
    `/connectors/${encodeURIComponent(deviceId)}/receipts/${encodeURIComponent(commandId)}/artifacts/${encodeURIComponent(artifactId)}/download`,
    undefined,
    { responseType: "blob" },
  );
  if (headers["x-evidence-sha256"] !== expectedDigest) {
    throw new Error("下载响应的 SHA-256 与回执不一致");
  }
  if (!globalThis.crypto?.subtle) throw new Error("当前环境无法校验证据摘要");
  {
    const digest = await globalThis.crypto.subtle.digest("SHA-256", await data.arrayBuffer());
    const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
    if (hex !== expectedDigest) throw new Error("下载文件的 SHA-256 校验失败");
  }
  const url = URL.createObjectURL(data);
  const link = document.createElement("a");
  link.href = url;
  const copyId = headers["x-evidence-download-id"];
  const suffix = typeof copyId === "string" && /^[0-9a-f]{32}$/.test(copyId) ? `-${copyId}` : "";
  link.download = `edr-evidence-${artifactId}${suffix}.bin`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function changeEvidenceCustody(deviceId: string, artifact: string, hold?: boolean, downloadId?: string) {
  const route = hold === undefined ? "handoff" : "legal-hold";
  await apiClient.post(
    `/connectors/${encodeURIComponent(deviceId)}/evidence/${encodeURIComponent(artifact)}/${route}`,
    undefined, { params: hold === undefined ? { download_id: downloadId } : { hold } },
  );
}

export async function exportEvidenceManifest() {
  const { data } = await apiClient.get("/connectors/evidence-manifest");
  const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = "evidence-manifest.json";
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  return data.space.warning as boolean;
}
