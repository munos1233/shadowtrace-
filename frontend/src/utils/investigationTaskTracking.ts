import type { InvestigationCapability } from "../services/eventApi";
import type { InvestigateResponse, InvestigationMode, InvestigationTrack, TaskResponse } from "../types/event";

const TERMINAL_TASK_STATES = new Set(["SUCCESS", "FAILURE", "SKIPPED", "UNKNOWN"]);
const INTENT_STATES: Record<TaskResponse["intent_status"], TaskResponse["state"]> = {
  pending: "PENDING", claimed: "PENDING", enqueued: "PENDING", started: "STARTED",
  retry: "RETRY", terminal: "SUCCESS", dead: "FAILURE", skipped: "SKIPPED",
};

export function normalizeTaskState(state: string): string {
  return (state || "PENDING").trim().toUpperCase();
}

export function isTerminalTaskState(state: string): boolean {
  return TERMINAL_TASK_STATES.has(normalizeTaskState(state));
}

export function shouldAcceptTaskStateUpdate(currentState: string, nextState: string): boolean {
  const current = normalizeTaskState(currentState);
  const next = normalizeTaskState(nextState);
  if (current === next || isTerminalTaskState(current)) return false;
  return !(current === "STARTED" && next === "PENDING");
}

export function isCeleryTaskMode(taskMode?: string | null): boolean {
  return (taskMode ?? "").trim().toLowerCase() === "celery";
}

export function labelTaskState(state: string): string {
  switch (normalizeTaskState(state)) {
    case "PENDING": return "排队中";
    case "STARTED": return "执行中";
    case "RETRY": return "等待重试";
    case "SUCCESS": return "已完成";
    case "FAILURE": return "失败";
    case "SKIPPED": return "已跳过";
    default: return "状态未知";
  }
}

const validId = (id: unknown): id is string =>
  typeof id === "string" && id.length <= 256 && id !== "" && id === id.trim();

export function validTask(task: TaskResponse, eventId: string): task is TaskResponse & {task_mode: InvestigationMode} {
  return task?.event_id === eventId && validId(task.task_id) && validId(task.intent_id) &&
    Number.isSafeInteger(task.revision) && task.revision > 0 &&
    (task.task_mode === "celery" || task.task_mode === "background") &&
    validId(task.event_status) && Object.prototype.hasOwnProperty.call(INTENT_STATES, task.intent_status) &&
    INTENT_STATES[task.intent_status] === task.state;
}

const queryLabels: Record<string, string> = {
  query_account_login: "账号登录", query_file_access: "文件访问", query_network_flow: "网络流量",
  query_edr_process: "进程", query_dns: "DNS", query_asset_info: "资产", query_threat_intel: "威胁情报",
};

export function queryNames(names?: string[]) {
  return names?.map(name => queryLabels[name] ?? name).join("、") || "无";
}

export function completeCoverage(data: InvestigationCapability) {
  const { available_queries: available, required_queries: required, missing_queries: missing } = data;
  return data.evidence_mode === (data.simulated ? "simulated" : "active") &&
    Array.isArray(available) && available.length > 0 && Array.isArray(missing) && !missing.length &&
    Array.isArray(required) && required.every(name => available.includes(name));
}

export function validCapability(data: InvestigationCapability, eventId: string): data is InvestigationCapability & {
  active_task: (TaskResponse & {task_mode: InvestigationMode}) | null
} {
  return data?.event_id === eventId &&
    (data.task_mode === "celery" || data.task_mode === "background") &&
    Number.isSafeInteger(data.evidence_version) && data.evidence_version > 0 &&
    validId(data.policy_version) && typeof data.can_analyze === "boolean" &&
    [data.available_queries, data.required_queries, data.missing_queries].every(
      names => names === undefined || (Array.isArray(names) && names.every(validId)),
    ) &&
    data.can_review_evidence === true && typeof data.can_propose_response === "boolean" &&
    Array.isArray(data.disabled_reasons) && data.disabled_reasons.every(reason => typeof reason === "string") &&
    (data.active_task === null || (validTask(data.active_task, eventId) &&
      !isTerminalTaskState(data.active_task.state)));
}

export function acceptedTask(data: InvestigateResponse | null, eventId: string): InvestigationTrack | null {
  if (!data || data.event_id !== eventId || !validId(data.task_id) ||
      (data.task_mode !== "celery" && data.task_mode !== "background") ||
      !Number.isSafeInteger(data.revision) || data.revision < 1 ||
      (!validId(data.intent_id) && !(data.task_mode === "celery" && data.intent_id === null))) return null;
  // 受理回执中的事件状态可能早于已到达的状态通知，不能用它覆盖页面上的业务状态。
  return {
    event_id: eventId, task_id: data.task_id, intent_id: data.intent_id, revision: data.revision,
    task_mode: data.task_mode, state: "PENDING",
  };
}
