import apiClient from "./apiClient";

export interface AccessSnapshot {
  subject: string;
  tenant_id: string | null;
  scoped: boolean;
  pages: {
    events: boolean;
    incidents: boolean;
    approvals: boolean;
    fleet: boolean;
    commands: boolean;
    tools_audit: boolean;
    knowledge: boolean;
    governance: boolean;
    dashboard: boolean;
    ops: boolean;
  };
}

export function getAccess() {
  return apiClient.get<AccessSnapshot>("/access", { skipGlobalErrorToast: true });
}
