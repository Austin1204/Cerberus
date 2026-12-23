import type {
  AlertItem,
  AnalyticsSummary,
  AssetItem,
  AuditEntryItem,
  AuthUser,
  ChatResponse,
  IncidentDetail,
  IncidentItem,
  PolicyRuleItem,
  ResponseActionItem,
  Role,
  UserItem,
} from "../types";

const API_BASE = "/api/v1";

export function getStoredUser(): AuthUser | null {
  const raw = localStorage.getItem("cerberus_user");
  if (!raw) return null;
  try {
    return JSON.parse(raw) as AuthUser;
  } catch {
    return null;
  }
}

export function clearAuth(): void {
  localStorage.removeItem("cerberus_jwt");
  localStorage.removeItem("cerberus_user");
}

export async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = localStorage.getItem("cerberus_jwt");
  const headers = new Headers(options.headers);
  headers.set("Content-Type", "application/json");
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const response = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const errBody = (await response.json()) as { detail?: string };
      if (errBody.detail) detail = errBody.detail;
    } catch {
      // ignore non-JSON error body
    }
    throw new Error(detail);
  }
  return response.json() as Promise<T>;
}

export async function login(username: string, password: string): Promise<AuthUser> {
  const res = await apiFetch<{ access_token: string; username: string; role: Role }>(
    "/auth/login",
    {
      method: "POST",
      body: JSON.stringify({ username, password }),
    }
  );
  localStorage.setItem("cerberus_jwt", res.access_token);
  const user: AuthUser = { username: res.username, role: res.role };
  localStorage.setItem("cerberus_user", JSON.stringify(user));
  return user;
}

export const getAnalyticsSummary = () => apiFetch<AnalyticsSummary>("/analytics/summary");
export const getAlerts = () => apiFetch<{ items: AlertItem[]; count: number }>("/alerts");
export const getIncidents = () => apiFetch<{ items: IncidentItem[]; count: number }>("/incidents");
export const getIncidentDetail = (incidentId: number) => apiFetch<IncidentDetail>(`/incidents/${incidentId}`);
export const getActions = () => apiFetch<{ items: ResponseActionItem[]; count: number }>("/actions");

export const ingestEvent = (record: Record<string, unknown>) =>
  apiFetch<{ ingested_count: number; quarantined_count: number; alerts_created: number; alert_ids: number[] }>(
    "/ingestion/events",
    { method: "POST", body: JSON.stringify(record) }
  );

export const investigateAlert = (alertId: number) =>
  apiFetch<{ incident_id: number; action_id: number; policy_decision: string }>(
    `/incidents/${alertId}/investigate`,
    { method: "POST" }
  );

export const approveAction = (actionId: number) =>
  apiFetch<{ decision: string; verification: { outcome: string } }>(
    `/actions/${actionId}/approve`,
    { method: "POST" }
  );

export const rejectAction = (actionId: number) =>
  apiFetch<{ decision: string }>(`/actions/${actionId}/reject`, { method: "POST" });

export const sendChatQuery = (query: string) =>
  apiFetch<ChatResponse>("/chat", { method: "POST", body: JSON.stringify({ query }) });

export const getUsers = () => apiFetch<{ items: UserItem[]; count: number }>("/admin/users");
export const createUser = (username: string, password: string, role: Role) =>
  apiFetch<UserItem>("/admin/users", {
    method: "POST",
    body: JSON.stringify({ username, password, role }),
  });

export const getAuditEntries = () => apiFetch<{ items: AuditEntryItem[]; count: number }>("/admin/audit");
export const verifyAuditChain = () =>
  apiFetch<{ valid: boolean; broken_at_entry_id: number | null }>("/admin/audit/verify", {
    method: "POST",
  });

export const getAssets = () => apiFetch<{ items: AssetItem[]; count: number }>("/admin/assets");
export const upsertAsset = (name: string, type: string, criticality: number) =>
  apiFetch<AssetItem>("/admin/assets", {
    method: "POST",
    body: JSON.stringify({ name, type, criticality }),
  });

export const getPolicies = () => apiFetch<{ items: PolicyRuleItem[]; count: number }>("/admin/policies");
export const upsertPolicy = (action_type: string, max_auto_risk: number, deny_above: number, enabled: boolean) =>
  apiFetch<PolicyRuleItem>("/admin/policies", {
    method: "POST",
    body: JSON.stringify({ action_type, max_auto_risk, deny_above, enabled }),
  });
