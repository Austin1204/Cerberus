export type Role = "SOC Analyst" | "Approver / SOC Lead" | "Administrator" | "Management";

export interface AuthUser {
  username: string;
  role: Role;
}

export interface AlertItem {
  alert_id: number;
  event_id: number;
  timestamp: string;
  source: string;
  method: string;
  score: number;
  status: string;
}

export interface IncidentItem {
  incident_id: number;
  alert_id: number;
  timestamp: string;
  source: string;
  explanation: string;
  risk_score: number;
  status: string;
}

export interface ResponseActionItem {
  action_id: number;
  incident_id: number;
  action_type: string;
  status: string;
  policy_decision: string;
}

export interface ChatReference {
  id: string;
  source: string;
  provenance: { file?: string; record_id?: string };
  reliability: number;
}

export interface ChatResponse {
  answer: string;
  model: string | null;
  references: ChatReference[];
}

export interface AnalyticsSummary {
  events_count: number;
  alerts_count: number;
  incidents_count: number;
  actions_count: number;
  verified_actions_count: number;
  mttr_seconds: number | null;
}

export interface EvidenceItem {
  evidence_id: number;
  ref_type: string;
  ref_id: string;
}

export interface IncidentDetail extends IncidentItem {
  evidence: EvidenceItem[];
}

export interface AssetItem {
  asset_id: number;
  name: string;
  type: string;
  criticality: number;
}

export interface PolicyRuleItem {
  policy_id: number;
  action_type: string;
  max_auto_risk: number;
  deny_above: number;
  enabled: boolean;
}

export interface AuditEntryItem {
  entry_id: number;
  actor: string;
  action: string;
  timestamp: string;
  prev_hash: string;
  hash: string;
}

export interface UserItem {
  user_id: number;
  username: string;
  role: Role;
}
