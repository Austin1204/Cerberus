export type Role = "SOC Analyst" | "Approver / SOC Lead" | "Administrator" | "Management";

export interface AlertSummary {
  alert_id: number;
  method: string;
  score: number;
  status: string;
}

export interface IncidentSummary {
  incident_id: number;
  alert_id: number;
  explanation: string;
  risk_score: number;
  status: string;
}
