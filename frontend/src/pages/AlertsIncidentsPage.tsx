import { useEffect, useState } from "react";
import {
  approveAction,
  getActions,
  getAlerts,
  getIncidentDetail,
  getIncidents,
  investigateAlert,
  rejectAction,
} from "../api/client";
import type { AlertItem, AuthUser, IncidentDetail, IncidentItem, ResponseActionItem } from "../types";

export default function AlertsIncidentsPage({ user }: { user: AuthUser }) {
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [actions, setActions] = useState<ResponseActionItem[]>([]);
  const [selectedIncident, setSelectedIncident] = useState<IncidentDetail | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);

  const canInvestigate = user.role === "SOC Analyst" || user.role === "Approver / SOC Lead" || user.role === "Administrator";
  const canApprove = user.role === "Approver / SOC Lead";

  const refresh = async () => {
    try {
      const [al, inc, act] = await Promise.all([getAlerts(), getIncidents(), getActions()]);
      setAlerts(al.items);
      setIncidents(inc.items);
      setActions(act.items);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load alerts & incidents");
    }
  };

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => void refresh(), 15000);
    return () => clearInterval(timer);
  }, []);

  const handleInvestigate = async (alertId: number) => {
    setBusyId(alertId);
    setError(null);
    try {
      await investigateAlert(alertId);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Investigation failed");
    } finally {
      setBusyId(null);
    }
  };

  const handleInspect = async (incidentId: number) => {
    setError(null);
    try {
      setSelectedIncident(await getIncidentDetail(incidentId));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load evidence");
    }
  };

  const handleDecision = async (actionId: number, approve: boolean) => {
    setBusyId(actionId);
    setError(null);
    try {
      if (approve) await approveAction(actionId);
      else await rejectAction(actionId);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Decision failed");
    } finally {
      setBusyId(null);
    }
  };

  return (
    <section>
      <div className="row" style={{ justifyContent: "space-between", marginBottom: "1rem" }}>
        <h1 style={{ margin: 0 }}>Alerts, Incidents &amp; HITL Approvals</h1>
        <button className="secondary" onClick={() => void refresh()}>Refresh Now</button>
      </div>
      {error && <div className="error-banner">{error}</div>}

      <div className="card">
        <h3>Alerts</h3>
        <table>
          <thead>
            <tr><th>ID</th><th>Source</th><th>Method</th><th>Score</th><th>Status</th><th>Action</th></tr>
          </thead>
          <tbody>
            {alerts.map((a) => (
              <tr key={a.alert_id}>
                <td>#{a.alert_id}</td>
                <td>{a.source}</td>
                <td>{a.method}</td>
                <td>{a.score}</td>
                <td><span className="badge">{a.status}</span></td>
                <td>
                  {canInvestigate && (
                    <button disabled={busyId === a.alert_id} onClick={() => handleInvestigate(a.alert_id)}>
                      Investigate
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h3>Investigated Incidents</h3>
        <table>
          <thead>
            <tr><th>ID</th><th>Alert</th><th>Risk Score</th><th>Status</th><th>Explanation</th><th>Evidence</th></tr>
          </thead>
          <tbody>
            {incidents.map((i) => (
              <tr key={i.incident_id}>
                <td>#{i.incident_id}</td>
                <td>#{i.alert_id}</td>
                <td>{i.risk_score}</td>
                <td><span className="badge">{i.status}</span></td>
                <td>{i.explanation}</td>
                <td>
                  <button className="secondary" onClick={() => handleInspect(i.incident_id)}>
                    Inspect
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selectedIncident && (
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between" }}>
            <h3 style={{ margin: 0 }}>Evidence Chain for Incident #{selectedIncident.incident_id}</h3>
            <button className="secondary" onClick={() => setSelectedIncident(null)}>Close</button>
          </div>
          <ul>
            {selectedIncident.evidence.map((ev) => (
              <li key={ev.evidence_id}>
                <span className="badge">{ev.ref_type}</span> <span className="mono">{ev.ref_id}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className="card">
        <h3>Proposed Response Actions</h3>
        <table>
          <thead>
            <tr><th>ID</th><th>Incident</th><th>Action</th><th>Policy Decision</th><th>Status</th><th>HITL Control</th></tr>
          </thead>
          <tbody>
            {actions.map((act) => (
              <tr key={act.action_id}>
                <td>#{act.action_id}</td>
                <td>#{act.incident_id}</td>
                <td className="mono">{act.action_type}</td>
                <td><span className="badge warn">{act.policy_decision}</span></td>
                <td><span className="badge">{act.status}</span></td>
                <td className="row">
                  {canApprove && act.policy_decision === "require_approval" && act.status === "awaiting_approval" && (
                    <>
                      <button className="success" disabled={busyId === act.action_id} onClick={() => handleDecision(act.action_id, true)}>
                        Approve
                      </button>
                      <button className="danger" disabled={busyId === act.action_id} onClick={() => handleDecision(act.action_id, false)}>
                        Reject
                      </button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
