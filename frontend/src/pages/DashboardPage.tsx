import { FormEvent, useEffect, useState } from "react";
import { getAlerts, getAnalyticsSummary, ingestEvent } from "../api/client";
import type { AlertItem, AnalyticsSummary, AuthUser } from "../types";

export default function DashboardPage({ user }: { user: AuthUser }) {
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [srcIp, setSrcIp] = useState("185.220.101.45");
  const [host, setHost] = useState("srv-auth-01");
  const [failedAttempts, setFailedAttempts] = useState(12);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const loadData = async () => {
    try {
      const [s, a] = await Promise.all([getAnalyticsSummary(), getAlerts()]);
      setSummary(s);
      setAlerts(a.items.slice(0, 5));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard");
    }
  };

  useEffect(() => {
    void loadData();
  }, []);

  const handleIngest = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setStatusMsg(null);
    try {
      const res = await ingestEvent({
        source: "soc-dashboard-simulator",
        event_type: "auth_failure",
        severity: "high",
        payload: { src_ip: srcIp, host, failed_attempts: Number(failedAttempts) },
      });
      setStatusMsg(
        `Ingested ${res.ingested_count} event(s), alerts created: ${res.alerts_created}`
      );
      await loadData();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Ingestion failed");
    }
  };

  return (
    <section>
      <h1>SOC Dashboard</h1>
      {error && <div className="error-banner">{error}</div>}
      {statusMsg && <div className="card"><span className="badge ok">{statusMsg}</span></div>}

      <div className="grid">
        <div className="card">
          <div className="metric-value">{summary?.events_count ?? "—"}</div>
          <div className="metric-label">Events Ingested</div>
        </div>
        <div className="card">
          <div className="metric-value">{summary?.alerts_count ?? "—"}</div>
          <div className="metric-label">Alerts Generated</div>
        </div>
        <div className="card">
          <div className="metric-value">{summary?.incidents_count ?? "—"}</div>
          <div className="metric-label">Incidents Investigated</div>
        </div>
        <div className="card">
          <div className="metric-value">{summary?.verified_actions_count ?? "—"}</div>
          <div className="metric-label">Verified Remediations</div>
        </div>
      </div>

      {(user.role === "SOC Analyst" || user.role === "Administrator") && (
        <div className="card">
          <h3>Simulate Telemetry Ingestion</h3>
          <form onSubmit={handleIngest} className="row">
            <input value={srcIp} onChange={(e) => setSrcIp(e.target.value)} placeholder="Source IP" />
            <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="Host" />
            <input
              type="number"
              value={failedAttempts}
              onChange={(e) => setFailedAttempts(Number(e.target.value))}
              style={{ width: 110 }}
            />
            <button type="submit">Ingest &amp; Detect</button>
          </form>
        </div>
      )}

      <div className="card">
        <h3>Recent Alerts</h3>
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Source</th>
              <th>Method</th>
              <th>Score</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {alerts.map((a) => (
              <tr key={a.alert_id}>
                <td>#{a.alert_id}</td>
                <td>{a.source}</td>
                <td><span className="badge">{a.method}</span></td>
                <td>{a.score}</td>
                <td><span className="badge warn">{a.status}</span></td>
              </tr>
            ))}
            {alerts.length === 0 && (
              <tr><td colSpan={5} style={{ color: "var(--muted)" }}>No alerts yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
}
