import { useEffect, useState } from "react";
import { getAnalyticsSummary } from "../api/client";
import type { AnalyticsSummary } from "../types";

export default function AnalyticsPage() {
  const [summary, setSummary] = useState<AnalyticsSummary | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    getAnalyticsSummary()
      .then(setSummary)
      .catch((err) => setError(err instanceof Error ? err.message : "Failed to load analytics"));
  }, []);

  const verificationRate =
    summary && summary.actions_count > 0
      ? Math.round((summary.verified_actions_count / summary.actions_count) * 100)
      : 0;

  return (
    <section>
      <h1>Analytics &amp; Reports</h1>
      {error && <div className="error-banner">{error}</div>}
      <div className="grid">
        <div className="card">
          <div className="metric-value">{summary?.events_count ?? 0}</div>
          <div className="metric-label">Total Telemetry Events</div>
        </div>
        <div className="card">
          <div className="metric-value">{summary?.alerts_count ?? 0}</div>
          <div className="metric-label">Total Alerts</div>
        </div>
        <div className="card">
          <div className="metric-value">{summary?.incidents_count ?? 0}</div>
          <div className="metric-label">Total Incidents</div>
        </div>
        <div className="card">
          <div className="metric-value">
            {summary?.mttr_seconds != null ? `${summary.mttr_seconds}s` : "—"}
          </div>
          <div className="metric-label">Mean Time to Respond (MTTR)</div>
        </div>
        <div className="card">
          <div className="metric-value">{verificationRate}%</div>
          <div className="metric-label">Closed-Loop Verification Rate</div>
        </div>
      </div>
    </section>
  );
}
