import { AlertTriangle } from "lucide-react";
import type { AlertItem } from "../api/types";

interface AlertsTableProps {
  alerts: AlertItem[];
  loading: boolean;
  error: string | null;
}

function formatTimestamp(ts: string): string {
  const parsed = new Date(ts);
  if (Number.isNaN(parsed.getTime())) {
    return ts;
  }
  return parsed.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function getSeverityClass(severity: string): string {
  const normalized = severity.toLowerCase();
  if (normalized === "critical") {
    return "severity-critical";
  }
  if (normalized === "high") {
    return "severity-high";
  }
  if (normalized === "medium") {
    return "severity-medium";
  }
  return "severity-neutral";
}

/** Table displaying the latest 20 security alerts from GET /alerts?limit=20. */
export function AlertsTable({ alerts, loading, error }: AlertsTableProps) {
  return (
    <section className="table-panel" aria-labelledby="alerts-table-heading">
      <div className="chart-header">
        <div>
          <h2 id="alerts-table-heading" className="chart-title">
            Latest Security Alerts
          </h2>
          <p className="chart-subtitle">
            Most recent flagged and auto-blocked events (up to 20 alerts)
          </p>
        </div>
        <span className="chart-badge">
          <AlertTriangle size={14} />
          <span>{alerts.length} shown</span>
        </span>
      </div>

      {error && (
        <div className="table-error" role="alert">
          Unable to refresh alerts: {error}
        </div>
      )}

      {loading && alerts.length === 0 ? (
        <div className="chart-empty" role="status">
          Loading latest alerts from backend...
        </div>
      ) : alerts.length === 0 ? (
        <div className="chart-empty" role="status">
          {error
            ? "Alerts are currently unavailable while the backend is unreachable."
            : "No security alerts recorded yet. Flagged or blocked attack flows will appear here."}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="soc-table">
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Source IP</th>
                <th scope="col">Attack Type</th>
                <th scope="col">Confidence</th>
                <th scope="col">Severity</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {alerts.map((alert) => (
                <tr key={alert.id}>
                  <td className="mono-cell" title={alert.ts}>
                    {formatTimestamp(alert.ts)}
                  </td>
                  <td className="mono-cell">{alert.src_ip}</td>
                  <td>
                    <span className="attack-badge">{alert.attack_type}</span>
                  </td>
                  <td className="mono-cell">
                    {(alert.confidence * 100).toFixed(1)}%
                  </td>
                  <td>
                    <span
                      className={`severity-badge ${getSeverityClass(
                        alert.severity
                      )}`}
                    >
                      {alert.severity}
                    </span>
                  </td>
                  <td>
                    <span className="status-badge">{alert.status}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
