import { AlertTriangle } from "lucide-react";
import type { AlertItem } from "../api/types";

interface AlertsTableProps {
  alerts: AlertItem[];
  loading: boolean;
  error: string | null;
  searchQuery?: string;
  limitHint?: number;
}

function formatTimestamp(ts: string): string {
  const parsed = new Date(ts);
  if (Number.isNaN(parsed.getTime())) {
    return ts;
  }
  return parsed.toLocaleString(undefined, {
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
  if (normalized === "low") {
    return "severity-low";
  }
  return "severity-neutral";
}

function getSourceClass(source: string | null | undefined): string {
  if (source === "Both") {
    return "is-both";
  }
  if (source === "Autoencoder") {
    return "is-ae";
  }
  if (source === "Random Forest") {
    return "is-rf";
  }
  return "is-legacy";
}

/** Table displaying recent alerts with classification vs. Autoencoder anomaly metadata. */
export function AlertsTable({
  alerts,
  loading,
  error,
  searchQuery = "",
  limitHint,
}: AlertsTableProps) {
  const visibleAlerts = limitHint ? alerts.slice(0, limitHint) : alerts;

  return (
    <section className="panel" aria-labelledby="alerts-table-heading">
      <div className="panel-header">
        <div>
          <h2 id="alerts-table-heading" className="panel-title">
            Recent Alerts
          </h2>
          <p className="panel-subtitle">
            Classified attacks vs. unusual-but-unconfirmed Autoencoder anomalies
          </p>
        </div>
        <span className="panel-badge">
          <AlertTriangle size={13} />
          <span>
            {searchQuery.trim()
              ? `${visibleAlerts.length} matching`
              : `${visibleAlerts.length} shown`}
          </span>
        </span>
      </div>

      {error && (
        <div className="table-error" role="alert">
          Unable to refresh alerts: {error}
        </div>
      )}

      {loading && alerts.length === 0 ? (
        <div className="panel-empty" role="status">
          Loading latest alerts from backend...
        </div>
      ) : visibleAlerts.length === 0 ? (
        <div className="panel-empty" role="status">
          {error
            ? "Alerts are currently unavailable while the backend is unreachable."
            : searchQuery.trim()
              ? `No recent alerts match "${searchQuery.trim()}".`
              : "No security alerts recorded yet. Flagged or blocked flows will appear here."}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="soc-table">
            <thead>
              <tr>
                <th scope="col">Timestamp</th>
                <th scope="col">Classification</th>
                <th scope="col">Source IP</th>
                <th scope="col">Confidence</th>
                <th scope="col">Anomaly MSE</th>
                <th scope="col">Detection Source</th>
                <th scope="col">Severity</th>
                <th scope="col">Status</th>
              </tr>
            </thead>
            <tbody>
              {visibleAlerts.map((alert) => {
                const isUnconfirmed =
                  alert.detection_source === "Autoencoder" ||
                  alert.attack_type === "Suspicious Anomaly";
                const sourceLabel = alert.detection_source || "Random Forest";
                const anomalyText =
                  alert.anomaly_score !== null && alert.anomaly_score !== undefined
                    ? alert.anomaly_score.toFixed(4)
                    : "—";

                return (
                  <tr
                    key={alert.id}
                    title={alert.detection_reason || alert.detection_status || undefined}
                  >
                    <td className="mono-cell" title={alert.ts}>
                      {formatTimestamp(alert.ts)}
                    </td>
                    <td>
                      <span
                        className={`attack-badge${
                          isUnconfirmed ? " is-unconfirmed" : ""
                        }`}
                      >
                        {isUnconfirmed ? "Unconfirmed Anomaly" : alert.attack_type}
                      </span>
                    </td>
                    <td className="mono-cell">{alert.src_ip}</td>
                    <td className="mono-cell">
                      {(alert.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="mono-cell">{anomalyText}</td>
                    <td>
                      <span
                        className={`source-badge ${getSourceClass(
                          alert.detection_source
                        )}`}
                      >
                        {sourceLabel}
                      </span>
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
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
