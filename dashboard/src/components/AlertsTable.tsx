import {
  AlertTriangle,
  ClipboardCheck,
  ExternalLink,
  ShieldBan,
  Sparkles,
  Unlock,
} from "lucide-react";
import type { AlertItem } from "../api/types";

interface AlertsTableProps {
  alerts: AlertItem[];
  loading: boolean;
  error: string | null;
  searchQuery?: string;
  limitHint?: number;
  blockedIps?: Set<string>;
  pendingApprovalByIp?: Map<string, number>;
  busyIp?: string | null;
  explainingAlertId?: number | null;
  proposingAlertId?: number | null;
  onExplain?: (alert: AlertItem) => void;
  onProposeBlock?: (alert: AlertItem) => Promise<void>;
  onOpenApproval?: (approvalId: number) => void;
  onBlock?: (ip: string, reason: string) => Promise<void>;
  onUnblock?: (ip: string) => Promise<void>;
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

/** Table displaying recent alerts with hybrid metadata and quick Block / Unblock controls. */
export function AlertsTable({
  alerts,
  loading,
  error,
  searchQuery = "",
  limitHint,
  blockedIps,
  pendingApprovalByIp,
  busyIp = null,
  explainingAlertId = null,
  proposingAlertId = null,
  onExplain,
  onProposeBlock,
  onOpenApproval,
  onBlock,
  onUnblock,
}: AlertsTableProps) {
  const visibleAlerts = limitHint ? alerts.slice(0, limitHint) : alerts;
  const showActions = Boolean(
    (onBlock && onUnblock) || onExplain || onProposeBlock || onOpenApproval
  );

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
          <table className="soc-table is-compact">
            <thead>
              <tr>
                <th scope="col">Timestamp</th>
                <th scope="col">Classification</th>
                <th scope="col">Source IP</th>
                <th scope="col">Conf</th>
                <th scope="col">MSE</th>
                <th scope="col">Source</th>
                <th scope="col">Severity</th>
                <th scope="col">Status</th>
                {showActions && <th scope="col">Action</th>}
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
                const isBlocked = blockedIps?.has(alert.src_ip) ?? false;
                const pendingApprovalId = pendingApprovalByIp?.get(alert.src_ip);
                const isRowBusy = busyIp === alert.src_ip;
                const blockReason = isUnconfirmed
                  ? `Manual block: AE anomaly (MSE ${anomalyText})`
                  : `Manual block: ${alert.attack_type} (${(
                      alert.confidence * 100
                    ).toFixed(1)}%)`;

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
                    {showActions && (
                      <td>
                        <div className="table-action-pair">
                          {onExplain && (
                            <button
                              type="button"
                              className="ai-explain-btn"
                              disabled={explainingAlertId === alert.id}
                              onClick={() => onExplain(alert)}
                              title="Generate advisory explanation using AI Security Analyst"
                            >
                              <Sparkles size={12} />
                              <span>
                                {explainingAlertId === alert.id ? "..." : "Explain with AI"}
                              </span>
                            </button>
                          )}
                          {pendingApprovalId !== undefined && onOpenApproval && !isBlocked && (
                            <button
                              type="button"
                              className="approval-link-btn is-compact"
                              onClick={() => onOpenApproval(pendingApprovalId)}
                              title={`View existing pending Approval #${pendingApprovalId} for ${alert.src_ip}`}
                            >
                              <span>Pending #{pendingApprovalId}</span>
                              <ExternalLink size={11} />
                            </button>
                          )}
                          {onProposeBlock && !isBlocked && (
                            <button
                              type="button"
                              className="propose-approval-btn"
                              disabled={proposingAlertId === alert.id}
                              onClick={() => void onProposeBlock(alert)}
                              title="Submit BLOCK proposal to Approvals queue without blocking immediately"
                            >
                              <ClipboardCheck size={12} />
                              <span>
                                {proposingAlertId === alert.id
                                  ? "..."
                                  : "Request Approval"}
                              </span>
                            </button>
                          )}
                          {onBlock &&
                            onUnblock &&
                            (isBlocked ? (
                              <button
                                type="button"
                                className="unblock-btn"
                                disabled={busyIp !== null}
                                onClick={() => void onUnblock(alert.src_ip)}
                              >
                                <Unlock size={12} />
                                <span>{isRowBusy ? "..." : "Unblock"}</span>
                              </button>
                            ) : (
                              <button
                                type="button"
                                className="block-action-btn"
                                disabled={busyIp !== null}
                                onClick={() => void onBlock(alert.src_ip, blockReason)}
                                title="Emergency Direct Block (ADMIN override)"
                              >
                                <ShieldBan size={12} />
                                <span>{isRowBusy ? "..." : "Direct Block"}</span>
                              </button>
                            ))}
                        </div>
                      </td>
                    )}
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
