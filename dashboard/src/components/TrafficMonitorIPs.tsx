import { Network, SlidersHorizontal } from "lucide-react";
import type { ObservedIPSummary } from "../api/types";

interface TrafficMonitorIPsProps {
  items: ObservedIPSummary[];
  loading: boolean;
  error: string | null;
  searchQuery?: string;
  canManagePolicies?: boolean;
  onSelectForControl: (ip: string) => void;
}

function formatShortTime(ts: string | null): string {
  if (!ts) {
    return "—";
  }
  const parsed = new Date(ts);
  if (Number.isNaN(parsed.getTime())) {
    return ts;
  }
  return parsed.toLocaleTimeString(undefined, {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

/** Observed traffic hosts table inside Traffic Monitor with deep-link to Traffic Controls. */
export function TrafficMonitorIPs({
  items,
  loading,
  error,
  searchQuery = "",
  canManagePolicies = true,
  onSelectForControl,
}: TrafficMonitorIPsProps) {
  return (
    <section className="panel" aria-labelledby="observed-ips-heading">
      <div className="panel-header">
        <div>
          <h2 id="observed-ips-heading" className="panel-title">
            Observed Source Hosts
          </h2>
          <p className="panel-subtitle">
            Select any observed normal or suspicious host IP to configure a manual
            policy in Traffic Controls
          </p>
        </div>
        <span className="panel-badge">
          <Network size={13} />
          <span>{items.length} hosts</span>
        </span>
      </div>

      {error && (
        <div className="table-error" role="alert">
          Unable to load observed hosts: {error}
        </div>
      )}

      {loading && items.length === 0 ? (
        <div className="panel-empty" role="status">
          Loading observed traffic hosts...
        </div>
      ) : items.length === 0 ? (
        <div className="panel-empty" role="status">
          {searchQuery.trim()
            ? `No observed source IPs match "${searchQuery.trim()}".`
            : "No traffic flows recorded yet. Send traffic to populate observed source IPs."}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="soc-table is-compact">
            <thead>
              <tr>
                <th scope="col">Source IP</th>
                <th scope="col">Total</th>
                <th scope="col">Normal</th>
                <th scope="col">Attack</th>
                <th scope="col">AE Anom</th>
                <th scope="col">Active Policies</th>
                <th scope="col">Last Seen</th>
                {canManagePolicies && <th scope="col">Controls</th>}
              </tr>
            </thead>
            <tbody>
              {items.slice(0, 20).map((entry) => (
                <tr key={entry.ip}>
                  <td className="mono-cell">{entry.ip}</td>
                  <td className="mono-cell">{entry.total_flows}</td>
                  <td className="mono-cell">{entry.normal_flows}</td>
                  <td className="mono-cell">{entry.attack_flows}</td>
                  <td className="mono-cell">{entry.anomalous_flows}</td>
                  <td>
                    {entry.active_policies.length === 0 ? (
                      <span className="status-badge">Default</span>
                    ) : (
                      <span className="policy-pill-group">
                        {entry.active_policies.map((p) => (
                          <span key={p} className={`policy-badge is-${p}`}>
                            {p}
                          </span>
                        ))}
                      </span>
                    )}
                  </td>
                  <td className="mono-cell">{formatShortTime(entry.last_seen)}</td>
                  {canManagePolicies && (
                    <td>
                      <button
                        type="button"
                        className="unblock-btn"
                        onClick={() => onSelectForControl(entry.ip)}
                      >
                        <SlidersHorizontal size={12} />
                        <span>Manage Policy</span>
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
