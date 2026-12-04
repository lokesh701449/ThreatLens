import { ShieldAlert } from "lucide-react";
import type { TopSourceIP } from "../api/types";

interface TopSuspiciousIPsProps {
  items: TopSourceIP[];
  loading: boolean;
  error: string | null;
}

/** Table displaying the top 5 attack source IPs from GET /stats (top_source_ips). */
export function TopSuspiciousIPs({
  items,
  loading,
  error,
}: TopSuspiciousIPsProps) {
  return (
    <section
      className="table-panel"
      aria-labelledby="top-suspicious-ips-heading"
    >
      <div className="chart-header">
        <div>
          <h2 id="top-suspicious-ips-heading" className="chart-title">
            Top Suspicious IPs
          </h2>
          <p className="chart-subtitle">
            Top 5 source IP addresses ranked by detected attack flow count
          </p>
        </div>
        <span className="chart-badge">
          <ShieldAlert size={14} />
          <span>{items.length} listed</span>
        </span>
      </div>

      {error && (
        <div className="table-error" role="alert">
          Unable to refresh suspicious IPs: {error}
        </div>
      )}

      {loading && items.length === 0 && !error ? (
        <div className="chart-empty" role="status">
          Loading top suspicious IPs from backend...
        </div>
      ) : items.length === 0 ? (
        <div className="chart-empty" role="status">
          {error
            ? "Top suspicious IPs are unavailable while the backend is unreachable."
            : "No suspicious attack source IPs recorded yet."}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="soc-table">
            <thead>
              <tr>
                <th scope="col">Rank</th>
                <th scope="col">Source IP</th>
                <th scope="col">Detected Attack Flows</th>
              </tr>
            </thead>
            <tbody>
              {items.map((entry, idx) => (
                <tr key={entry.ip}>
                  <td className="mono-cell">#{idx + 1}</td>
                  <td className="mono-cell">{entry.ip}</td>
                  <td className="mono-cell">
                    <span className="attack-badge">
                      {entry.count.toLocaleString()}
                    </span>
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
