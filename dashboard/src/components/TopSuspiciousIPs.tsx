import { ShieldAlert } from "lucide-react";
import type { TopSourceIP } from "../api/types";

interface TopSuspiciousIPsProps {
  items: TopSourceIP[];
  loading: boolean;
  error: string | null;
  searchQuery?: string;
}

/** Table displaying the top 5 attack source IPs from GET /stats (top_source_ips). */
export function TopSuspiciousIPs({
  items,
  loading,
  error,
  searchQuery = "",
}: TopSuspiciousIPsProps) {
  return (
    <section
      className="panel"
      aria-labelledby="top-suspicious-ips-heading"
    >
      <div className="panel-header">
        <div>
          <h2 id="top-suspicious-ips-heading" className="panel-title">
            Top Suspicious IPs
          </h2>
          <p className="panel-subtitle">
            Top 5 source IPs ranked by detected attack flows
          </p>
        </div>
        <span className="panel-badge">
          <ShieldAlert size={13} />
          <span>{items.length} listed</span>
        </span>
      </div>

      {error && (
        <div className="table-error" role="alert">
          Unable to refresh suspicious IPs: {error}
        </div>
      )}

      {loading && items.length === 0 && !error ? (
        <div className="panel-empty" role="status">
          Loading top suspicious IPs from backend...
        </div>
      ) : items.length === 0 ? (
        <div className="panel-empty" role="status">
          {error
            ? "Top suspicious IPs are unavailable while the backend is unreachable."
            : searchQuery.trim()
              ? `No suspicious IPs match "${searchQuery.trim()}".`
              : "No suspicious attack source IPs recorded yet."}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="soc-table">
            <thead>
              <tr>
                <th scope="col">Rank</th>
                <th scope="col">Source IP</th>
                <th scope="col">Attack Flows</th>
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
