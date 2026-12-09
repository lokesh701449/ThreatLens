import { ShieldAlert, ShieldBan, Unlock } from "lucide-react";
import type { TopSourceIP } from "../api/types";

interface TopSuspiciousIPsProps {
  items: TopSourceIP[];
  loading: boolean;
  error: string | null;
  searchQuery?: string;
  blockedIps?: Set<string>;
  busyIp?: string | null;
  onBlock?: (ip: string, reason: string) => Promise<void>;
  onUnblock?: (ip: string) => Promise<void>;
}

/** Table displaying the top 5 attack source IPs with manual Block / Unblock toggles. */
export function TopSuspiciousIPs({
  items,
  loading,
  error,
  searchQuery = "",
  blockedIps,
  busyIp = null,
  onBlock,
  onUnblock,
}: TopSuspiciousIPsProps) {
  const showActions = Boolean(onBlock && onUnblock);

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
                <th scope="col">Flows</th>
                {showActions && <th scope="col">Action</th>}
              </tr>
            </thead>
            <tbody>
              {items.map((entry, idx) => {
                const isBlocked = blockedIps?.has(entry.ip) ?? false;
                const isRowBusy = busyIp === entry.ip;
                return (
                  <tr key={entry.ip}>
                    <td className="mono-cell">#{idx + 1}</td>
                    <td className="mono-cell">{entry.ip}</td>
                    <td className="mono-cell">
                      <span className="attack-badge">
                        {entry.count.toLocaleString()}
                      </span>
                    </td>
                    {showActions && (
                      <td>
                        {isBlocked ? (
                          <button
                            type="button"
                            className="unblock-btn"
                            disabled={busyIp !== null}
                            onClick={() => void onUnblock?.(entry.ip)}
                          >
                            <Unlock size={12} />
                            <span>{isRowBusy ? "..." : "Unblock"}</span>
                          </button>
                        ) : (
                          <button
                            type="button"
                            className="block-action-btn"
                            disabled={busyIp !== null}
                            onClick={() =>
                              void onBlock?.(
                                entry.ip,
                                `Manual block from Top Suspicious IPs (${entry.count} attack flows)`
                              )
                            }
                          >
                            <ShieldBan size={12} />
                            <span>{isRowBusy ? "..." : "Block"}</span>
                          </button>
                        )}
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
