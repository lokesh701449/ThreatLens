import { Ban, CheckCircle2, Unlock } from "lucide-react";
import type { BlocklistItem } from "../api/types";

export interface ActionFeedback {
  type: "success" | "error";
  message: string;
}

interface BlocklistProps {
  items: BlocklistItem[];
  loading: boolean;
  error: string | null;
  searchQuery?: string;
  unblockingIp: string | null;
  actionFeedback: ActionFeedback | null;
  onUnblock: (ip: string) => Promise<void>;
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

/** Table displaying active simulated blocks and per-row manual Unblock controls. */
export function Blocklist({
  items,
  loading,
  error,
  searchQuery = "",
  unblockingIp,
  actionFeedback,
  onUnblock,
}: BlocklistProps) {
  return (
    <section className="panel" aria-labelledby="blocklist-table-heading">
      <div className="panel-header">
        <div>
          <h2 id="blocklist-table-heading" className="panel-title">
            Active Blocklist
          </h2>
          <p className="panel-subtitle">
            Simulated SQLite enforcement (does not modify the operating system firewall)
          </p>
        </div>
        <span className="panel-badge">
          <Ban size={13} />
          <span>{items.length} active</span>
        </span>
      </div>

      {actionFeedback && (
        <div
          className={`action-feedback is-${actionFeedback.type}`}
          role="status"
        >
          {actionFeedback.type === "success" && <CheckCircle2 size={16} />}
          <span>{actionFeedback.message}</span>
        </div>
      )}

      {error && (
        <div className="table-error" role="alert">
          Unable to refresh blocklist: {error}
        </div>
      )}

      {loading && items.length === 0 ? (
        <div className="panel-empty" role="status">
          Loading active blocklist from backend...
        </div>
      ) : items.length === 0 ? (
        <div className="panel-empty" role="status">
          {error
            ? "Blocklist is currently unavailable while the backend is unreachable."
            : searchQuery.trim()
              ? `No active blocklist entries match "${searchQuery.trim()}".`
              : "No active blocked IP addresses."}
        </div>
      ) : (
        <div className="table-wrap">
          <table className="soc-table">
            <thead>
              <tr>
                <th scope="col">Source IP</th>
                <th scope="col">Reason</th>
                <th scope="col">Blocked By</th>
                <th scope="col">Blocked At</th>
                <th scope="col">Expires At</th>
                <th scope="col">Status</th>
                <th scope="col">Action</th>
              </tr>
            </thead>
            <tbody>
              {items.map((item) => {
                const isUnblocking = unblockingIp === item.ip;
                const isActive = item.active === 1;
                return (
                  <tr key={item.id}>
                    <td className="mono-cell">{item.ip}</td>
                    <td>{item.reason}</td>
                    <td>
                      <span className="status-badge">{item.blocked_by}</span>
                    </td>
                    <td className="mono-cell" title={item.blocked_at}>
                      {formatTimestamp(item.blocked_at)}
                    </td>
                    <td className="mono-cell" title={item.expires_at}>
                      {formatTimestamp(item.expires_at)}
                    </td>
                    <td>
                      <span
                        className={`block-status-badge ${
                          isActive ? "is-blocked" : "is-inactive"
                        }`}
                      >
                        {isActive ? "Active" : "Inactive"}
                      </span>
                    </td>
                    <td>
                      <button
                        type="button"
                        className="unblock-btn"
                        disabled={isUnblocking || unblockingIp !== null}
                        onClick={() => void onUnblock(item.ip)}
                      >
                        <Unlock size={13} />
                        <span>{isUnblocking ? "Unblocking..." : "Unblock"}</span>
                      </button>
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
