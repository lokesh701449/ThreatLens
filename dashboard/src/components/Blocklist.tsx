import { useState, type FormEvent } from "react";
import { Ban, CheckCircle2, ShieldBan, Unlock } from "lucide-react";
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
  canManagePolicies?: boolean;
  unblockingIp: string | null;
  blockingIp: string | null;
  actionFeedback: ActionFeedback | null;
  onBlock: (ip: string, reason: string, minutes: number) => Promise<void>;
  onUnblock: (ip: string) => Promise<void>;
}

function formatTimestamp(ts: string | null): string {
  if (!ts) {
    return "Permanent";
  }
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

function formatBlockDuration(blockedAt: string, expiresAt: string | null): string {
  if (!expiresAt) {
    return "Permanent";
  }
  const startMs = new Date(blockedAt).getTime();
  const endMs = new Date(expiresAt).getTime();
  if (Number.isNaN(startMs) || Number.isNaN(endMs) || endMs <= startMs) {
    return "Temporary";
  }
  const mins = Math.round((endMs - startMs) / 60000);
  if (mins === 60) return "1 hour";
  if (mins === 360) return "6 hours";
  if (mins === 1440) return "24 hours";
  if (mins > 60 && mins % 60 === 0) return `${mins / 60} hours`;
  return `${mins} minutes`;
}

/** Table displaying active simulated blocks with manual Block and Unblock controls. */
export function Blocklist({
  items,
  loading,
  error,
  searchQuery = "",
  canManagePolicies = true,
  unblockingIp,
  blockingIp,
  actionFeedback,
  onBlock,
  onUnblock,
}: BlocklistProps) {
  const [ipInput, setIpInput] = useState<string>("");
  const [reasonInput, setReasonInput] = useState<string>("");
  const [minutesInput, setMinutesInput] = useState<number>(15);
  const [formError, setFormError] = useState<string | null>(null);

  const isBusy = blockingIp !== null || unblockingIp !== null;

  const handleSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const cleanedIp = ipInput.trim();
    if (!cleanedIp || /\s/.test(cleanedIp)) {
      setFormError("Enter a valid source IP address (no spaces).");
      return;
    }
    setFormError(null);
    const cleanedReason = reasonInput.trim() || "Manual admin block";
    await onBlock(cleanedIp, cleanedReason, minutesInput);
    setIpInput("");
    setReasonInput("");
  };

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

      {canManagePolicies ? (
        <form
          className="manual-block-form"
          onSubmit={(e) => void handleSubmit(e)}
          aria-label="Manually block an IP address"
        >
          <input
            type="text"
            className="manual-block-input"
            value={ipInput}
            onChange={(e) => setIpInput(e.target.value)}
            placeholder="IP address (e.g. 203.0.113.50)"
            aria-label="IP address to block"
            disabled={isBusy}
          />
          <input
            type="text"
            className="manual-block-input is-reason"
            value={reasonInput}
            onChange={(e) => setReasonInput(e.target.value)}
            placeholder="Reason (optional)"
            aria-label="Block reason"
            disabled={isBusy}
          />
          <select
            className="manual-block-select"
            value={minutesInput}
            onChange={(e) => setMinutesInput(Number(e.target.value))}
            aria-label="Block duration"
            disabled={isBusy}
          >
            <option value={15}>15 min</option>
            <option value={60}>1 hour</option>
            <option value={240}>4 hours</option>
            <option value={1440}>24 hours</option>
          </select>
          <button
            type="submit"
            className="manual-block-btn"
            disabled={isBusy || ipInput.trim().length === 0}
          >
            <ShieldBan size={14} />
            <span>{blockingIp ? "Blocking..." : "Block IP"}</span>
          </button>
        </form>
      ) : (
        <div className="readonly-role-banner" role="note">
          Read-only blocklist view. Administrator privileges (ADMIN) are required to manually block or unblock IPs.
        </div>
      )}

      {formError && (
        <div className="table-error" role="alert">
          {formError}
        </div>
      )}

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
                <th scope="col">Enforcement</th>
                <th scope="col">Blocked At</th>
                <th scope="col">Duration</th>
                <th scope="col">Expires At</th>
                <th scope="col">Status</th>
                {canManagePolicies && <th scope="col">Action</th>}
              </tr>
            </thead>
            <tbody>
              {items.map((item) => {
                const isUnblocking = unblockingIp === item.ip;
                const isActive = item.active === 1;
                const fwLabel = item.enforcement_state
                  ? item.firewall_adapter
                    ? `${item.enforcement_state} (${item.firewall_adapter})`
                    : item.enforcement_state
                  : "POLICY_ONLY";
                return (
                  <tr key={item.id}>
                    <td className="mono-cell">{item.ip}</td>
                    <td>{item.reason}</td>
                    <td>
                      <span className="status-badge">{item.blocked_by}</span>
                    </td>
                    <td>
                      <span
                        className="status-badge"
                        title="Application-level SQLite policy vs controlled firewall adapter state (real OS firewall disabled)"
                      >
                        {fwLabel}
                      </span>
                    </td>
                    <td className="mono-cell" title={item.blocked_at}>
                      {formatTimestamp(item.blocked_at)}
                    </td>
                    <td className="mono-cell">
                      {formatBlockDuration(item.blocked_at, item.expires_at)}
                    </td>
                    <td className="mono-cell" title={item.expires_at ?? "Permanent"}>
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
                    {canManagePolicies && (
                      <td>
                        <button
                          type="button"
                          className="unblock-btn"
                          disabled={isUnblocking || isBusy}
                          onClick={() => void onUnblock(item.ip)}
                        >
                          <Unlock size={13} />
                          <span>{isUnblocking ? "Unblocking..." : "Unblock"}</span>
                        </button>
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
