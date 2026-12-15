import { useEffect, useMemo, useState, type FormEvent } from "react";
import {
  AlertCircle,
  AlertTriangle,
  Ban,
  CheckCircle2,
  Edit3,
  Eye,
  History,
  ShieldCheck,
  SlidersHorizontal,
  Trash2,
} from "lucide-react";
import type {
  TrafficControlsResponse,
  TrafficPolicyItem,
  TrafficPolicyRequestPayload,
  TrafficPolicyType,
} from "../api/types";
import type { ActionFeedback } from "./Blocklist";

interface TrafficControlsProps {
  data: TrafficControlsResponse | null;
  loading: boolean;
  error: string | null;
  canManagePolicies?: boolean;
  prefillIp: string | null;
  onClearPrefillIp: () => void;
  globalSearchQuery?: string;
  saving: boolean;
  feedback: ActionFeedback | null;
  onSavePolicy: (payload: TrafficPolicyRequestPayload) => Promise<void>;
  onRemovePolicy: (policyType: TrafficPolicyType, ip: string) => Promise<void>;
}

interface PendingConfirm {
  kind: "save" | "remove";
  title: string;
  body: string;
  savePayload?: TrafficPolicyRequestPayload;
  removeTarget?: { policyType: TrafficPolicyType; ip: string };
}

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const IPV6_REGEX = /^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/;

function isValidIpAddress(raw: string): boolean {
  const cleaned = raw.trim();
  if (!cleaned) {
    return false;
  }
  return IPV4_REGEX.test(cleaned) || (cleaned.includes(":") && IPV6_REGEX.test(cleaned));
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
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

/** Dedicated administrator Traffic Controls console: Block, Allowlist, Monitor-only, and Audit. */
export function TrafficControls({
  data,
  loading,
  error,
  canManagePolicies = true,
  prefillIp,
  onClearPrefillIp,
  globalSearchQuery = "",
  saving,
  feedback,
  onSavePolicy,
  onRemovePolicy,
}: TrafficControlsProps) {
  const [ipInput, setIpInput] = useState<string>("");
  const [policyType, setPolicyType] = useState<TrafficPolicyType>("block");
  const [reasonInput, setReasonInput] = useState<string>("");
  const [durationMinutes, setDurationMinutes] = useState<string>("15");
  const [editingTarget, setEditingTarget] = useState<TrafficPolicyItem | null>(
    null
  );
  const [validationError, setValidationError] = useState<string | null>(null);
  const [typeFilter, setTypeFilter] = useState<"all" | TrafficPolicyType>("all");
  const [localSearch, setLocalSearch] = useState<string>("");
  const [pendingConfirm, setPendingConfirm] = useState<PendingConfirm | null>(
    null
  );

  useEffect(() => {
    if (prefillIp) {
      setIpInput(prefillIp);
      setEditingTarget(null);
      setValidationError(null);
      onClearPrefillIp();
    }
  }, [prefillIp, onClearPrefillIp]);

  const activePolicies = data?.active_policies ?? [];
  const monitoredStats = data?.monitored_stats ?? [];
  const observedIps = data?.observed_ips ?? [];
  const auditHistory = data?.audit_history ?? [];
  const summary = data?.summary;

  const combinedSearch = (localSearch || globalSearchQuery).trim().toLowerCase();

  const filteredPolicies = useMemo(() => {
    return activePolicies.filter((item) => {
      if (typeFilter !== "all" && item.policy_type !== typeFilter) {
        return false;
      }
      if (!combinedSearch) {
        return true;
      }
      return (
        item.ip.toLowerCase().includes(combinedSearch) ||
        item.policy_type.toLowerCase().includes(combinedSearch) ||
        item.reason.toLowerCase().includes(combinedSearch) ||
        item.source.toLowerCase().includes(combinedSearch)
      );
    });
  }, [activePolicies, typeFilter, combinedSearch]);

  const conflictItems = useMemo(
    () => activePolicies.filter((item) => item.has_conflict),
    [activePolicies]
  );

  const handleFormSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const cleanedIp = ipInput.trim();
    if (!isValidIpAddress(cleanedIp)) {
      setValidationError(
        "Enter a valid IPv4 or IPv6 address (for example, 10.0.0.25 or 203.0.113.10)."
      );
      return;
    }

    const cleanedReason =
      reasonInput.trim() ||
      (policyType === "block"
        ? "Manual administrator block"
        : policyType === "allowlist"
          ? "Trusted administrator allowlist"
          : "Administrator monitor-only watch");

    const parsedMinutes =
      durationMinutes === "permanent" ? null : Number(durationMinutes);

    if (parsedMinutes !== null && (!Number.isFinite(parsedMinutes) || parsedMinutes <= 0)) {
      setValidationError("Duration must be positive or Permanent.");
      return;
    }

    const hasActiveManualBlock = activePolicies.some(
      (p) =>
        p.ip === cleanedIp &&
        p.policy_type === "block" &&
        p.source === "admin"
    );
    const hasActiveAllowlist = activePolicies.some(
      (p) => p.ip === cleanedIp && p.policy_type === "allowlist"
    );

    if (policyType === "allowlist" && hasActiveManualBlock) {
      setValidationError(
        `IP ${cleanedIp} currently has an active Manual Block. Manual blocks take precedence over allowlists and cannot be silently overridden—remove the manual block first.`
      );
      return;
    }

    setValidationError(null);

    const payload: TrafficPolicyRequestPayload = {
      ip: cleanedIp,
      policy_type: policyType,
      reason: cleanedReason,
      minutes: parsedMinutes,
      force: false,
    };

    // Confirm before destructive or override-capable policies (block / allowlist / editing).
    if (policyType === "block" || policyType === "allowlist" || editingTarget !== null) {
      const durationText =
        parsedMinutes === null ? "Permanent (no expiry)" : `${parsedMinutes} minutes`;
      const conflictNotice =
        policyType === "block" && hasActiveAllowlist
          ? " Note: this IP is currently allowlisted; Manual Block takes precedence #1 and overrides the allowlist."
          : "";
      setPendingConfirm({
        kind: "save",
        title: `Confirm ${policyType === "block" ? "Manual Block" : policyType === "allowlist" ? "Allowlist Policy" : "Monitor-only Update"}?`,
        body: `Apply ${policyType} policy to ${cleanedIp} (${durationText}) with reason: "${cleanedReason}".${conflictNotice}`,
        savePayload: payload,
      });
      return;
    }

    void executeSave(payload);
  };

  const executeSave = async (payload: TrafficPolicyRequestPayload) => {
    await onSavePolicy(payload);
    setPendingConfirm(null);
    setEditingTarget(null);
    setIpInput("");
    setReasonInput("");
  };

  const startEdit = (item: TrafficPolicyItem) => {
    setEditingTarget(item);
    setIpInput(item.ip);
    setPolicyType(item.policy_type);
    setReasonInput(item.reason);
    setDurationMinutes(item.is_permanent ? "permanent" : "60");
    setValidationError(null);
  };

  const requestRemove = (item: TrafficPolicyItem) => {
    setPendingConfirm({
      kind: "remove",
      title: `Remove ${item.policy_type} policy?`,
      body: `Deactivate the active ${item.policy_type} rule for ${item.ip}? This action is recorded in the policy audit log.`,
      removeTarget: { policyType: item.policy_type, ip: item.ip },
    });
  };

  const cards = [
    {
      label: "Blocked IPs",
      value: summary ? summary.blocked_count.toLocaleString() : "—",
      subtext: summary
        ? `${summary.manual_blocked_count} manual, ${summary.auto_blocked_count} ML auto`
        : "Loading...",
      icon: Ban,
      tone: summary && summary.blocked_count > 0 ? "danger" : "neutral",
    },
    {
      label: "Allowlisted IPs",
      value: summary ? summary.allowlisted_count.toLocaleString() : "—",
      subtext: "Overrides automatic ML blocks",
      icon: ShieldCheck,
      tone: summary && summary.allowlisted_count > 0 ? "ok" : "neutral",
    },
    {
      label: "Monitored IPs",
      value: summary ? summary.monitored_count.toLocaleString() : "—",
      subtext: "Observation only (non-blocking)",
      icon: Eye,
      tone: summary && summary.monitored_count > 0 ? "accent" : "neutral",
    },
    {
      label: "Policy Conflicts",
      value: summary ? summary.conflict_count.toLocaleString() : "—",
      subtext:
        summary && summary.conflict_count > 0
          ? "Manual block wins precedence"
          : "No active policy conflicts",
      icon: AlertTriangle,
      tone: summary && summary.conflict_count > 0 ? "warning" : "neutral",
    },
  ] as const;

  return (
    <>
      <section className="controls-notice" aria-label="Simulation and precedence scope">
        <div className="controls-notice-left">
          <SlidersHorizontal size={16} />
          <div>
            <strong>Precedence:</strong>{" "}
            <span>1. Manual Block</span> &rarr; <span>2. Allowlist</span> &rarr;{" "}
            <span>3. Auto ML Decision</span> &rarr; <span>4. Default</span>.{" "}
            <em>Monitor-only</em> tracks traffic without blocking. Application-level SQLite simulation only (no host firewall edits).
          </div>
        </div>
      </section>

      <section className="controls-kpi-grid" aria-label="Traffic control summary">
        {cards.map((card) => {
          const Icon = card.icon;
          return (
            <article key={card.label} className={`kpi-card tone-${card.tone}`}>
              <div className="kpi-card-top">
                <span className="kpi-label">{card.label}</span>
                <span className="kpi-icon" aria-hidden="true">
                  <Icon size={15} />
                </span>
              </div>
              <div className="kpi-value">{card.value}</div>
              <div className="kpi-subtext">{card.subtext}</div>
            </article>
          );
        })}
      </section>

      {error && (
        <div className="error-banner" role="alert">
          <AlertCircle size={17} />
          <span>Unable to load Traffic Controls: {error}</span>
        </div>
      )}

      {feedback && (
        <div className={`action-feedback is-${feedback.type}`} role="status">
          {feedback.type === "success" ? (
            <CheckCircle2 size={16} />
          ) : (
            <AlertCircle size={16} />
          )}
          <span>{feedback.message}</span>
        </div>
      )}

      {conflictItems.length > 0 && (
        <div className="conflict-banner" role="alert">
          <AlertTriangle size={16} />
          <span>
            <strong>Policy conflict detected:</strong>{" "}
            {Array.from(new Set(conflictItems.map((c) => c.ip))).join(", ")} has both an active{" "}
            <strong>Manual Block</strong> and <strong>Allowlist</strong>. Manual Block enforces precedence #1 until removed.
          </span>
        </div>
      )}

      {/* Manual IP Policy Form (ADMIN only) */}
      {canManagePolicies ? (
      <section className="panel" aria-labelledby="policy-form-heading">
        <div className="panel-header">
          <div>
            <h2 id="policy-form-heading" className="panel-title">
              {editingTarget
                ? `Edit ${editingTarget.policy_type} policy for ${editingTarget.ip}`
                : "Configure IP Policy"}
            </h2>
            <p className="panel-subtitle">
              Manually block, allowlist, or monitor any IP—including traffic classified as Normal by ML
            </p>
          </div>
          {editingTarget && (
            <button
              type="button"
              className="modal-cancel-btn"
              onClick={() => {
                setEditingTarget(null);
                setIpInput("");
                setReasonInput("");
                setValidationError(null);
              }}
            >
              Cancel Edit
            </button>
          )}
        </div>

        <form className="controls-form" onSubmit={handleFormSubmit}>
          <div className="controls-form-row">
            <label className="controls-field">
              <span className="controls-field-label">Source IP Address</span>
              <input
                type="text"
                className="manual-block-input"
                value={ipInput}
                onChange={(e) => setIpInput(e.target.value)}
                placeholder="e.g. 10.0.0.15 or 203.0.113.10"
                disabled={saving || editingTarget !== null}
                aria-label="Policy IP address"
              />
            </label>

            <label className="controls-field">
              <span className="controls-field-label">Select Observed IP</span>
              <select
                className="manual-block-select"
                value=""
                onChange={(e) => {
                  if (e.target.value) {
                    setIpInput(e.target.value);
                    setValidationError(null);
                  }
                }}
                disabled={saving || observedIps.length === 0 || editingTarget !== null}
                aria-label="Pick observed IP from recorded traffic"
              >
                <option value="">
                  {observedIps.length === 0
                    ? "No observed traffic IPs"
                    : "Choose from recorded flows..."}
                </option>
                {observedIps.map((item) => (
                  <option key={item.ip} value={item.ip}>
                    {item.ip} ({item.total_flows} flows, {item.attack_flows} atk)
                  </option>
                ))}
              </select>
            </label>

            <label className="controls-field">
              <span className="controls-field-label">Policy Type</span>
              <select
                className="manual-block-select"
                value={policyType}
                onChange={(e) => setPolicyType(e.target.value as TrafficPolicyType)}
                disabled={saving || editingTarget !== null}
                aria-label="Policy type"
              >
                <option value="block">Block (drop pre-ML)</option>
                <option value="allowlist">Allowlist (override auto ML block)</option>
                <option value="monitor">Monitor-only (watch without blocking)</option>
              </select>
            </label>

            <label className="controls-field">
              <span className="controls-field-label">Duration / Expiry</span>
              <select
                className="manual-block-select"
                value={durationMinutes}
                onChange={(e) => setDurationMinutes(e.target.value)}
                disabled={saving}
                aria-label="Policy duration"
              >
                <option value="15">15 minutes</option>
                <option value="60">1 hour</option>
                <option value="240">4 hours</option>
                <option value="1440">24 hours</option>
                <option value="permanent">Permanent (no expiry)</option>
              </select>
            </label>
          </div>

          <div className="controls-form-row is-bottom">
            <label className="controls-field is-grow">
              <span className="controls-field-label">Administrator Reason</span>
              <input
                type="text"
                className="manual-block-input is-reason"
                value={reasonInput}
                onChange={(e) => setReasonInput(e.target.value)}
                placeholder="Reason for manual policy change..."
                disabled={saving}
                aria-label="Policy reason"
              />
            </label>

            <button
              type="submit"
              className="manual-block-btn is-primary"
              disabled={saving || ipInput.trim().length === 0}
            >
              <SlidersHorizontal size={14} />
              <span>
                {saving
                  ? "Saving..."
                  : editingTarget
                    ? "Update Policy"
                    : "Apply Policy"}
              </span>
            </button>
          </div>
        </form>

        {validationError && (
          <div className="table-error" role="alert">
            {validationError}
          </div>
        )}
      </section>
      ) : (
        <div className="readonly-role-banner" role="note">
          Read-only Traffic Controls view. Analysts can review active policies and audit history, while Administrator (ADMIN) privileges are required to modify policies.
        </div>
      )}

      {/* Active Policies Table */}
      <section className="panel" aria-labelledby="active-policies-heading">
        <div className="panel-header">
          <div>
            <h2 id="active-policies-heading" className="panel-title">
              Active Traffic Policies
            </h2>
            <p className="panel-subtitle">
              All non-expired manual and automatic IP policies currently enforced
            </p>
          </div>
          <div className="controls-filter-bar">
            <div className="filter-tabs" role="tablist" aria-label="Filter policies by type">
              {(["all", "block", "allowlist", "monitor"] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  role="tab"
                  aria-selected={typeFilter === tab}
                  className={`filter-tab${typeFilter === tab ? " is-active" : ""}`}
                  onClick={() => setTypeFilter(tab)}
                >
                  {tab === "all"
                    ? "All"
                    : tab === "monitor"
                      ? "Monitor-only"
                      : tab.charAt(0).toUpperCase() + tab.slice(1)}
                </button>
              ))}
            </div>
            <input
              type="search"
              className="manual-block-input is-filter"
              value={localSearch}
              onChange={(e) => setLocalSearch(e.target.value)}
              placeholder="Search policies..."
              aria-label="Filter active policies"
            />
          </div>
        </div>

        {loading && !data ? (
          <div className="panel-empty" role="status">
            Loading active policies...
          </div>
        ) : filteredPolicies.length === 0 ? (
          <div className="panel-empty" role="status">
            {combinedSearch || typeFilter !== "all"
              ? "No active policies match the current filter."
              : "No active manual or automatic policies."}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr>
                  <th scope="col">IP Address</th>
                  <th scope="col">Policy</th>
                  <th scope="col">Origin</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Expiry</th>
                  <th scope="col">Conflict</th>
                  {canManagePolicies && <th scope="col">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {filteredPolicies.map((item) => (
                  <tr key={`${item.policy_type}-${item.id}-${item.ip}`}>
                    <td className="mono-cell">{item.ip}</td>
                    <td>
                      <span className={`policy-badge is-${item.policy_type}`}>
                        {item.policy_type === "monitor"
                          ? "Monitor-only"
                          : item.policy_type}
                      </span>
                    </td>
                    <td>
                      <span className="status-badge">{item.source}</span>
                    </td>
                    <td>{item.reason}</td>
                    <td className="mono-cell">
                      {item.is_permanent ? "Permanent" : formatTimestamp(item.expires_at)}
                    </td>
                    <td>
                      {item.has_conflict ? (
                        <span
                          className="severity-badge severity-high"
                          title={item.conflict_detail ?? "Policy conflict"}
                        >
                          Conflict
                        </span>
                      ) : (
                        <span className="status-badge">Clear</span>
                      )}
                    </td>
                    {canManagePolicies && (
                      <td>
                        <div className="table-action-pair">
                          <button
                            type="button"
                            className="unblock-btn"
                            disabled={saving}
                            onClick={() => startEdit(item)}
                            title="Edit policy reason or duration"
                          >
                            <Edit3 size={12} />
                            <span>Edit</span>
                          </button>
                          <button
                            type="button"
                            className="block-action-btn"
                            disabled={saving}
                            onClick={() => requestRemove(item)}
                            title="Remove active policy"
                          >
                            <Trash2 size={12} />
                            <span>Remove</span>
                          </button>
                        </div>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Monitored Traffic & Audit History */}
      <div className="operations-grid">
        <section className="panel" aria-labelledby="monitored-stats-heading">
          <div className="panel-header">
            <div>
              <h2 id="monitored-stats-heading" className="panel-title">
                Monitored-Only IPs &amp; Traffic Stats
              </h2>
              <p className="panel-subtitle">
                Observed flows continue recording without blocking
              </p>
            </div>
            <span className="panel-badge">
              <Eye size={13} />
              <span>{monitoredStats.length} watched</span>
            </span>
          </div>

          {monitoredStats.length === 0 ? (
            <div className="panel-empty" role="status">
              No active Monitor-only IPs configured.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="soc-table is-compact">
                <thead>
                  <tr>
                    <th scope="col">IP</th>
                    <th scope="col">Flows</th>
                    <th scope="col">Normal</th>
                    <th scope="col">Attack</th>
                    <th scope="col">AE Anom</th>
                    <th scope="col">Expiry</th>
                  </tr>
                </thead>
                <tbody>
                  {monitoredStats.map((m) => (
                    <tr key={m.ip} title={m.reason}>
                      <td className="mono-cell">{m.ip}</td>
                      <td className="mono-cell">{m.total_flows}</td>
                      <td className="mono-cell">{m.normal_flows}</td>
                      <td className="mono-cell">{m.attack_flows}</td>
                      <td className="mono-cell">{m.anomalous_flows}</td>
                      <td className="mono-cell">
                        {m.is_permanent ? "Permanent" : formatTimestamp(m.expires_at)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>

        <section className="panel" aria-labelledby="policy-audit-heading">
          <div className="panel-header">
            <div>
              <h2 id="policy-audit-heading" className="panel-title">
                Policy Audit History
              </h2>
              <p className="panel-subtitle">
                Manual administrator actions persisted in SQLite
              </p>
            </div>
            <span className="panel-badge">
              <History size={13} />
              <span>{auditHistory.length} events</span>
            </span>
          </div>

          {auditHistory.length === 0 ? (
            <div className="panel-empty" role="status">
              No manual policy actions recorded yet.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="soc-table is-compact">
                <thead>
                  <tr>
                    <th scope="col">Time</th>
                    <th scope="col">IP</th>
                    <th scope="col">Action</th>
                    <th scope="col">Reason</th>
                    <th scope="col">Status</th>
                    <th scope="col">Source</th>
                  </tr>
                </thead>
                <tbody>
                  {auditHistory.slice(0, 20).map((entry) => (
                    <tr key={entry.id}>
                      <td className="mono-cell">{formatTimestamp(entry.created_at)}</td>
                      <td className="mono-cell">{entry.ip}</td>
                      <td>
                        <span className="attack-badge">{entry.action_type}</span>
                      </td>
                      <td>{entry.reason || "—"}</td>
                      <td>
                        <span
                          className={`block-status-badge ${
                            entry.active === 1 ? "is-blocked" : "is-inactive"
                          }`}
                        >
                          {entry.active === 1 ? "Active" : "Inactive"}
                        </span>
                      </td>
                      <td>
                        <span className="status-badge">{entry.source}</span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      {pendingConfirm && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="policy-confirm-title"
        >
          <div className="modal-card">
            <div className="modal-header">
              <span className="modal-icon" aria-hidden="true">
                <AlertTriangle size={18} />
              </span>
              <h2 id="policy-confirm-title" className="modal-title">
                {pendingConfirm.title}
              </h2>
            </div>
            <p className="modal-body">{pendingConfirm.body}</p>
            <div className="modal-actions">
              <button
                type="button"
                className="modal-cancel-btn"
                disabled={saving}
                onClick={() => setPendingConfirm(null)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="modal-confirm-btn"
                disabled={saving}
                onClick={() => {
                  if (pendingConfirm.kind === "save" && pendingConfirm.savePayload) {
                    void executeSave(pendingConfirm.savePayload);
                  } else if (
                    pendingConfirm.kind === "remove" &&
                    pendingConfirm.removeTarget
                  ) {
                    void onRemovePolicy(
                      pendingConfirm.removeTarget.policyType,
                      pendingConfirm.removeTarget.ip
                    ).then(() => setPendingConfirm(null));
                  }
                }}
              >
                {saving ? "Applying..." : "Confirm"}
              </button>
            </div>
          </div>
        </div>
      )}
    </>
  );
}
