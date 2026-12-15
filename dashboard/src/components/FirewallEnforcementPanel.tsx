import { useMemo, useState, type FormEvent } from "react";
import {
  Activity,
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Clock,
  ExternalLink,
  History,
  Lock,
  Play,
  RefreshCw,
  RotateCcw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
} from "lucide-react";
import {
  executeApprovedBlock,
  getFirewallIpStatus,
  rollbackApprovedBlock,
  runFirewallDryRunTest,
  syncExpiredFirewallRules,
} from "../api/client";
import type {
  FirewallDryRunTestResponse,
  FirewallExecutionHistoryItem,
  FirewallIPStatusResponse,
  FirewallOverviewResponse,
  UserPublic,
} from "../api/types";

interface FirewallEnforcementPanelProps {
  data: FirewallOverviewResponse | null;
  currentUser: UserPublic;
  loading: boolean;
  error: string | null;
  globalSearchQuery?: string;
  onRefresh: () => Promise<void>;
  onOpenApproval?: (approvalId: number) => void;
}

type HistoryFilter = "ALL" | "EXECUTED" | "FAILED" | "ROLLED_BACK" | "EXPIRED";

const DRY_RUN_DURATION_OPTIONS: Array<{
  value: string;
  label: string;
  minutes: number | null;
}> = [
  { value: "5", label: "5 minutes", minutes: 5 },
  { value: "15", label: "15 minutes (default)", minutes: 15 },
  { value: "30", label: "30 minutes", minutes: 30 },
  { value: "60", label: "1 hour", minutes: 60 },
  { value: "360", label: "6 hours", minutes: 360 },
  { value: "1440", label: "24 hours", minutes: 1440 },
  { value: "permanent", label: "Permanent (no expiry)", minutes: null },
];

function formatTimestamp(ts: string | null | undefined, fallback = "—"): string {
  if (!ts) {
    return fallback;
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

function formatDuration(minutes: number | null | undefined): string {
  if (minutes === null || minutes === undefined) {
    return "Permanent";
  }
  if (minutes === 60) return "1 hour";
  if (minutes === 360) return "6 hours";
  if (minutes === 1440) return "24 hours";
  return `${minutes} minutes`;
}

function isLikelyProtectedClientPreview(rawIp: string): string | null {
  const ip = rawIp.trim().toLowerCase();
  if (!ip) return null;
  if (ip === "::1" || ip.startsWith("127.")) {
    return "Loopback address is protected from firewall enforcement.";
  }
  if (ip === "0.0.0.0" || ip === "::") {
    return "Unspecified address is protected from firewall enforcement.";
  }
  if (ip.startsWith("169.254.") || ip.startsWith("fe80:")) {
    return "Link-local/management address is protected from firewall enforcement.";
  }
  return null;
}

function getEventBadgeClass(item: FirewallExecutionHistoryItem): string {
  if (
    item.event_type === "EXECUTION_FAILED" ||
    item.event_type === "ENFORCEMENT_ROLLBACK_FAILED" ||
    item.execution_status === "FAILED"
  ) {
    return "is-failed";
  }
  if (item.event_type === "ENFORCEMENT_ROLLED_BACK") {
    return "is-rolled-back";
  }
  if (item.event_type === "ENFORCEMENT_EXPIRED") {
    return "is-expired";
  }
  if (item.event_type === "EXECUTION_SKIPPED") {
    return "is-skipped";
  }
  return "is-executed";
}

/** Dedicated Phase 5 Firewall Enforcement Monitoring & Controlled Dry-Run Console. */
export function FirewallEnforcementPanel({
  data,
  currentUser,
  loading,
  error,
  globalSearchQuery = "",
  onRefresh,
  onOpenApproval,
}: FirewallEnforcementPanelProps) {
  const isAdmin = currentUser.role === "ADMIN";
  const [refreshing, setRefreshing] = useState<boolean>(false);
  const [syncingExpired, setSyncingExpired] = useState<boolean>(false);
  const [historyFilter, setHistoryFilter] = useState<HistoryFilter>("ALL");

  // Admin dry-run test + IP protection inspection state
  const [testIp, setTestIp] = useState<string>("");
  const [testDuration, setTestDuration] = useState<string>("15");
  const [testReason, setTestReason] = useState<string>(
    "Admin manual firewall dry-run check"
  );
  const [dryRunRunning, setDryRunRunning] = useState<boolean>(false);
  const [checkingIpStatus, setCheckingIpStatus] = useState<boolean>(false);
  const [dryRunResult, setDryRunResult] =
    useState<FirewallDryRunTestResponse | null>(null);
  const [ipLookupResult, setIpLookupResult] =
    useState<FirewallIPStatusResponse | null>(null);

  // Per-row action state (Retry / Rollback)
  const [busyApprovalId, setBusyApprovalId] = useState<number | null>(null);
  const [actionFeedback, setActionFeedback] = useState<{
    type: "success" | "error" | "warning";
    message: string;
  } | null>(null);

  const health = data?.health ?? null;
  const metrics = data?.metrics ?? null;
  const activeRules = data?.active_rules ?? [];
  const executionHistory = data?.execution_history ?? [];
  const normalizedQuery = globalSearchQuery.trim().toLowerCase();

  const clientProtectedHint = useMemo(
    () => isLikelyProtectedClientPreview(testIp),
    [testIp]
  );

  const filteredActiveRules = useMemo(() => {
    if (!normalizedQuery) return activeRules;
    return activeRules.filter(
      (rule) =>
        rule.ip.toLowerCase().includes(normalizedQuery) ||
        rule.reason.toLowerCase().includes(normalizedQuery) ||
        rule.adapter_name.toLowerCase().includes(normalizedQuery) ||
        String(rule.approval_id ?? "").includes(normalizedQuery)
    );
  }, [activeRules, normalizedQuery]);

  const filteredHistory = useMemo(() => {
    return executionHistory.filter((item) => {
      if (historyFilter === "EXECUTED") {
        if (
          item.event_type !== "EXECUTED" &&
          item.event_type !== "MANUAL_OVERRIDE" &&
          item.event_type !== "MANUAL_OVERRIDE_UPDATED"
        ) {
          return false;
        }
      } else if (historyFilter === "FAILED") {
        if (
          item.event_type !== "EXECUTION_FAILED" &&
          item.event_type !== "ENFORCEMENT_ROLLBACK_FAILED" &&
          item.execution_status !== "FAILED"
        ) {
          return false;
        }
      } else if (historyFilter === "ROLLED_BACK") {
        if (item.event_type !== "ENFORCEMENT_ROLLED_BACK") {
          return false;
        }
      } else if (historyFilter === "EXPIRED") {
        if (item.event_type !== "ENFORCEMENT_EXPIRED") {
          return false;
        }
      }

      if (!normalizedQuery) return true;
      return (
        item.source_ip.toLowerCase().includes(normalizedQuery) ||
        item.event_type.toLowerCase().includes(normalizedQuery) ||
        (item.adapter_name ?? "").toLowerCase().includes(normalizedQuery) ||
        item.actor.toLowerCase().includes(normalizedQuery) ||
        (item.error_detail ?? "").toLowerCase().includes(normalizedQuery) ||
        (item.rollback_info ?? "").toLowerCase().includes(normalizedQuery) ||
        (item.note ?? "").toLowerCase().includes(normalizedQuery) ||
        String(item.approval_id).includes(normalizedQuery)
      );
    });
  }, [executionHistory, historyFilter, normalizedQuery]);

  const handleManualRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  };

  const handleSyncExpired = async () => {
    if (!isAdmin) return;
    setSyncingExpired(true);
    setActionFeedback(null);
    try {
      const res = await syncExpiredFirewallRules();
      setActionFeedback({
        type: "success",
        message:
          res.cleaned_count > 0
            ? `Cleaned ${res.cleaned_count} expired block(s) via ${res.adapter_name}: ${res.cleaned_ips.join(", ")}.`
            : `No expired active rules found (${res.adapter_name}).`,
      });
      await onRefresh();
    } catch (err) {
      setActionFeedback({
        type: "error",
        message:
          err instanceof Error
            ? err.message
            : "Failed to sync expired firewall rules.",
      });
    } finally {
      setSyncingExpired(false);
    }
  };

  const handleDryRunSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!isAdmin) return;
    const cleanedIp = testIp.trim();
    if (!cleanedIp) {
      setActionFeedback({
        type: "error",
        message: "Enter a target IPv4 or IPv6 address for dry-run validation.",
      });
      return;
    }

    const opt = DRY_RUN_DURATION_OPTIONS.find((o) => o.value === testDuration);
    const minutes = opt ? opt.minutes : 15;
    const cleanedReason =
      testReason.trim() || "Admin manual firewall dry-run check";

    setDryRunRunning(true);
    setActionFeedback(null);
    setIpLookupResult(null);
    try {
      const res = await runFirewallDryRunTest({
        ip: cleanedIp,
        duration_minutes: minutes,
        reason: cleanedReason,
      });
      setDryRunResult(res);
      if (res.is_protected) {
        setActionFeedback({
          type: "warning",
          message:
            res.protected_reason ??
            `Protected IP ${res.ip} cannot be enforced.`,
        });
      } else if (res.allowed) {
        setActionFeedback({
          type: "success",
          message: res.message,
        });
      } else {
        setActionFeedback({
          type: "error",
          message: res.message,
        });
      }
      await onRefresh();
    } catch (err) {
      setDryRunResult(null);
      setActionFeedback({
        type: "error",
        message:
          err instanceof Error
            ? err.message
            : "Dry-run firewall check failed.",
      });
    } finally {
      setDryRunRunning(false);
    }
  };

  const handleCheckIpProtection = async () => {
    const cleanedIp = testIp.trim();
    if (!cleanedIp) {
      setActionFeedback({
        type: "error",
        message: "Enter an IP address to inspect firewall/protection status.",
      });
      return;
    }
    setCheckingIpStatus(true);
    setActionFeedback(null);
    try {
      const res = await getFirewallIpStatus(cleanedIp);
      setIpLookupResult(res);
      if (res.is_protected) {
        setActionFeedback({
          type: "warning",
          message:
            res.protected_reason ??
            `Protected IP ${res.ip} cannot be enforced.`,
        });
      }
    } catch (err) {
      setIpLookupResult(null);
      setActionFeedback({
        type: "error",
        message:
          err instanceof Error
            ? err.message
            : "Failed to inspect IP firewall status.",
      });
    } finally {
      setCheckingIpStatus(false);
    }
  };

  const handleRetryExecute = async (approvalId: number) => {
    if (!isAdmin) return;
    setBusyApprovalId(approvalId);
    setActionFeedback(null);
    try {
      const updated = await executeApprovedBlock(approvalId);
      setActionFeedback({
        type: updated.execution_status === "EXECUTED" ? "success" : "error",
        message:
          updated.execution_status === "EXECUTED"
            ? `Approval #${approvalId} executed cleanly via ${updated.firewall_adapter ?? "adapter"} (${updated.firewall_status ?? "EXECUTED"}).`
            : `Approval #${approvalId} execution failed: ${updated.execution_error ?? updated.firewall_error ?? "see execution history"}.`,
      });
      await onRefresh();
    } catch (err) {
      setActionFeedback({
        type: "error",
        message:
          err instanceof Error
            ? err.message
            : `Failed to retry execution for Approval #${approvalId}.`,
      });
    } finally {
      setBusyApprovalId(null);
    }
  };

  const handleRollback = async (approvalId: number, ip: string) => {
    if (!isAdmin) return;
    setBusyApprovalId(approvalId);
    setActionFeedback(null);
    try {
      const updated = await rollbackApprovedBlock(
        approvalId,
        "Rolled back from Firewall Enforcement Monitor"
      );
      setActionFeedback({
        type: updated.rollback_status === "ROLLED_BACK" ? "success" : "error",
        message:
          updated.rollback_status === "ROLLED_BACK"
            ? `Rolled back simulated rule for ${ip} (Approval #${approvalId}) via ${updated.firewall_adapter ?? "adapter"}.`
            : `Rollback failed for Approval #${approvalId}: ${updated.rollback_reason ?? "see execution history"}.`,
      });
      await onRefresh();
    } catch (err) {
      setActionFeedback({
        type: "error",
        message:
          err instanceof Error
            ? err.message
            : `Failed to roll back Approval #${approvalId}.`,
      });
    } finally {
      setBusyApprovalId(null);
    }
  };

  const metricCards = [
    {
      label: "Approved Requests",
      value: metrics ? metrics.total_approved_requests.toLocaleString() : "—",
      subtext: "Total human-approved decisions",
      tone: "accent",
      icon: ShieldCheck,
    },
    {
      label: "Simulated Blocks",
      value: metrics
        ? metrics.successfully_simulated_blocks.toLocaleString()
        : "—",
      subtext: `${metrics?.active_simulated_rules ?? 0} active in adapter right now`,
      tone: "ok",
      icon: Shield,
    },
    {
      label: "Failed Executions",
      value: metrics ? metrics.failed_executions.toLocaleString() : "—",
      subtext: "Adapter failure or protected IP refusal",
      tone:
        metrics && metrics.failed_executions > 0 ? "danger" : "neutral",
      icon: ShieldAlert,
    },
    {
      label: "Expired Rules",
      value: metrics ? metrics.expired_rules.toLocaleString() : "—",
      subtext: "Timed blocks auto-cleared cleanly",
      tone: "warning",
      icon: Clock,
    },
    {
      label: "Rolled Back Rules",
      value: metrics ? metrics.rolled_back_rules.toLocaleString() : "—",
      subtext: "Compensating & operator rollbacks",
      tone: "neutral",
      icon: RotateCcw,
    },
  ] as const;

  return (
    <div className="firewall-page">
      {/* Explicit OS Firewall Enforcement Disabled Indicator */}
      <div className="firewall-os-disabled-banner" role="note">
        <div className="firewall-os-banner-left">
          <ShieldOff size={18} className="firewall-os-icon" aria-hidden="true" />
          <div>
            <div className="firewall-os-banner-title">
              OS FIREWALL ENFORCEMENT:{" "}
              <span className="firewall-os-pill">
                {health?.os_enforcement_status ?? "DISABLED"}
              </span>
            </div>
            <p className="firewall-os-banner-sub">
              Real host firewall commands (macOS <code>pf</code>,{" "}
              <code>iptables</code>, shell execution) are disabled. SQLite{" "}
              <code>blocklist</code> rows track application policy state, while
              the controlled adapter enforces only simulated/dry-run rules for{" "}
              <code>APPROVED</code> <code>BLOCK</code> requests.
            </p>
          </div>
        </div>
        <div className="firewall-banner-actions">
          <button
            type="button"
            className="refresh-btn"
            disabled={refreshing}
            onClick={() => void handleManualRefresh()}
          >
            <RefreshCw size={13} className={refreshing ? "spin-icon" : ""} />
            <span>{refreshing ? "Refreshing..." : "Refresh"}</span>
          </button>
          {isAdmin && (
            <button
              type="button"
              className="refresh-btn"
              disabled={syncingExpired}
              onClick={() => void handleSyncExpired()}
            >
              <Clock size={13} />
              <span>{syncingExpired ? "Syncing..." : "Sync Expired"}</span>
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="error-banner" role="alert">
          <AlertCircle size={17} />
          <span>Failed to load firewall enforcement telemetry: {error}</span>
        </div>
      )}

      {actionFeedback && (
        <div
          className={`action-feedback is-${
            actionFeedback.type === "warning" ? "error" : actionFeedback.type
          }`}
          role="status"
        >
          {actionFeedback.type === "success" ? (
            <CheckCircle2 size={16} />
          ) : actionFeedback.type === "warning" ? (
            <AlertTriangle size={16} />
          ) : (
            <AlertCircle size={16} />
          )}
          <span>{actionFeedback.message}</span>
        </div>
      )}

      {/* Adapter Health, Mode, and SQLite Separation Strip */}
      <section className="panel firewall-health-panel" aria-label="Firewall adapter status">
        <div className="panel-header">
          <div>
            <h2 className="panel-title">Controlled Firewall Adapter Status</h2>
            <p className="panel-subtitle">
              {health?.message ??
                "Loading active firewall adapter readiness and enforcement mode..."}
            </p>
          </div>
          <div className="firewall-header-badges">
            <span
              className={`firewall-health-badge ${
                health === null
                  ? "is-neutral"
                  : health.healthy
                    ? "is-healthy"
                    : "is-unhealthy"
              }`}
            >
              <Activity size={12} />
              <span>
                {health === null
                  ? "Checking..."
                  : health.healthy
                    ? "Adapter Healthy"
                    : "Adapter Degraded"}
              </span>
            </span>
            <span className="firewall-mode-badge">
              Mode: {health?.mode ?? "DRY RUN"}
            </span>
          </div>
        </div>

        <div className="firewall-adapter-meta-grid">
          <div className="firewall-meta-cell">
            <span className="approval-kv-label">Adapter Name</span>
            <span className="approval-kv-value mono">
              {health?.adapter_name ?? "dry_run"}
            </span>
          </div>
          <div className="firewall-meta-cell">
            <span className="approval-kv-label">Enforcement Mode</span>
            <span className="approval-kv-value mono">
              {health?.mode ?? "DRY RUN"}
            </span>
          </div>
          <div className="firewall-meta-cell">
            <span className="approval-kv-label">Real OS Enforcement</span>
            <span className="approval-kv-value mono">
              {health?.real_enforcement_enabled ? "ACTIVE" : "DISABLED (false)"}
            </span>
          </div>
          <div className="firewall-meta-cell">
            <span className="approval-kv-label">Adapter vs SQLite Policy</span>
            <span className="approval-kv-value mono">
              {health
                ? `${health.active_enforced_count} adapter rule(s) / ${health.sqlite_active_policy_blocks} SQLite block(s)`
                : "—"}
            </span>
          </div>
          <div className="firewall-meta-cell">
            <span className="approval-kv-label">Last Health Check</span>
            <span className="approval-kv-value mono">
              {formatTimestamp(health?.checked_at)}
            </span>
          </div>
        </div>
      </section>

      {/* 5 Metric Cards */}
      <section className="firewall-kpi-grid" aria-label="Firewall enforcement metrics">
        {metricCards.map((card) => {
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

      {/* Admin-Only Manual Dry-Run Test & Protected-IP Inspector */}
      <section className="panel" aria-labelledby="dry-run-heading">
        <div className="panel-header">
          <div>
            <h2 id="dry-run-heading" className="panel-title">
              Manual Dry-Run Test & Protected-IP Verification
            </h2>
            <p className="panel-subtitle">
              Test enforcement eligibility and protected-IP safeguards safely without modifying OS firewall or SQLite blocklist
            </p>
          </div>
          <span className="panel-badge">
            <Lock size={13} />
            <span>{isAdmin ? "ADMIN Only Action" : "Read-Only (ANALYST)"}</span>
          </span>
        </div>

        {!isAdmin ? (
          <div className="readonly-role-banner" role="note">
            Read-only firewall monitoring mode. Administrator (ADMIN) privileges are required to run manual dry-run enforcement tests, retry failed blocks, sync expired rules, or roll back active rules.
          </div>
        ) : (
          <div className="firewall-dryrun-body">
            <form
              className="firewall-dryrun-form"
              onSubmit={(e) => void handleDryRunSubmit(e)}
            >
              <div className="controls-field">
                <label htmlFor="fw-test-ip" className="controls-field-label">
                  Target IPv4 / IPv6
                </label>
                <input
                  id="fw-test-ip"
                  type="text"
                  className="manual-block-input"
                  placeholder="e.g. 203.0.113.55 or 127.0.0.1"
                  value={testIp}
                  onChange={(e) => setTestIp(e.target.value)}
                  disabled={dryRunRunning || checkingIpStatus}
                />
              </div>

              <div className="controls-field">
                <label htmlFor="fw-test-duration" className="controls-field-label">
                  Simulated Duration
                </label>
                <select
                  id="fw-test-duration"
                  className="controls-select"
                  value={testDuration}
                  onChange={(e) => setTestDuration(e.target.value)}
                  disabled={dryRunRunning}
                >
                  {DRY_RUN_DURATION_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
              </div>

              <div className="controls-field is-wide">
                <label htmlFor="fw-test-reason" className="controls-field-label">
                  Dry-Run Reason
                </label>
                <input
                  id="fw-test-reason"
                  type="text"
                  className="manual-block-input is-reason"
                  value={testReason}
                  onChange={(e) => setTestReason(e.target.value)}
                  disabled={dryRunRunning}
                  maxLength={500}
                />
              </div>

              <div className="firewall-dryrun-buttons">
                <button
                  type="submit"
                  className="manual-block-btn"
                  disabled={dryRunRunning || testIp.trim().length === 0}
                >
                  <Play size={13} />
                  <span>
                    {dryRunRunning ? "Running Dry-Run..." : "Run Dry-Run Test"}
                  </span>
                </button>
                <button
                  type="button"
                  className="refresh-btn"
                  disabled={checkingIpStatus || testIp.trim().length === 0}
                  onClick={() => void handleCheckIpProtection()}
                >
                  <Search size={13} />
                  <span>
                    {checkingIpStatus ? "Checking..." : "Check IP Status"}
                  </span>
                </button>
              </div>
            </form>

            {clientProtectedHint && (
              <div className="firewall-protected-warning" role="alert">
                <AlertTriangle size={15} />
                <span>Protected IP warning: {clientProtectedHint}</span>
              </div>
            )}

            {dryRunResult && (
              <div
                className={`firewall-dryrun-result ${
                  dryRunResult.is_protected
                    ? "is-protected"
                    : dryRunResult.allowed
                      ? "is-ok"
                      : "is-failed"
                }`}
                role="status"
              >
                <div className="firewall-dryrun-result-head">
                  <strong>
                    {dryRunResult.status} · {dryRunResult.ip}
                  </strong>
                  <span className="mono">
                    Adapter: {dryRunResult.adapter_name} (OS:{" "}
                    {dryRunResult.real_enforcement ? "ACTIVE" : "DISABLED"})
                  </span>
                </div>
                <p>{dryRunResult.message}</p>
                {dryRunResult.expires_at && (
                  <p className="mono">
                    Simulated expiry: {formatTimestamp(dryRunResult.expires_at)}
                  </p>
                )}
              </div>
            )}

            {ipLookupResult && (
              <div
                className={`firewall-dryrun-result ${
                  ipLookupResult.is_protected ? "is-protected" : "is-info"
                }`}
              >
                <div className="firewall-dryrun-result-head">
                  <strong>IP Status · {ipLookupResult.ip}</strong>
                  <span className="mono">
                    SQLite policy: {ipLookupResult.policy_blocked ? "BLOCKED" : "NOT BLOCKED"} ·
                    Adapter ({ipLookupResult.adapter_name}):{" "}
                    {ipLookupResult.enforced ? "ENFORCED (SIMULATED)" : "NOT ENFORCED"}
                  </span>
                </div>
                {ipLookupResult.is_protected && (
                  <p className="firewall-protected-inline">
                    Protected IP Warning:{" "}
                    {ipLookupResult.protected_reason ??
                      "IP cannot be enforced."}
                  </p>
                )}
                {!ipLookupResult.is_protected && ipLookupResult.enforced && (
                  <p className="mono">
                    Reason: {ipLookupResult.reason ?? "—"} · Expires:{" "}
                    {formatTimestamp(ipLookupResult.expires_at, "Permanent")}
                  </p>
                )}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Active Simulated Firewall Rules Table */}
      <section className="panel" aria-labelledby="active-fw-rules-heading">
        <div className="panel-header">
          <div>
            <h2 id="active-fw-rules-heading" className="panel-title">
              Active Simulated Firewall Rules
            </h2>
            <p className="panel-subtitle">
              Live rules registered in the controlled adapter ({health?.mode ?? "DRY RUN"}), distinct from SQLite policy entries
            </p>
          </div>
          <span className="panel-badge">
            <Shield size={13} />
            <span>{filteredActiveRules.length} active</span>
          </span>
        </div>

        {loading && !data ? (
          <div className="empty-state">Loading active firewall rules...</div>
        ) : filteredActiveRules.length === 0 ? (
          <div className="empty-state">
            {normalizedQuery
              ? `No active simulated firewall rules match "${globalSearchQuery.trim()}".`
              : "No active simulated firewall rules currently registered in the adapter."}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr>
                  <th scope="col">IP Address</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Approval ID</th>
                  <th scope="col">Duration</th>
                  <th scope="col">Created At</th>
                  <th scope="col">Expires At</th>
                  <th scope="col">Mode</th>
                  {isAdmin && <th scope="col">Action</th>}
                </tr>
              </thead>
              <tbody>
                {filteredActiveRules.map((rule) => {
                  const busy =
                    rule.approval_id !== null &&
                    busyApprovalId === rule.approval_id;
                  return (
                    <tr key={`${rule.ip}-${rule.created_at}`}>
                      <td className="mono-cell">{rule.ip}</td>
                      <td>{rule.reason}</td>
                      <td className="mono-cell">
                        {rule.approval_id !== null ? (
                          onOpenApproval ? (
                            <button
                              type="button"
                              className="approval-link-btn is-compact"
                              onClick={() => onOpenApproval(rule.approval_id!)}
                            >
                              <span>#{rule.approval_id}</span>
                              <ExternalLink size={11} />
                            </button>
                          ) : (
                            `#${rule.approval_id}`
                          )
                        ) : (
                          rule.reference_id ?? "—"
                        )}
                      </td>
                      <td className="mono-cell">
                        {formatDuration(rule.duration_minutes)}
                      </td>
                      <td className="mono-cell">
                        {formatTimestamp(rule.created_at)}
                      </td>
                      <td className="mono-cell">
                        {formatTimestamp(rule.expires_at, "Permanent")}
                      </td>
                      <td>
                        <span className="status-badge">
                          {rule.mode}
                        </span>
                      </td>
                      {isAdmin && (
                        <td>
                          {rule.approval_id !== null ? (
                            <button
                              type="button"
                              className="unblock-btn"
                              disabled={busy}
                              onClick={() =>
                                void handleRollback(rule.approval_id!, rule.ip)
                              }
                            >
                              <RotateCcw size={12} />
                              <span>{busy ? "Rolling back..." : "Rollback"}</span>
                            </button>
                          ) : (
                            <span className="ai-muted">Admin Override</span>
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

      {/* Execution History Table */}
      <section className="panel" aria-labelledby="fw-history-heading">
        <div className="panel-header">
          <div>
            <h2 id="fw-history-heading" className="panel-title">
              Firewall Execution & Audit History
            </h2>
            <p className="panel-subtitle">
              Success/failure status, adapter used, timestamps, rollback traces, and error details
            </p>
          </div>
          <div className="filter-tabs" role="tablist" aria-label="Filter execution history">
            {(
              [
                { id: "ALL", label: "All" },
                { id: "EXECUTED", label: "Executed" },
                { id: "FAILED", label: "Failed" },
                { id: "ROLLED_BACK", label: "Rolled Back" },
                { id: "EXPIRED", label: "Expired" },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={historyFilter === tab.id}
                className={`filter-tab${historyFilter === tab.id ? " is-active" : ""}`}
                onClick={() => setHistoryFilter(tab.id)}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {loading && !data ? (
          <div className="empty-state">Loading execution history...</div>
        ) : filteredHistory.length === 0 ? (
          <div className="empty-state">
            {normalizedQuery || historyFilter !== "ALL"
              ? "No firewall execution records match the current filter."
              : "No firewall execution events recorded yet. Approve a BLOCK request to inspect enforcement history."}
          </div>
        ) : (
          <div className="table-wrap">
            <table className="soc-table">
              <thead>
                <tr>
                  <th scope="col">Timestamp</th>
                  <th scope="col">Event & Status</th>
                  <th scope="col">Approval / IP</th>
                  <th scope="col">Adapter</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Details / Errors / Rollback</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {filteredHistory.map((item) => {
                  const busy = busyApprovalId === item.approval_id;
                  const canRetry =
                    isAdmin &&
                    item.approval_status === "APPROVED" &&
                    item.proposed_action === "BLOCK" &&
                    item.current_execution_status === "FAILED" &&
                    item.event_type === "EXECUTION_FAILED";
                  return (
                    <tr key={item.id}>
                      <td className="mono-cell">
                        {formatTimestamp(item.created_at)}
                      </td>
                      <td>
                        <div className="firewall-event-cell">
                          <span
                            className={`approval-exec-badge ${getEventBadgeClass(item)}`}
                          >
                            {item.event_type}
                          </span>
                          <span className="mono firewall-substatus">
                            {item.execution_status ?? item.current_execution_status}
                          </span>
                        </div>
                      </td>
                      <td className="mono-cell">
                        <div>Approval #{item.approval_id}</div>
                        <div className="ai-muted">{item.source_ip}</div>
                      </td>
                      <td className="mono-cell">
                        {item.adapter_name ?? "—"}
                      </td>
                      <td className="mono-cell">{item.actor}</td>
                      <td>
                        {item.error_detail && (
                          <div className="firewall-error-line">
                            Error: {item.error_detail}
                          </div>
                        )}
                        {item.rollback_info && (
                          <div className="firewall-rollback-line">
                            Rollback: {item.rollback_info}
                          </div>
                        )}
                        {item.note && (
                          <div className="firewall-note-line">{item.note}</div>
                        )}
                      </td>
                      <td>
                        <div className="firewall-row-actions">
                          {canRetry && (
                            <button
                              type="button"
                              className="approval-link-btn is-compact"
                              disabled={busy}
                              onClick={() =>
                                void handleRetryExecute(item.approval_id)
                              }
                            >
                              <RefreshCw size={11} />
                              <span>{busy ? "Retrying..." : "Retry"}</span>
                            </button>
                          )}
                          {onOpenApproval && (
                            <button
                              type="button"
                              className="approval-link-btn is-compact"
                              onClick={() => onOpenApproval(item.approval_id)}
                            >
                              <History size={11} />
                              <span>View #{item.approval_id}</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
