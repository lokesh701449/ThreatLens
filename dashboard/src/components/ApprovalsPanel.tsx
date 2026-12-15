import { useCallback, useEffect, useMemo, useState } from "react";
import {
  AlertCircle,
  Ban,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  ExternalLink,
  History,
  Lock,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from "lucide-react";
import {
  approveApprovalRequest,
  getApprovalDetail,
  rejectApprovalRequest,
} from "../api/client";
import type {
  AlertItem,
  ApprovalDetailResponse,
  ApprovalListResponse,
  ApprovalOrigin,
  ApprovalRequestItem,
  ApprovalStatus,
  ExecutionStatus,
  ProposedAction,
  UserPublic,
} from "../api/types";
import type { ActionFeedback } from "./Blocklist";

interface ApprovalsPanelProps {
  listData: ApprovalListResponse | null;
  alerts: AlertItem[];
  currentUser: UserPublic;
  loading: boolean;
  error: string | null;
  statusFilter: "ALL" | ApprovalStatus;
  onStatusFilterChange: (next: "ALL" | ApprovalStatus) => void;
  focusApprovalId?: number | null;
  onClearFocusApproval?: () => void;
  globalSearchQuery?: string;
  onRefreshApprovals: (status?: ApprovalStatus) => Promise<void>;
  onReviewCompleted?: () => Promise<void>;
  onOpenRelatedAlert?: (srcIp: string) => void;
  onOpenRelatedBlocklist?: (srcIp: string) => void;
}

const FILTER_TABS: Array<{ id: "ALL" | ApprovalStatus; label: string }> = [
  { id: "ALL", label: "All" },
  { id: "PENDING", label: "Pending" },
  { id: "APPROVED", label: "Approved" },
  { id: "REJECTED", label: "Rejected" },
  { id: "EXPIRED", label: "Expired" },
];

const ORIGIN_TABS: Array<{ id: "ALL" | ApprovalOrigin; label: string }> = [
  { id: "ALL", label: "All Origins" },
  { id: "ML", label: "ML Proposals" },
  { id: "ADMIN", label: "Admin Overrides" },
  { id: "AUTO", label: "Legacy Auto" },
];

function getOriginLabel(item: Pick<ApprovalRequestItem, "origin" | "is_manual_override">): string {
  if (item.origin === "ADMIN" && item.is_manual_override) return "ADMIN Override";
  if (item.origin === "ADMIN") return "ADMIN";
  if (item.origin === "ML") return "ML";
  return "AUTO";
}

function getExecClass(execStatus: ExecutionStatus): string {
  if (execStatus === "EXECUTED") return "is-executed";
  if (execStatus === "FAILED") return "is-failed";
  if (execStatus === "SKIPPED") return "is-skipped";
  return "is-not-executed";
}

interface DurationOption {
  value: string;
  label: string;
  minutes: number | null;
  permanent: boolean;
  adminOnly: boolean;
}

const BLOCK_DURATION_OPTIONS: DurationOption[] = [
  { value: "5", label: "5 minutes", minutes: 5, permanent: false, adminOnly: false },
  { value: "15", label: "15 minutes (default)", minutes: 15, permanent: false, adminOnly: false },
  { value: "30", label: "30 minutes", minutes: 30, permanent: false, adminOnly: false },
  { value: "60", label: "1 hour", minutes: 60, permanent: false, adminOnly: false },
  { value: "360", label: "6 hours", minutes: 360, permanent: false, adminOnly: false },
  { value: "1440", label: "24 hours", minutes: 1440, permanent: false, adminOnly: false },
  { value: "permanent", label: "Permanent (admin only)", minutes: null, permanent: true, adminOnly: true },
];

function formatDurationLabel(
  minutes: number | null | undefined,
  isPermanent: boolean
): string {
  if (isPermanent) {
    return "Permanent";
  }
  if (minutes === null || minutes === undefined) {
    return "—";
  }
  const match = BLOCK_DURATION_OPTIONS.find((opt) => opt.minutes === minutes);
  if (match) {
    return match.value === "15" ? "15 minutes" : match.label;
  }
  return `${minutes} minutes`;
}

function formatTs(ts: string | null | undefined, fallback = "—"): string {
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

function getStatusClass(status: ApprovalStatus): string {
  if (status === "PENDING") return "is-pending";
  if (status === "APPROVED") return "is-approved";
  if (status === "REJECTED") return "is-rejected";
  return "is-expired";
}

function getActionClass(action: ProposedAction): string {
  return action === "BLOCK" ? "is-block" : "is-investigate";
}

function getAlertSeverityClass(severity: string): string {
  const s = severity.toLowerCase();
  if (s === "critical") return "severity-critical";
  if (s === "high") return "severity-high";
  if (s === "medium") return "severity-medium";
  if (s === "low") return "severity-low";
  return "severity-neutral";
}

/** Human-in-the-Loop Security Response Approval Queue & Audit Console. */
export function ApprovalsPanel({
  listData,
  alerts,
  currentUser,
  loading,
  error,
  statusFilter,
  onStatusFilterChange,
  focusApprovalId = null,
  onClearFocusApproval,
  globalSearchQuery = "",
  onRefreshApprovals,
  onReviewCompleted,
  onOpenRelatedAlert,
  onOpenRelatedBlocklist,
}: ApprovalsPanelProps) {
  const [originFilter, setOriginFilter] = useState<"ALL" | ApprovalOrigin>("ALL");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [detail, setDetail] = useState<ApprovalDetailResponse | null>(null);
  const [detailLoading, setDetailLoading] = useState<boolean>(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [reviewerNote, setReviewerNote] = useState<string>("");
  const [selectedDuration, setSelectedDuration] = useState<string>("15");
  const [reviewingAction, setReviewingAction] = useState<
    "APPROVED" | "REJECTED" | null
  >(null);
  const [actionFeedback, setActionFeedback] = useState<ActionFeedback | null>(
    null
  );
  const [refreshing, setRefreshing] = useState<boolean>(false);

  const isAdmin = currentUser.role === "ADMIN";
  const allowedDurationOptions = useMemo(
    () => BLOCK_DURATION_OPTIONS.filter((opt) => !opt.adminOnly || isAdmin),
    [isAdmin]
  );

  const normalizedQuery = globalSearchQuery.trim().toLowerCase();

  const filteredQueue = useMemo(() => {
    const raw = listData?.approvals ?? [];
    return raw.filter((item) => {
      if (statusFilter !== "ALL" && item.status !== statusFilter) {
        return false;
      }
      if (originFilter !== "ALL" && item.origin !== originFilter) {
        return false;
      }
      if (!normalizedQuery) {
        return true;
      }
      return (
        String(item.id).includes(normalizedQuery) ||
        String(item.alert_id ?? "").includes(normalizedQuery) ||
        item.source_ip.toLowerCase().includes(normalizedQuery) ||
        item.proposed_action.toLowerCase().includes(normalizedQuery) ||
        item.status.toLowerCase().includes(normalizedQuery) ||
        item.origin.toLowerCase().includes(normalizedQuery) ||
        item.execution_status.toLowerCase().includes(normalizedQuery) ||
        (item.attack_classification ?? "").toLowerCase().includes(normalizedQuery) ||
        (item.reason ?? "").toLowerCase().includes(normalizedQuery) ||
        (item.reviewed_by ?? "").toLowerCase().includes(normalizedQuery)
      );
    });
  }, [listData?.approvals, statusFilter, originFilter, normalizedQuery]);

  const loadDetail = useCallback(async (approvalId: number) => {
    setSelectedId(approvalId);
    setDetailLoading(true);
    setDetailError(null);
    try {
      const res = await getApprovalDetail(approvalId);
      setDetail(res);
      setSelectedDuration(
        res.block_duration_minutes != null &&
          BLOCK_DURATION_OPTIONS.some(
            (opt) => opt.minutes === res.block_duration_minutes
          )
          ? String(res.block_duration_minutes)
          : "15"
      );
    } catch (err) {
      setDetail(null);
      setDetailError(
        err instanceof Error
          ? err.message
          : `Failed to load approval #${approvalId}`
      );
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (focusApprovalId !== null) {
      setActionFeedback(null);
      setReviewerNote("");
      void loadDetail(focusApprovalId);
      onClearFocusApproval?.();
    }
  }, [focusApprovalId, loadDetail, onClearFocusApproval]);

  // Auto-select first item when queue populates cleanly without clobbering focused errors
  useEffect(() => {
    if (filteredQueue.length === 0) {
      if (selectedId !== null && !detailError) {
        setSelectedId(null);
        setDetail(null);
      }
      return;
    }
    const matchingRow = filteredQueue.find((r) => r.id === selectedId);
    if (selectedId === null) {
      void loadDetail(filteredQueue[0].id);
    } else if (!matchingRow && !detailError && !detailLoading) {
      void loadDetail(filteredQueue[0].id);
    } else if (
      matchingRow &&
      detail &&
      detail.id === matchingRow.id &&
      (detail.status !== matchingRow.status ||
        detail.reviewed_at !== matchingRow.reviewed_at)
    ) {
      void loadDetail(matchingRow.id);
    }
  }, [filteredQueue, selectedId, detail, detailError, detailLoading, loadDetail]);

  const handleSelectRow = (row: ApprovalRequestItem) => {
    setActionFeedback(null);
    setReviewerNote("");
    void loadDetail(row.id);
  };

  const handleFilterClick = async (next: "ALL" | ApprovalStatus) => {
    onStatusFilterChange(next);
    setRefreshing(true);
    try {
      await onRefreshApprovals(next === "ALL" ? undefined : next);
    } finally {
      setRefreshing(false);
    }
  };

  const handleManualRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefreshApprovals(
        statusFilter === "ALL" ? undefined : statusFilter
      );
      if (selectedId !== null) {
        await loadDetail(selectedId);
      }
    } finally {
      setRefreshing(false);
    }
  };

  const handleReview = async (decision: "APPROVED" | "REJECTED") => {
    if (!detail) {
      return;
    }
    setReviewingAction(decision);
    setActionFeedback(null);
    const trimmedNote = reviewerNote.trim();
    const chosenOption =
      allowedDurationOptions.find((opt) => opt.value === selectedDuration) ??
      allowedDurationOptions.find((opt) => opt.value === "15")!;
    const approvePayload = {
      ...(trimmedNote ? { reviewer_note: trimmedNote } : {}),
      ...(detail.proposed_action === "BLOCK"
        ? chosenOption.permanent
          ? { permanent: true }
          : { block_duration_minutes: chosenOption.minutes }
        : {}),
    };
    const rejectPayload = trimmedNote ? { reviewer_note: trimmedNote } : {};

    try {
      const updated =
        decision === "APPROVED"
          ? await approveApprovalRequest(detail.id, approvePayload)
          : await rejectApprovalRequest(detail.id, rejectPayload);
      setDetail(updated);
      setReviewerNote("");
      setActionFeedback({
        type: "success",
        message:
          decision === "APPROVED"
            ? updated.execution_status === "EXECUTED"
              ? `Approval #${updated.id} (${updated.proposed_action} for ${updated.source_ip}) APPROVED and executed in SQLite blocklist (block #${updated.executed_block_id ?? "active"}).`
              : updated.execution_status === "FAILED"
                ? `Approval #${updated.id} APPROVED, but blocklist execution failed: ${updated.execution_error ?? "see audit trail"}.`
                : `Approval #${updated.id} (${updated.proposed_action} for ${updated.source_ip}) marked APPROVED.`
            : `Approval #${updated.id} (${updated.proposed_action} for ${updated.source_ip}) marked REJECTED without blocking.`,
      });
    } catch (err) {
      const message =
        err instanceof Error
          ? err.message
          : `Failed to record ${decision.toLowerCase()} decision`;
      setActionFeedback({ type: "error", message });
    } finally {
      setReviewingAction(null);
      await onRefreshApprovals(
        statusFilter === "ALL" ? undefined : statusFilter
      );
      await onReviewCompleted?.();
      if (detail) {
        await loadDetail(detail.id);
      }
    }
  };

  const relatedAlert = useMemo(() => {
    if (!detail) {
      return null;
    }
    return alerts.find((a) => a.id === detail.alert_id) ?? null;
  }, [alerts, detail]);

  const requestNote = useMemo(() => {
    if (!detail) {
      return null;
    }
    const createdEvent = detail.audit_history.find(
      (entry) => entry.event_type === "CREATED"
    );
    return createdEvent?.note ?? null;
  }, [detail]);

  const getTabCount = (tabId: "ALL" | ApprovalStatus): number | null => {
    if (!listData) return null;
    if (tabId === "ALL") return listData.total;
    if (tabId === "PENDING") return listData.pending_count;
    if (tabId === "APPROVED") return listData.approved_count;
    if (tabId === "REJECTED") return listData.rejected_count;
    return listData.expired_count;
  };

  return (
    <div className="ai-workspace">
      {/* HITL Enforcement & Authenticated Operator Notice */}
      <div className="controls-notice">
        <div className="controls-notice-left">
          <Lock size={16} aria-hidden="true" />
          <span>
            <strong>Human-in-the-Loop Enforcement &amp; Audit:</strong>{" "}
            ML high-confidence block candidates wait here as{" "}
            <code>PENDING</code> until reviewed by{" "}
            <code>{currentUser.username}</code> ({currentUser.role}). Approving
            a <code>BLOCK</code> executes the simulated SQLite blocklist policy
            atomically (never modifying the OS firewall); direct emergency blocks
            from administrators appear below as <code>ADMIN Override</code>{" "}
            records.
          </span>
        </div>
      </div>

      {/* Status KPI Strip */}
      <div className="controls-kpi-grid">
        <div className="kpi-card tone-warning">
          <div className="kpi-card-top">
            <span className="kpi-label">Pending Review</span>
            <span className="kpi-icon" aria-hidden="true">
              <Clock size={16} />
            </span>
          </div>
          <div className="kpi-value">{listData?.pending_count ?? "—"}</div>
          <div className="kpi-subtext">Awaiting human authorization</div>
        </div>

        <div className="kpi-card tone-ok">
          <div className="kpi-card-top">
            <span className="kpi-label">Approved</span>
            <span className="kpi-icon" aria-hidden="true">
              <CheckCircle2 size={16} />
            </span>
          </div>
          <div className="kpi-value">{listData?.approved_count ?? "—"}</div>
          <div className="kpi-subtext">Recorded authorizations</div>
        </div>

        <div className="kpi-card tone-danger">
          <div className="kpi-card-top">
            <span className="kpi-label">Rejected</span>
            <span className="kpi-icon" aria-hidden="true">
              <XCircle size={16} />
            </span>
          </div>
          <div className="kpi-value">{listData?.rejected_count ?? "—"}</div>
          <div className="kpi-subtext">Declined response proposals</div>
        </div>

        <div className="kpi-card tone-accent">
          <div className="kpi-card-top">
            <span className="kpi-label">Expired</span>
            <span className="kpi-icon" aria-hidden="true">
              <ShieldAlert size={16} />
            </span>
          </div>
          <div className="kpi-value">{listData?.expired_count ?? "—"}</div>
          <div className="kpi-subtext">Timed out prior to review</div>
        </div>
      </div>

      {error && (
        <div className="table-error" role="alert">
          Unable to load approval queue: {error}
        </div>
      )}

      {actionFeedback && (
        <div
          className={`action-feedback is-${actionFeedback.type}`}
          role="status"
        >
          {actionFeedback.type === "success" ? (
            <CheckCircle2 size={16} />
          ) : (
            <AlertCircle size={16} />
          )}
          <span>{actionFeedback.message}</span>
        </div>
      )}

      {/* Queue + Detail Two-Column Layout */}
      <div className="ai-incidents-layout approvals-layout">
        {/* Left: Approval Queue */}
        <section className="panel" aria-labelledby="approval-queue-heading">
          <div className="panel-header">
            <div>
              <h2 id="approval-queue-heading" className="panel-title">
                Approval Queue
              </h2>
              <p className="panel-subtitle">
                Pending and historical human-in-the-loop security response
                requests
              </p>
            </div>
            <button
              type="button"
              className="manual-block-btn"
              onClick={() => void handleManualRefresh()}
              disabled={refreshing}
            >
              <RefreshCw size={13} />
              <span>{refreshing ? "Refreshing..." : "Refresh"}</span>
            </button>
          </div>

          <div className="controls-filter-bar approvals-filter-bar">
            <div className="filter-tabs" role="tablist" aria-label="Approval status filter">
              {FILTER_TABS.map((tab) => {
                const count = getTabCount(tab.id);
                const isActive = statusFilter === tab.id;
                return (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={isActive}
                    className={`filter-tab${isActive ? " is-active" : ""}`}
                    onClick={() => void handleFilterClick(tab.id)}
                  >
                    {tab.label}
                    {count !== null ? ` (${count})` : ""}
                  </button>
                );
              })}
            </div>
            <div className="filter-tabs" role="tablist" aria-label="Approval origin filter">
              {ORIGIN_TABS.map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={originFilter === tab.id}
                  className={`filter-tab${originFilter === tab.id ? " is-active" : ""}`}
                  onClick={() => setOriginFilter(tab.id)}
                >
                  {tab.label}
                </button>
              ))}
            </div>
            <span className="panel-badge">
              <ClipboardCheck size={13} />
              <span>{filteredQueue.length} shown</span>
            </span>
          </div>

          {loading && !listData ? (
            <div className="panel-empty" role="status">
              Loading approval queue from backend...
            </div>
          ) : filteredQueue.length === 0 ? (
            <div className="panel-empty" role="status">
              {error
                ? "Approval queue is unavailable while the backend is unreachable."
                : normalizedQuery || originFilter !== "ALL"
                  ? "No approval records match the current filters."
                  : statusFilter === "ALL"
                    ? "No approval requests have been submitted yet."
                    : `No ${statusFilter.toLowerCase()} approval requests found.`}
            </div>
          ) : (
            <div className="table-wrap">
              <table className="data-table">
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Origin</th>
                    <th>Source IP</th>
                    <th>Threat / Conf</th>
                    <th>Status</th>
                    <th>Execution</th>
                    <th>Requested</th>
                    <th>Expires</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredQueue.map((row) => {
                    const isSelected = selectedId === row.id;
                    const confLabel =
                      row.confidence != null
                        ? `${(row.confidence * 100).toFixed(1)}%`
                        : "";
                    return (
                      <tr
                        key={row.id}
                        className={`ai-clickable-row${isSelected ? " is-selected" : ""}`}
                        tabIndex={0}
                        aria-selected={isSelected}
                        onClick={() => handleSelectRow(row)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            handleSelectRow(row);
                          }
                        }}
                      >
                        <td className="mono">#{row.id}</td>
                        <td>
                          <span
                            className={`approval-origin-badge is-${row.origin.toLowerCase()}`}
                          >
                            {getOriginLabel(row)}
                          </span>
                          {row.backfilled && (
                            <span className="approval-backfill-tag">Backfill</span>
                          )}
                        </td>
                        <td className="mono">{row.source_ip}</td>
                        <td>
                          {row.attack_classification ? (
                            <span>
                              {row.attack_classification}
                              {confLabel ? ` (${confLabel})` : ""}
                            </span>
                          ) : (
                            <span className="ai-muted">Manual Policy</span>
                          )}
                        </td>
                        <td>
                          <span
                            className={`approval-status-badge ${getStatusClass(
                              row.status
                            )}`}
                          >
                            {row.status}
                          </span>
                        </td>
                        <td>
                          <span
                            className={`approval-exec-badge ${getExecClass(
                              row.execution_status
                            )}`}
                          >
                            {row.execution_status}
                          </span>
                        </td>
                        <td className="mono">{formatTs(row.requested_at)}</td>
                        <td className="mono">
                          {formatTs(row.expires_at, "No expiry")}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </section>

        {/* Right: Approval Detail + Review Actions + Audit History */}
        <section className="panel" aria-labelledby="approval-detail-heading">
          <div className="panel-header">
            <div>
              <h2 id="approval-detail-heading" className="panel-title">
                {detail ? `Approval #${detail.id}` : "Approval Details"}
              </h2>
              <p className="panel-subtitle">
                Alert context, proposed action, review decision, and immutable
                audit trail
              </p>
            </div>
            {detail && (
              <span
                className={`approval-status-badge ${getStatusClass(
                  detail.status
                )}`}
              >
                {detail.status}
              </span>
            )}
          </div>

          {detailError && (
            <div className="table-error" role="alert">
              {detailError}
            </div>
          )}

          {detailLoading && !detail ? (
            <div className="panel-empty" role="status">
              Loading approval request details...
            </div>
          ) : !detail ? (
            <div className="panel-empty" role="status">
              Select an approval request from the queue to inspect alert context
              and audit history.
            </div>
          ) : (
            <div className="ai-incident-detail-body">
              <div className="ai-meta-strip">
                <span>
                  Origin:{" "}
                  <span
                    className={`approval-origin-badge is-${detail.origin.toLowerCase()}`}
                  >
                    {getOriginLabel(detail)}
                  </span>
                  {detail.backfilled && (
                    <span className="approval-backfill-tag">Historical / Backfilled</span>
                  )}
                </span>
                <span>
                  Source IP: <strong className="mono">{detail.source_ip}</strong>
                </span>
                <span>
                  Action:{" "}
                  <span
                    className={`approval-action-badge ${getActionClass(
                      detail.proposed_action
                    )}`}
                  >
                    {detail.proposed_action}
                  </span>
                </span>
                <span>
                  Execution:{" "}
                  <span
                    className={`approval-exec-badge ${getExecClass(
                      detail.execution_status
                    )}`}
                  >
                    {detail.execution_status}
                  </span>
                </span>
                <span>
                  Requested: <strong>{formatTs(detail.requested_at)}</strong>
                  {detail.requested_by ? ` by ${detail.requested_by}` : ""}
                </span>
                <span>
                  Expires:{" "}
                  <strong>
                    {formatTs(
                      detail.expires_at,
                      detail.status === "APPROVED" && detail.execution_status === "EXECUTED"
                        ? "Permanent / No expiry"
                        : "No expiry"
                    )}
                  </strong>
                </span>
              </div>

              {(detail.alert_id != null || detail.executed_block_id != null) && (
                <div className="approval-link-row">
                  {detail.alert_id != null && onOpenRelatedAlert && (
                    <button
                      type="button"
                      className="approval-link-btn"
                      onClick={() => onOpenRelatedAlert(detail.source_ip)}
                    >
                      <ShieldAlert size={13} />
                      <span>View Related Alert #{detail.alert_id}</span>
                      <ExternalLink size={12} />
                    </button>
                  )}
                  {detail.executed_block_id != null && onOpenRelatedBlocklist && (
                    <button
                      type="button"
                      className="approval-link-btn"
                      onClick={() => onOpenRelatedBlocklist(detail.source_ip)}
                    >
                      <Ban size={13} />
                      <span>
                        View Blocklist Entry #{detail.executed_block_id}
                      </span>
                      <ExternalLink size={12} />
                    </button>
                  )}
                </div>
              )}

              {detail.execution_error && (
                <div className="table-error" role="alert">
                  Execution error: {detail.execution_error}
                </div>
              )}

              {detail.reviewed_at && (
                <div className="ai-meta-strip">
                  <span>
                    Reviewed At: <strong>{formatTs(detail.reviewed_at)}</strong>
                  </span>
                  <span>
                    Reviewed By:{" "}
                    <strong>
                      {detail.reviewed_by ?? "unknown"}
                      {detail.reviewed_by_user_id != null
                        ? ` (user #${detail.reviewed_by_user_id})`
                        : detail.backfilled
                          ? " (backfilled)"
                          : " (legacy audit record)"}
                    </strong>
                  </span>
                  {detail.executed_at && (
                    <span>
                      Executed At: <strong>{formatTs(detail.executed_at)}</strong>
                    </span>
                  )}
                </div>
              )}

              {/* ML Telemetry & Related Alert Context */}
              <div className="ai-section-block is-facts">
                <h3>
                  <ShieldAlert size={14} aria-hidden="true" />
                  <span>
                    {detail.alert_id != null
                      ? `Detection Telemetry & Related Alert (#${detail.alert_id})`
                      : "Policy & Enforcement Metadata"}
                  </span>
                </h3>
                <div className="approval-kv-grid">
                  <div>
                    <span className="approval-kv-label">Classification</span>
                    <span className="approval-kv-value">
                      {detail.attack_classification ??
                        relatedAlert?.attack_type ??
                        "Manual Policy"}
                    </span>
                  </div>
                  <div>
                    <span className="approval-kv-label">Severity</span>
                    {detail.severity ?? relatedAlert?.severity ? (
                      <span
                        className={`severity-badge ${getAlertSeverityClass(
                          (detail.severity ?? relatedAlert?.severity) as string
                        )}`}
                      >
                        {detail.severity ?? relatedAlert?.severity}
                      </span>
                    ) : (
                      <span className="approval-kv-value">—</span>
                    )}
                  </div>
                  <div>
                    <span className="approval-kv-label">RF Confidence</span>
                    <span className="approval-kv-value mono">
                      {(detail.confidence ?? relatedAlert?.confidence) != null
                        ? `${(
                            Number(detail.confidence ?? relatedAlert?.confidence) *
                            100
                          ).toFixed(1)}%`
                        : "—"}
                    </span>
                  </div>
                  <div>
                    <span className="approval-kv-label">AE MSE</span>
                    <span className="approval-kv-value mono">
                      {(detail.anomaly_score ?? relatedAlert?.anomaly_score) != null
                        ? Number(
                            detail.anomaly_score ?? relatedAlert?.anomaly_score
                          ).toFixed(4)
                        : "—"}
                    </span>
                  </div>
                  <div>
                    <span className="approval-kv-label">Detection Source</span>
                    <span className="approval-kv-value">
                      {detail.detection_source ??
                        relatedAlert?.detection_source ??
                        detail.origin}
                    </span>
                  </div>
                  <div>
                    <span className="approval-kv-label">Firewall Enforcement</span>
                    <span className="approval-kv-value mono">
                      {detail.firewall_status ?? "NOT_ENFORCED"}
                      {detail.firewall_adapter ? ` (${detail.firewall_adapter})` : ""}
                      {detail.firewall_real_enforcement ? " · OS ACTIVE" : " · OS disabled"}
                    </span>
                  </div>
                  {detail.rollback_status && detail.rollback_status !== "NONE" && (
                    <div>
                      <span className="approval-kv-label">Rollback Status</span>
                      <span className="approval-kv-value mono">
                        {detail.rollback_status}
                      </span>
                    </div>
                  )}
                  <div>
                    <span className="approval-kv-label">Block Duration</span>
                    <span className="approval-kv-value mono">
                      {formatDurationLabel(
                        detail.block_duration_minutes,
                        detail.is_permanent_block ||
                          (detail.status === "APPROVED" &&
                            detail.execution_status === "EXECUTED" &&
                            detail.block_expires_at == null &&
                            detail.expires_at == null)
                      )}
                    </span>
                  </div>
                  <div>
                    <span className="approval-kv-label">Block Expiry</span>
                    <span className="approval-kv-value mono">
                      {detail.is_permanent_block ||
                      (detail.status === "APPROVED" &&
                        detail.execution_status === "EXECUTED" &&
                        detail.block_expires_at == null &&
                        detail.expires_at == null)
                        ? "Permanent (No Expiry)"
                        : detail.block_expires_at
                          ? formatTs(detail.block_expires_at)
                          : detail.status === "PENDING"
                            ? "Calculated upon approval"
                            : detail.status === "APPROVED" && detail.expires_at
                              ? formatTs(detail.expires_at)
                              : "Not executed"}
                    </span>
                  </div>
                  {(detail.reason ?? relatedAlert?.detection_reason) && (
                    <div className="approval-kv-full">
                      <span className="approval-kv-label">Reason</span>
                      <p>{detail.reason ?? relatedAlert?.detection_reason}</p>
                    </div>
                  )}
                </div>
              </div>

              {/* Request & Reviewer Notes */}
              <div className="ai-two-col">
                <div className="ai-section-block">
                  <h3>Request Note</h3>
                  <p>{requestNote || "No request note recorded."}</p>
                </div>
                <div className="ai-section-block">
                  <h3>Reviewer Note</h3>
                  <p>
                    {detail.reviewer_note ||
                      (detail.status === "PENDING"
                        ? "Awaiting review note."
                        : "No reviewer note provided.")}
                  </p>
                </div>
              </div>

              {/* Pending Review Controls */}
              {detail.status === "PENDING" && (
                <div className="ai-section-block is-actions">
                  <h3>
                    <ShieldCheck size={14} aria-hidden="true" />
                    <span>Review Decision</span>
                  </h3>
                  {detail.proposed_action === "BLOCK" && (
                    <div className="approval-duration-wrap">
                      <label
                        htmlFor="approval-block-duration"
                        className="controls-field-label approval-note-label"
                      >
                        Block Duration
                      </label>
                      <select
                        id="approval-block-duration"
                        className="controls-select"
                        value={selectedDuration}
                        onChange={(e) => setSelectedDuration(e.target.value)}
                        disabled={reviewingAction !== null}
                      >
                        {allowedDurationOptions.map((opt) => (
                          <option key={opt.value} value={opt.value}>
                            {opt.label}
                          </option>
                        ))}
                      </select>
                      {!isAdmin && (
                        <span className="approval-duration-hint">
                          Temporary durations available for ANALYST; Permanent requires ADMIN role.
                        </span>
                      )}
                    </div>
                  )}
                  <label
                    htmlFor="approval-reviewer-note"
                    className="controls-field-label approval-note-label"
                  >
                    Optional Reviewer Note
                  </label>
                  <textarea
                    id="approval-reviewer-note"
                    className="approval-note-input"
                    rows={2}
                    maxLength={500}
                    value={reviewerNote}
                    onChange={(e) => setReviewerNote(e.target.value)}
                    disabled={reviewingAction !== null}
                    placeholder="Document investigation findings or rationale (optional, max 500 chars)..."
                  />
                  <div className="approval-review-actions">
                    <button
                      type="button"
                      className="approval-decision-btn is-approve"
                      disabled={reviewingAction !== null}
                      onClick={() => void handleReview("APPROVED")}
                    >
                      <CheckCircle2 size={14} />
                      <span>
                        {reviewingAction === "APPROVED"
                          ? "Approving..."
                          : `Approve ${detail.proposed_action}`}
                      </span>
                    </button>
                    <button
                      type="button"
                      className="approval-decision-btn is-reject"
                      disabled={reviewingAction !== null}
                      onClick={() => void handleReview("REJECTED")}
                    >
                      <XCircle size={14} />
                      <span>
                        {reviewingAction === "REJECTED"
                          ? "Rejecting..."
                          : "Reject Request"}
                      </span>
                    </button>
                  </div>
                  <p className="ai-confidence-callout">
                    Approving executes the SQLite simulated blocklist policy
                    atomically under authenticated operator{" "}
                    <code>{currentUser.username}</code> ({currentUser.role}, user #
                    {currentUser.id}); host firewall rules are never modified.
                  </p>
                </div>
              )}

              {/* Complete Immutable Audit History */}
              <div className="ai-section-block">
                <h3>
                  <History size={14} aria-hidden="true" />
                  <span>
                    Audit History ({detail.audit_history.length}{" "}
                    {detail.audit_history.length === 1 ? "event" : "events"})
                  </span>
                </h3>
                {detail.audit_history.length === 0 ? (
                  <p>No audit events recorded.</p>
                ) : (
                  <ul className="approval-audit-list">
                    {detail.audit_history.map((entry) => (
                      <li key={entry.id} className="approval-audit-item">
                        <div className="approval-audit-top">
                          <span className="approval-audit-transition">
                            <strong>{entry.event_type}</strong>
                            <span className="ai-muted">
                              {" "}
                              (
                              {entry.previous_status
                                ? `${entry.previous_status} → ${entry.new_status}`
                                : entry.new_status}
                              )
                            </span>
                          </span>
                          <span className="mono approval-audit-time">
                            {formatTs(entry.created_at)}
                          </span>
                        </div>
                        <div className="approval-audit-meta">
                          Actor: <code>{entry.actor}</code>
                          {entry.actor_user_id != null
                            ? ` (user #${entry.actor_user_id})`
                            : ""}
                          {entry.adapter_name ? ` · Adapter: ${entry.adapter_name}` : ""}
                          {entry.execution_status ? ` · Exec: ${entry.execution_status}` : ""}
                          {entry.error_detail ? ` · Error: ${entry.error_detail}` : ""}
                          {entry.rollback_info ? ` · Rollback: ${entry.rollback_info}` : ""}
                          {entry.note ? ` · "${entry.note}"` : ""}
                        </div>
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
