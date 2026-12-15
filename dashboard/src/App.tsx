import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
} from "lucide-react";
import {
  blockIp,
  createApprovalRequest,
  explainAlert,
  getAIIncidents,
  getAIStatus,
  getAlerts,
  getApprovals,
  getBlocklist,
  getBootstrapStatus,
  getCurrentSession,
  getFirewallOverview,
  getHealth,
  getHybridStatus,
  getNotifications,
  getStats,
  getTrafficControls,
  getUsers,
  logout,
  markAllNotificationsRead,
  markNotificationRead,
  removeTrafficPolicy,
  resetDemoData,
  saveTrafficPolicy,
  setUnauthorizedHandler,
  unblockIp,
} from "./api/client";
import type {
  AIStatusResponse,
  AlertExplanationResponse,
  AlertItem,
  ApprovalListResponse,
  ApprovalStatus,
  AuthSessionResponse,
  BlocklistItem,
  BootstrapStatusResponse,
  FirewallOverviewResponse,
  HybridStatusResponse,
  IncidentListResponse,
  NotificationItem,
  NotificationListResponse,
  StatsResponse,
  TrafficControlsResponse,
  TrafficPolicyRequestPayload,
  TrafficPolicyType,
  UserPublic,
} from "./api/types";
import { AISecurityAnalyst } from "./components/AISecurityAnalyst";
import { AlertExplanationModal } from "./components/AlertExplanationModal";
import { AlertsTable } from "./components/AlertsTable";
import { ApprovalsPanel } from "./components/ApprovalsPanel";
import { AttackChart } from "./components/AttackChart";
import { Blocklist, type ActionFeedback } from "./components/Blocklist";
import { FirewallEnforcementPanel } from "./components/FirewallEnforcementPanel";
import { Header } from "./components/Header";
import { KPICards } from "./components/KPICards";
import { LoginPage } from "./components/LoginPage";
import { SettingsPanel } from "./components/SettingsPanel";
import { NAV_ITEMS, Sidebar, type NavSectionId } from "./components/Sidebar";
import { SystemStatusPanel } from "./components/SystemStatusPanel";
import { TopSuspiciousIPs } from "./components/TopSuspiciousIPs";
import { TrafficChart } from "./components/TrafficChart";
import { TrafficControls } from "./components/TrafficControls";
import { TrafficMonitorIPs } from "./components/TrafficMonitorIPs";
import { UserManagementPanel } from "./components/UserManagementPanel";

const POLL_INTERVAL_MS = 2000;

const SECTION_DESCRIPTIONS: Record<NavSectionId, string> = {
  overview:
    "Real-time network intrusion visibility, threat distribution, and service health.",
  traffic:
    "Minute-by-minute normal vs. malicious flow telemetry and observed host policies.",
  controls:
    "Administrator manual block, allowlist, and monitor-only IP policies with audit log.",
  approvals:
    "Human-in-the-loop response approval queue, alert context, and immutable audit trail.",
  firewall:
    "Controlled firewall enforcement monitor, simulated rules, dry-run validation, and rollback trace.",
  alerts:
    "Newest security detections flagged or auto-blocked by the Random Forest policy.",
  ai:
    "Advisory AI alert explanations, correlated incident investigations, and controlled SOC chat.",
  analysis:
    "Attack category breakdown, source host rankings, and detection telemetry.",
  blocklist:
    "Actively blocked source IPs with simulated enforcement expiry and manual unblock.",
  users:
    "Administrator-only operator provisioning, RBAC role assignments, and session revocation.",
  settings:
    "Backend API bindings, polling status, enforcement scope, and demo data reset.",
};

function App() {
  const [authChecking, setAuthChecking] = useState<boolean>(true);
  const [currentUser, setCurrentUser] = useState<UserPublic | null>(null);
  const [bootstrapStatus, setBootstrapStatus] =
    useState<BootstrapStatusResponse | null>(null);
  const [sessionExpiredNotice, setSessionExpiredNotice] = useState<string | null>(
    null
  );
  const [loggingOut, setLoggingOut] = useState<boolean>(false);
  const [usersList, setUsersList] = useState<UserPublic[]>([]);
  const [usersLoading, setUsersLoading] = useState<boolean>(false);
  const [usersError, setUsersError] = useState<string | null>(null);

  const [activeSection, setActiveSection] = useState<NavSectionId>("overview");
  const [searchQuery, setSearchQuery] = useState<string>("");
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [statsError, setStatsError] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [alertsError, setAlertsError] = useState<string | null>(null);
  const [blocklist, setBlocklist] = useState<BlocklistItem[]>([]);
  const [blocklistError, setBlocklistError] = useState<string | null>(null);
  const [unblockingIp, setUnblockingIp] = useState<string | null>(null);
  const [blockingIp, setBlockingIp] = useState<string | null>(null);
  const [blockFeedback, setBlockFeedback] = useState<ActionFeedback | null>(
    null
  );
  const [resetConfirmOpen, setResetConfirmOpen] = useState<boolean>(false);
  const [resetting, setResetting] = useState<boolean>(false);
  const [resetFeedback, setResetFeedback] = useState<ActionFeedback | null>(
    null
  );
  const [apiConnected, setApiConnected] = useState<boolean>(false);
  const [modelLoaded, setModelLoaded] = useState<boolean>(false);
  const [hybridStatus, setHybridStatus] =
    useState<HybridStatusResponse | null>(null);
  const [trafficControls, setTrafficControls] =
    useState<TrafficControlsResponse | null>(null);
  const [controlsError, setControlsError] = useState<string | null>(null);
  const [controlsSaving, setControlsSaving] = useState<boolean>(false);
  const [controlsFeedback, setControlsFeedback] =
    useState<ActionFeedback | null>(null);
  const [prefillControlIp, setPrefillControlIp] = useState<string | null>(null);
  const [aiStatus, setAiStatus] = useState<AIStatusResponse | null>(null);
  const [aiIncidents, setAiIncidents] = useState<IncidentListResponse | null>(null);
  const [aiError, setAiError] = useState<string | null>(null);
  const [approvalsData, setApprovalsData] = useState<ApprovalListResponse | null>(null);
  const [approvalsError, setApprovalsError] = useState<string | null>(null);
  const [firewallData, setFirewallData] = useState<FirewallOverviewResponse | null>(null);
  const [firewallError, setFirewallError] = useState<string | null>(null);
  const [approvalStatusFilter, setApprovalStatusFilter] = useState<
    "ALL" | ApprovalStatus
  >("ALL");
  const approvalStatusFilterRef = useRef<"ALL" | ApprovalStatus>("ALL");
  approvalStatusFilterRef.current = approvalStatusFilter;
  const [focusApprovalId, setFocusApprovalId] = useState<number | null>(null);
  const [notificationsData, setNotificationsData] =
    useState<NotificationListResponse | null>(null);
  const [notificationsError, setNotificationsError] = useState<string | null>(null);
  const [notificationsMutating, setNotificationsMutating] =
    useState<boolean>(false);
  const [explainingAlert, setExplainingAlert] = useState<AlertItem | null>(null);
  const [proposingAlertId, setProposingAlertId] = useState<number | null>(null);
  const [approvalFeedback, setApprovalFeedback] = useState<{
    type: "success" | "error";
    message: string;
    approvalId?: number;
  } | null>(null);
  const [explainModalOpen, setExplainModalOpen] = useState<boolean>(false);
  const [explainLoading, setExplainLoading] = useState<boolean>(false);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [explainData, setExplainData] =
    useState<AlertExplanationResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);

  const isMountedRef = useRef<boolean>(true);
  const currentUserRef = useRef<UserPublic | null>(null);
  currentUserRef.current = currentUser;

  const clearOperationalState = useCallback(() => {
    setStats(null);
    setAlerts([]);
    setBlocklist([]);
    setHybridStatus(null);
    setTrafficControls(null);
    setAiStatus(null);
    setAiIncidents(null);
    setApprovalsData(null);
    setFirewallData(null);
    setNotificationsData(null);
    setUsersList([]);
    setSearchQuery("");
    setExplainModalOpen(false);
    setResetConfirmOpen(false);
    setActiveSection("overview");
  }, []);

  const refreshBootstrapStatus = useCallback(async () => {
    try {
      const boot = await getBootstrapStatus();
      if (isMountedRef.current) {
        setBootstrapStatus(boot);
      }
    } catch {
      // Login page remains usable even if bootstrap status fetch temporarily fails
    }
  }, []);

  const refreshUsers = useCallback(async () => {
    if (currentUserRef.current?.role !== "ADMIN") {
      return;
    }
    setUsersLoading(true);
    try {
      const res = await getUsers();
      if (isMountedRef.current) {
        setUsersList(res.users);
        setUsersError(null);
      }
    } catch (err) {
      if (isMountedRef.current) {
        setUsersError(
          err instanceof Error ? err.message : "Failed to load user accounts"
        );
      }
    } finally {
      if (isMountedRef.current) {
        setUsersLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      if (!isMountedRef.current) {
        return;
      }
      if (currentUserRef.current !== null) {
        setSessionExpiredNotice(
          "Your session expired or was revoked. Please sign in again."
        );
      }
      setCurrentUser(null);
      clearOperationalState();
      void refreshBootstrapStatus();
    });
    return () => setUnauthorizedHandler(null);
  }, [clearOperationalState, refreshBootstrapStatus]);

  useEffect(() => {
    let active = true;
    const initAuth = async () => {
      try {
        const [sessionRes, bootRes] = await Promise.allSettled([
          getCurrentSession(),
          getBootstrapStatus(),
        ]);
        if (!active) {
          return;
        }
        if (bootRes.status === "fulfilled") {
          setBootstrapStatus(bootRes.value);
        }
        if (sessionRes.status === "fulfilled") {
          setCurrentUser(sessionRes.value.user);
          setSessionExpiredNotice(null);
        } else {
          setCurrentUser(null);
        }
      } finally {
        if (active) {
          setAuthChecking(false);
        }
      }
    };
    void initAuth();
    return () => {
      active = false;
    };
  }, []);

  const handleAuthenticated = useCallback(
    (session: AuthSessionResponse) => {
      setCurrentUser(session.user);
      setSessionExpiredNotice(null);
      setActiveSection("overview");
      setLoading(true);
      if (session.user.role === "ADMIN") {
        void (async () => {
          try {
            const res = await getUsers();
            if (isMountedRef.current) {
              setUsersList(res.users);
              setUsersError(null);
            }
          } catch {
            // Will retry cleanly via UserManagementPanel refresh or polling
          }
        })();
      }
    },
    []
  );

  const handleLogout = useCallback(async () => {
    setLoggingOut(true);
    try {
      await logout();
    } catch {
      // Cookies/local state are cleared client-side even if session already expired
    } finally {
      if (isMountedRef.current) {
        setCurrentUser(null);
        setSessionExpiredNotice(null);
        clearOperationalState();
        setLoggingOut(false);
        void refreshBootstrapStatus();
      }
    }
  }, [clearOperationalState, refreshBootstrapStatus]);

  const fetchTelemetry = useCallback(async () => {
    if (!currentUserRef.current) {
      return;
    }
    const [
      healthResult,
      statsResult,
      alertsResult,
      blocklistResult,
      hybridResult,
      controlsResult,
      aiStatusResult,
      aiIncidentsResult,
      approvalsResult,
      notificationsResult,
      firewallResult,
    ] = await Promise.allSettled([
      getHealth(),
      getStats(),
      getAlerts(20),
      getBlocklist(),
      getHybridStatus(),
      getTrafficControls(),
      getAIStatus(),
      getAIIncidents(),
      getApprovals(
        approvalStatusFilterRef.current === "ALL"
          ? undefined
          : { status: approvalStatusFilterRef.current }
      ),
      getNotifications({ limit: 50 }),
      getFirewallOverview(100),
    ]);

    if (!isMountedRef.current) {
      return;
    }

    const errors: string[] = [];

    if (healthResult.status === "fulfilled") {
      setApiConnected(healthResult.value.status === "ok");
      setModelLoaded(healthResult.value.model_loaded);
    } else {
      setApiConnected(false);
      setModelLoaded(false);
      const msg =
        healthResult.reason instanceof Error
          ? healthResult.reason.message
          : "Health check failed";
      errors.push(msg);
    }

    if (statsResult.status === "fulfilled") {
      setStats(statsResult.value);
      setStatsError(null);
      setLastUpdated(new Date().toLocaleTimeString());
    } else {
      setStats(null);
      const msg =
        statsResult.reason instanceof Error
          ? statsResult.reason.message
          : "Failed to load statistics";
      setStatsError(msg);
      errors.push(msg);
    }

    if (alertsResult.status === "fulfilled") {
      setAlerts(alertsResult.value);
      setAlertsError(null);
    } else {
      setAlerts([]);
      const msg =
        alertsResult.reason instanceof Error
          ? alertsResult.reason.message
          : "Failed to load alerts";
      setAlertsError(msg);
      errors.push(msg);
    }

    if (blocklistResult.status === "fulfilled") {
      setBlocklist(blocklistResult.value);
      setBlocklistError(null);
    } else {
      setBlocklist([]);
      const msg =
        blocklistResult.reason instanceof Error
          ? blocklistResult.reason.message
          : "Failed to load blocklist";
      setBlocklistError(msg);
      errors.push(msg);
    }

    if (hybridResult.status === "fulfilled") {
      setHybridStatus(hybridResult.value);
    } else {
      setHybridStatus(null);
    }

    if (controlsResult.status === "fulfilled") {
      setTrafficControls(controlsResult.value);
      setControlsError(null);
    } else {
      setTrafficControls(null);
      const msg =
        controlsResult.reason instanceof Error
          ? controlsResult.reason.message
          : "Failed to load traffic controls";
      setControlsError(msg);
    }

    if (aiStatusResult.status === "fulfilled") {
      setAiStatus(aiStatusResult.value);
      setAiError(null);
    } else {
      const msg =
        aiStatusResult.reason instanceof Error
          ? aiStatusResult.reason.message
          : "Failed to load AI overview";
      setAiError(msg);
    }

    if (aiIncidentsResult.status === "fulfilled") {
      setAiIncidents(aiIncidentsResult.value);
    }

    if (approvalsResult.status === "fulfilled") {
      setApprovalsData(approvalsResult.value);
      setApprovalsError(null);
    } else {
      const msg =
        approvalsResult.reason instanceof Error
          ? approvalsResult.reason.message
          : "Failed to load approval requests";
      setApprovalsError(msg);
    }

    if (notificationsResult.status === "fulfilled") {
      setNotificationsData(notificationsResult.value);
      setNotificationsError(null);
    } else {
      const msg =
        notificationsResult.reason instanceof Error
          ? notificationsResult.reason.message
          : "Failed to load notifications";
      setNotificationsError(msg);
    }

    if (firewallResult.status === "fulfilled") {
      setFirewallData(firewallResult.value);
      setFirewallError(null);
    } else {
      const msg =
        firewallResult.reason instanceof Error
          ? firewallResult.reason.message
          : "Failed to load firewall monitoring state";
      setFirewallError(msg);
    }

    setErrorMessage(errors.length > 0 ? errors[0] : null);
    setLoading(false);
  }, []);

  const refreshNotifications = useCallback(async () => {
    try {
      const res = await getNotifications({ limit: 50 });
      if (!isMountedRef.current) {
        return;
      }
      setNotificationsData(res);
      setNotificationsError(null);
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setNotificationsError(
        err instanceof Error ? err.message : "Failed to load notifications"
      );
    }
  }, []);

  const handleMarkNotificationRead = useCallback(
    async (notificationId: number) => {
      setNotificationsMutating(true);
      try {
        await markNotificationRead(notificationId);
        await refreshNotifications();
      } catch (err) {
        if (isMountedRef.current) {
          setNotificationsError(
            err instanceof Error
              ? err.message
              : `Failed to mark notification #${notificationId} as read`
          );
        }
      } finally {
        if (isMountedRef.current) {
          setNotificationsMutating(false);
        }
      }
    },
    [refreshNotifications]
  );

  const handleMarkAllNotificationsRead = useCallback(async () => {
    setNotificationsMutating(true);
    try {
      await markAllNotificationsRead();
      await refreshNotifications();
    } catch (err) {
      if (isMountedRef.current) {
        setNotificationsError(
          err instanceof Error
            ? err.message
            : "Failed to mark all notifications as read"
        );
      }
    } finally {
      if (isMountedRef.current) {
        setNotificationsMutating(false);
      }
    }
  }, [refreshNotifications]);

  const handleOpenNotificationApproval = useCallback(
    async (item: NotificationItem) => {
      if (!item.is_read) {
        void handleMarkNotificationRead(item.id);
      }
      if (item.related_approval_id !== null) {
        setApprovalStatusFilter("ALL");
        setFocusApprovalId(item.related_approval_id);
        setActiveSection("approvals");
        try {
          const refreshed = await getApprovals();
          if (isMountedRef.current) {
            setApprovalsData(refreshed);
            setApprovalsError(null);
          }
        } catch {
          // Existing approvals error handling displays fetch failure if backend is offline
        }
      }
    },
    [handleMarkNotificationRead]
  );

  const refreshApprovals = useCallback(async (status?: ApprovalStatus) => {
    try {
      const res = await getApprovals(status ? { status } : undefined);
      if (!isMountedRef.current) {
        return;
      }
      setApprovalsData(res);
      setApprovalsError(null);
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      setApprovalsError(
        err instanceof Error
          ? err.message
          : "Failed to load approval requests"
      );
    }
  }, []);

  useEffect(() => {
    isMountedRef.current = true;
    if (!currentUser) {
      return () => {
        isMountedRef.current = false;
      };
    }

    void fetchTelemetry();
    if (currentUser.role === "ADMIN") {
      void refreshUsers();
    }

    const intervalId = window.setInterval(() => {
      void fetchTelemetry();
    }, POLL_INTERVAL_MS);

    return () => {
      isMountedRef.current = false;
      window.clearInterval(intervalId);
    };
  }, [currentUser, fetchTelemetry, refreshUsers]);

  const handleBlock = useCallback(
    async (ip: string, reason = "Manual admin block", minutes = 15) => {
      setBlockingIp(ip);
      setBlockFeedback(null);
      try {
        const res = await blockIp({ ip, reason, minutes });
        if (!isMountedRef.current) {
          return;
        }
        setBlockFeedback({
          type: "success",
          message:
            res.status === "already_blocked"
              ? `${res.block.ip} is already actively blocked.`
              : `Blocked ${res.block.ip} for ${minutes} min (${reason}).`,
        });
        await fetchTelemetry();
      } catch (err) {
        if (!isMountedRef.current) {
          return;
        }
        const message =
          err instanceof Error ? err.message : `Failed to block ${ip}`;
        setBlockFeedback({ type: "error", message });
      } finally {
        if (isMountedRef.current) {
          setBlockingIp(null);
        }
      }
    },
    [fetchTelemetry]
  );

  const handleUnblock = useCallback(
    async (ip: string) => {
      setUnblockingIp(ip);
      setBlockFeedback(null);
      try {
        const res = await unblockIp(ip);
        if (!isMountedRef.current) {
          return;
        }
        setBlockFeedback({
          type: "success",
          message: `Unblocked ${res.ip} (${res.updated} active rule cleared).`,
        });
        await fetchTelemetry();
      } catch (err) {
        if (!isMountedRef.current) {
          return;
        }
        const message =
          err instanceof Error ? err.message : `Failed to unblock ${ip}`;
        setBlockFeedback({ type: "error", message });
      } finally {
        if (isMountedRef.current) {
          setUnblockingIp(null);
        }
      }
    },
    [fetchTelemetry]
  );

  const handleSaveTrafficPolicy = useCallback(
    async (payload: TrafficPolicyRequestPayload) => {
      setControlsSaving(true);
      setControlsFeedback(null);
      try {
        const res = await saveTrafficPolicy(payload);
        if (!isMountedRef.current) {
          return;
        }
        const expiryLabel = res.policy.is_permanent
          ? "Permanent"
          : `${payload.minutes} min`;
        const conflictText = res.conflict_warning ? ` ${res.conflict_warning}` : "";
        setControlsFeedback({
          type: "success",
          message: `Applied ${res.policy.policy_type} policy to ${res.policy.ip} (${expiryLabel}).${conflictText}`,
        });
        await fetchTelemetry();
      } catch (err) {
        if (!isMountedRef.current) {
          return;
        }
        const message =
          err instanceof Error ? err.message : "Failed to apply traffic policy.";
        setControlsFeedback({ type: "error", message });
      } finally {
        if (isMountedRef.current) {
          setControlsSaving(false);
        }
      }
    },
    [fetchTelemetry]
  );

  const handleRemoveTrafficPolicy = useCallback(
    async (policyType: TrafficPolicyType, ip: string) => {
      setControlsSaving(true);
      setControlsFeedback(null);
      try {
        const res = await removeTrafficPolicy(policyType, ip);
        if (!isMountedRef.current) {
          return;
        }
        setControlsFeedback({
          type: "success",
          message: `Removed ${res.policy_type} policy for ${res.ip} (${res.updated} deactivated).`,
        });
        await fetchTelemetry();
      } catch (err) {
        if (!isMountedRef.current) {
          return;
        }
        const message =
          err instanceof Error ? err.message : `Failed to remove policy for ${ip}`;
        setControlsFeedback({ type: "error", message });
      } finally {
        if (isMountedRef.current) {
          setControlsSaving(false);
        }
      }
    },
    [fetchTelemetry]
  );

  const handleSelectIpFromMonitor = useCallback((ip: string) => {
    setPrefillControlIp(ip);
    setControlsFeedback(null);
    setActiveSection("controls");
  }, []);

  const handleExplainAlert = useCallback(
    async (alert: AlertItem, refresh = false) => {
      setExplainingAlert(alert);
      setExplainModalOpen(true);
      setExplainLoading(true);
      setExplainError(null);
      if (refresh) {
        setExplainData(null);
      }
      try {
        const res = await explainAlert(alert.id, refresh);
        if (!isMountedRef.current) {
          return;
        }
        setExplainData(res);
        void fetchTelemetry();
      } catch (err) {
        if (!isMountedRef.current) {
          return;
        }
        setExplainData(null);
        setExplainError(
          err instanceof Error
            ? err.message
            : `Failed to generate AI explanation for Alert #${alert.id}`
        );
      } finally {
        if (isMountedRef.current) {
          setExplainLoading(false);
        }
      }
    },
    [fetchTelemetry]
  );

  const handleOpenApprovalById = useCallback((approvalId: number) => {
    setApprovalStatusFilter("ALL");
    setFocusApprovalId(approvalId);
    setActiveSection("approvals");
  }, []);

  const handleProposeBlockFromAlert = useCallback(
    async (alert: AlertItem) => {
      setProposingAlertId(alert.id);
      setApprovalFeedback(null);
      try {
        const res = await createApprovalRequest({
          alert_id: alert.id,
          source_ip: alert.src_ip,
          proposed_action: "BLOCK",
          block_duration_minutes: 15,
          note:
            alert.detection_reason ??
            `Proposed BLOCK from Alert #${alert.id} (${alert.attack_type})`,
        });
        if (!isMountedRef.current) {
          return;
        }
        setApprovalFeedback({
          type: "success",
          approvalId: res.id,
          message: res.already_exists
            ? `An approval request already exists for ${res.source_ip} (Approval #${res.id}, ${res.status}).`
            : `Submitted Approval #${res.id} (BLOCK ${res.source_ip}, Alert #${alert.id}) to Approvals queue without blocking immediately.`,
        });
        await fetchTelemetry();
      } catch (err) {
        if (!isMountedRef.current) {
          return;
        }
        const message =
          err instanceof Error
            ? err.message
            : `Failed to propose BLOCK for Alert #${alert.id}`;
        setApprovalFeedback({ type: "error", message });
      } finally {
        if (isMountedRef.current) {
          setProposingAlertId(null);
        }
      }
    },
    [fetchTelemetry]
  );

  const handleConfirmReset = useCallback(async () => {
    if (resetting) {
      return;
    }
    setResetting(true);
    setResetFeedback(null);
    try {
      await resetDemoData();
      if (!isMountedRef.current) {
        return;
      }
      setBlockFeedback(null);
      setResetConfirmOpen(false);
      setResetFeedback({
        type: "success",
        message:
          "Demo data reset: all flows, alerts, and blocklist entries were cleared.",
      });
      await fetchTelemetry();
    } catch (err) {
      if (!isMountedRef.current) {
        return;
      }
      const message =
        err instanceof Error ? err.message : "Failed to reset demo data.";
      setResetFeedback({ type: "error", message });
      setResetConfirmOpen(false);
    } finally {
      if (isMountedRef.current) {
        setResetting(false);
      }
    }
  }, [fetchTelemetry, resetting]);

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const filteredAlerts = useMemo(() => {
    if (!normalizedQuery) {
      return alerts;
    }
    return alerts.filter(
      (item) =>
        item.src_ip.toLowerCase().includes(normalizedQuery) ||
        item.attack_type.toLowerCase().includes(normalizedQuery) ||
        item.severity.toLowerCase().includes(normalizedQuery) ||
        item.status.toLowerCase().includes(normalizedQuery) ||
        (item.detection_source ?? "").toLowerCase().includes(normalizedQuery) ||
        (item.detection_status ?? "").toLowerCase().includes(normalizedQuery)
    );
  }, [alerts, normalizedQuery]);

  const filteredBlocklist = useMemo(() => {
    if (!normalizedQuery) {
      return blocklist;
    }
    return blocklist.filter(
      (item) =>
        item.ip.toLowerCase().includes(normalizedQuery) ||
        item.reason.toLowerCase().includes(normalizedQuery) ||
        item.blocked_by.toLowerCase().includes(normalizedQuery)
    );
  }, [blocklist, normalizedQuery]);

  const filteredSuspiciousIps = useMemo(() => {
    const raw = stats?.top_source_ips ?? [];
    if (!normalizedQuery) {
      return raw;
    }
    return raw.filter((item) => item.ip.toLowerCase().includes(normalizedQuery));
  }, [stats?.top_source_ips, normalizedQuery]);

  const filteredObservedIps = useMemo(() => {
    const raw = trafficControls?.observed_ips ?? [];
    if (!normalizedQuery) {
      return raw;
    }
    return raw.filter(
      (item) =>
        item.ip.toLowerCase().includes(normalizedQuery) ||
        item.active_policies.some((p) => p.toLowerCase().includes(normalizedQuery))
    );
  }, [trafficControls?.observed_ips, normalizedQuery]);

  const blockedIpSet = useMemo(
    () =>
      new Set(
        blocklist.filter((item) => item.active === 1).map((item) => item.ip)
      ),
    [blocklist]
  );

  const pendingApprovalByIp = useMemo(() => {
    const map = new Map<string, number>();
    for (const item of approvalsData?.approvals ?? []) {
      if (
        item.status === "PENDING" &&
        item.proposed_action === "BLOCK" &&
        !map.has(item.source_ip)
      ) {
        map.set(item.source_ip, item.id);
      }
    }
    return map;
  }, [approvalsData?.approvals]);

  const busyBlockIp = blockingIp ?? unblockingIp;

  const newAlertCount =
    alertsError === null && apiConnected
      ? alerts.filter((item) => item.status.trim().toLowerCase() === "new").length
      : null;

  const isAdmin = currentUser?.role === "ADMIN";
  const effectiveSection: NavSectionId =
    activeSection === "users" && !isAdmin ? "overview" : activeSection;

  const currentItem =
    NAV_ITEMS.find((item) => item.id === effectiveSection) ?? NAV_ITEMS[0];

  if (authChecking) {
    return (
      <div className="login-shell">
        <div className="login-card login-loading-card" role="status">
          Verifying ThreatLens session...
        </div>
      </div>
    );
  }

  if (!currentUser) {
    return (
      <LoginPage
        bootstrapStatus={bootstrapStatus}
        sessionExpiredNotice={sessionExpiredNotice}
        onAuthenticated={handleAuthenticated}
        onRefreshBootstrapStatus={refreshBootstrapStatus}
      />
    );
  }

  return (
    <div className="app-shell">
      <Sidebar
        activeSection={effectiveSection}
        onSelectSection={setActiveSection}
        userRole={currentUser.role}
        alertCount={newAlertCount ?? undefined}
        blockCount={blocklistError === null ? blocklist.length : undefined}
        policyCount={trafficControls?.active_policies.length}
        pendingApprovalCount={
          approvalsError === null ? approvalsData?.pending_count : undefined
        }
        firewallAlertCount={
          firewallError === null ? firewallData?.metrics.failed_executions : undefined
        }
        aiIncidentCount={aiStatus?.awaiting_review_incidents}
        resetting={resetting}
        onRequestReset={() => {
          setResetFeedback(null);
          setResetConfirmOpen(true);
        }}
      />

      <div className="workspace">
        <Header
          sectionTitle={currentItem.label}
          sectionDescription={SECTION_DESCRIPTIONS[effectiveSection]}
          apiConnected={apiConnected}
          modelLoaded={modelLoaded}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          alertCount={newAlertCount}
          onOpenAlerts={() => setActiveSection("alerts")}
          notifications={notificationsData?.notifications ?? []}
          unreadNotificationCount={
            notificationsError === null && notificationsData !== null
              ? notificationsData.unread_count
              : null
          }
          notificationsLoading={loading}
          notificationsError={notificationsError}
          notificationsMutating={notificationsMutating}
          onMarkNotificationRead={handleMarkNotificationRead}
          onMarkAllNotificationsRead={handleMarkAllNotificationsRead}
          onOpenNotificationApproval={handleOpenNotificationApproval}
          currentUser={currentUser}
          loggingOut={loggingOut}
          onLogout={handleLogout}
        />

        <main className="main-content">
          {errorMessage && (
            <div className="error-banner" role="alert">
              <AlertCircle size={17} />
              <span>
                Backend API unreachable or returned an error: {errorMessage}
              </span>
            </div>
          )}

          {resetFeedback && (
            <div
              className={`action-feedback is-${resetFeedback.type}`}
              role="status"
            >
              {resetFeedback.type === "success" ? (
                <CheckCircle2 size={16} />
              ) : (
                <AlertCircle size={16} />
              )}
              <span>{resetFeedback.message}</span>
            </div>
          )}

          {effectiveSection !== "blocklist" && blockFeedback && (
            <div
              className={`action-feedback is-${blockFeedback.type}`}
              role="status"
            >
              {blockFeedback.type === "success" ? (
                <CheckCircle2 size={16} />
              ) : (
                <AlertCircle size={16} />
              )}
              <span>{blockFeedback.message}</span>
            </div>
          )}

          {approvalFeedback && (
            <div
              className={`action-feedback is-${approvalFeedback.type} is-with-action`}
              role="status"
            >
              <div className="action-feedback-main">
                {approvalFeedback.type === "success" ? (
                  <CheckCircle2 size={16} />
                ) : (
                  <AlertCircle size={16} />
                )}
                <span>{approvalFeedback.message}</span>
              </div>
              {approvalFeedback.approvalId !== undefined && (
                <button
                  type="button"
                  className="approval-link-btn is-compact"
                  onClick={() => handleOpenApprovalById(approvalFeedback.approvalId!)}
                >
                  <span>View Approval #{approvalFeedback.approvalId}</span>
                </button>
              )}
            </div>
          )}

          {effectiveSection === "overview" && (
            <>
              <KPICards
                stats={stats}
                alerts={alerts}
                alertsError={alertsError}
                hybridStatus={hybridStatus}
                loading={loading}
              />

              <div className="analytics-grid">
                <TrafficChart
                  data={stats?.flows_per_minute ?? []}
                  totalFlows={stats?.total_flows ?? null}
                  loading={loading}
                  error={statsError}
                />
                <AttackChart
                  attacksByType={stats?.attacks_by_type ?? null}
                  loading={loading}
                  error={statsError}
                />
              </div>

              <div className="operations-grid">
                <AlertsTable
                  alerts={filteredAlerts}
                  loading={loading}
                  error={alertsError}
                  searchQuery={searchQuery}
                  limitHint={8}
                  blockedIps={blockedIpSet}
                  pendingApprovalByIp={pendingApprovalByIp}
                  busyIp={busyBlockIp}
                  explainingAlertId={explainLoading && explainingAlert ? explainingAlert.id : null}
                  proposingAlertId={proposingAlertId}
                  onExplain={(alert) => void handleExplainAlert(alert, false)}
                  onProposeBlock={handleProposeBlockFromAlert}
                  onOpenApproval={handleOpenApprovalById}
                  onBlock={
                    isAdmin ? (ip, reason) => handleBlock(ip, reason, 15) : undefined
                  }
                  onUnblock={isAdmin ? handleUnblock : undefined}
                />
                <div className="operations-side">
                  <SystemStatusPanel
                    apiConnected={apiConnected}
                    modelLoaded={modelLoaded}
                    hybridStatus={hybridStatus}
                    statsAvailable={stats !== null && statsError === null}
                    alertsAvailable={alertsError === null}
                    blocklistAvailable={blocklistError === null}
                    avgLatencyMs={stats?.avg_latency_ms ?? null}
                    droppedFlows={stats?.dropped_by_blocklist ?? null}
                    lastUpdated={lastUpdated}
                  />
                  <TopSuspiciousIPs
                    items={filteredSuspiciousIps}
                    loading={loading}
                    error={statsError}
                    searchQuery={searchQuery}
                    blockedIps={blockedIpSet}
                    busyIp={busyBlockIp}
                    onBlock={
                      isAdmin ? (ip, reason) => handleBlock(ip, reason, 15) : undefined
                    }
                    onUnblock={isAdmin ? handleUnblock : undefined}
                  />
                </div>
              </div>
            </>
          )}

          {effectiveSection === "traffic" && (
            <>
              <TrafficChart
                data={stats?.flows_per_minute ?? []}
                totalFlows={stats?.total_flows ?? null}
                loading={loading}
                error={statsError}
              />
              <TrafficMonitorIPs
                items={filteredObservedIps}
                loading={loading}
                error={controlsError}
                searchQuery={searchQuery}
                canManagePolicies={isAdmin}
                onSelectForControl={handleSelectIpFromMonitor}
              />
              <TopSuspiciousIPs
                items={filteredSuspiciousIps}
                loading={loading}
                error={statsError}
                searchQuery={searchQuery}
                blockedIps={blockedIpSet}
                busyIp={busyBlockIp}
                onBlock={
                  isAdmin ? (ip, reason) => handleBlock(ip, reason, 15) : undefined
                }
                onUnblock={isAdmin ? handleUnblock : undefined}
              />
            </>
          )}

          {effectiveSection === "controls" && (
            <TrafficControls
              data={trafficControls}
              loading={loading}
              error={controlsError}
              canManagePolicies={isAdmin}
              prefillIp={prefillControlIp}
              onClearPrefillIp={() => setPrefillControlIp(null)}
              globalSearchQuery={searchQuery}
              saving={controlsSaving}
              feedback={controlsFeedback}
              onSavePolicy={handleSaveTrafficPolicy}
              onRemovePolicy={handleRemoveTrafficPolicy}
            />
          )}

          {effectiveSection === "approvals" && (
            <ApprovalsPanel
              listData={approvalsData}
              alerts={alerts}
              currentUser={currentUser}
              loading={loading}
              error={approvalsError}
              statusFilter={approvalStatusFilter}
              onStatusFilterChange={setApprovalStatusFilter}
              focusApprovalId={focusApprovalId}
              onClearFocusApproval={() => setFocusApprovalId(null)}
              globalSearchQuery={searchQuery}
              onRefreshApprovals={refreshApprovals}
              onReviewCompleted={fetchTelemetry}
              onOpenRelatedAlert={(ip) => {
                setSearchQuery(ip);
                setActiveSection("alerts");
              }}
              onOpenRelatedBlocklist={(ip) => {
                setSearchQuery(ip);
                setActiveSection("blocklist");
              }}
            />
          )}

          {effectiveSection === "firewall" && (
            <FirewallEnforcementPanel
              data={firewallData}
              currentUser={currentUser}
              loading={loading}
              error={firewallError}
              globalSearchQuery={searchQuery}
              onRefresh={fetchTelemetry}
              onOpenApproval={handleOpenApprovalById}
            />
          )}

          {effectiveSection === "alerts" && (
            <AlertsTable
              alerts={filteredAlerts}
              loading={loading}
              error={alertsError}
              searchQuery={searchQuery}
              blockedIps={blockedIpSet}
              pendingApprovalByIp={pendingApprovalByIp}
              busyIp={busyBlockIp}
              explainingAlertId={explainLoading && explainingAlert ? explainingAlert.id : null}
              proposingAlertId={proposingAlertId}
              onExplain={(alert) => void handleExplainAlert(alert, false)}
              onProposeBlock={handleProposeBlockFromAlert}
              onOpenApproval={handleOpenApprovalById}
              onBlock={
                isAdmin ? (ip, reason) => handleBlock(ip, reason, 15) : undefined
              }
              onUnblock={isAdmin ? handleUnblock : undefined}
            />
          )}

          {effectiveSection === "ai" && (
            <AISecurityAnalyst
              aiStatus={aiStatus}
              incidentsData={aiIncidents}
              loading={loading}
              error={aiError}
              globalSearchQuery={searchQuery}
              onRefreshAIState={fetchTelemetry}
            />
          )}

          {effectiveSection === "analysis" && (
            <>
              <div className="analytics-grid">
                <AttackChart
                  attacksByType={stats?.attacks_by_type ?? null}
                  loading={loading}
                  error={statsError}
                />
                <TopSuspiciousIPs
                  items={filteredSuspiciousIps}
                  loading={loading}
                  error={statsError}
                  searchQuery={searchQuery}
                  blockedIps={blockedIpSet}
                  busyIp={busyBlockIp}
                  onBlock={
                    isAdmin ? (ip, reason) => handleBlock(ip, reason, 15) : undefined
                  }
                  onUnblock={isAdmin ? handleUnblock : undefined}
                />
              </div>
              <SystemStatusPanel
                apiConnected={apiConnected}
                modelLoaded={modelLoaded}
                hybridStatus={hybridStatus}
                statsAvailable={stats !== null && statsError === null}
                alertsAvailable={alertsError === null}
                blocklistAvailable={blocklistError === null}
                avgLatencyMs={stats?.avg_latency_ms ?? null}
                droppedFlows={stats?.dropped_by_blocklist ?? null}
                lastUpdated={lastUpdated}
              />
            </>
          )}

          {effectiveSection === "blocklist" && (
            <Blocklist
              items={filteredBlocklist}
              loading={loading}
              error={blocklistError}
              searchQuery={searchQuery}
              canManagePolicies={isAdmin}
              unblockingIp={unblockingIp}
              blockingIp={blockingIp}
              actionFeedback={blockFeedback}
              onBlock={handleBlock}
              onUnblock={handleUnblock}
            />
          )}

          {effectiveSection === "users" && isAdmin && (
            <UserManagementPanel
              users={usersList}
              currentUser={currentUser}
              loading={usersLoading}
              error={usersError}
              onRefreshUsers={refreshUsers}
            />
          )}

          {effectiveSection === "settings" && (
            <>
              <SystemStatusPanel
                apiConnected={apiConnected}
                modelLoaded={modelLoaded}
                hybridStatus={hybridStatus}
                statsAvailable={stats !== null && statsError === null}
                alertsAvailable={alertsError === null}
                blocklistAvailable={blocklistError === null}
                avgLatencyMs={stats?.avg_latency_ms ?? null}
                droppedFlows={stats?.dropped_by_blocklist ?? null}
                lastUpdated={lastUpdated}
              />
              <SettingsPanel
                apiConnected={apiConnected}
                modelLoaded={modelLoaded}
                lastUpdated={lastUpdated}
                isAdmin={isAdmin}
                resetting={resetting}
                onRequestReset={() => {
                  setResetFeedback(null);
                  setResetConfirmOpen(true);
                }}
              />
            </>
          )}
        </main>
      </div>

      <AlertExplanationModal
        open={explainModalOpen}
        alert={explainingAlert}
        loading={explainLoading}
        error={explainError}
        data={explainData}
        onClose={() => setExplainModalOpen(false)}
        onRegenerate={(alertId) => {
          if (explainingAlert && explainingAlert.id === alertId) {
            void handleExplainAlert(explainingAlert, true);
          }
        }}
      />

      {resetConfirmOpen && (
        <div
          className="modal-backdrop"
          role="dialog"
          aria-modal="true"
          aria-labelledby="reset-dialog-title"
        >
          <div className="modal-card">
            <div className="modal-header">
              <span className="modal-icon" aria-hidden="true">
                <AlertTriangle size={18} />
              </span>
              <h2 id="reset-dialog-title" className="modal-title">
                Reset Demo Data?
              </h2>
            </div>
            <p className="modal-body">
              This will permanently clear all recorded flows, alerts, and
              simulated blocklist entries from the SQLite database. The trained
              ML model and NSL-KDD dataset files will not be affected.
            </p>
            <div className="modal-actions">
              <button
                type="button"
                className="modal-cancel-btn"
                disabled={resetting}
                onClick={() => setResetConfirmOpen(false)}
              >
                Cancel
              </button>
              <button
                type="button"
                className="modal-confirm-btn"
                disabled={resetting}
                onClick={() => void handleConfirmReset()}
              >
                {resetting ? "Resetting..." : "Confirm Reset"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default App;
