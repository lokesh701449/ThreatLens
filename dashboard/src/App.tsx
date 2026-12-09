import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
} from "lucide-react";
import {
  blockIp,
  explainAlert,
  getAIIncidents,
  getAIStatus,
  getAlerts,
  getBlocklist,
  getHealth,
  getHybridStatus,
  getStats,
  getTrafficControls,
  removeTrafficPolicy,
  resetDemoData,
  saveTrafficPolicy,
  unblockIp,
} from "./api/client";
import type {
  AIStatusResponse,
  AlertExplanationResponse,
  AlertItem,
  BlocklistItem,
  HybridStatusResponse,
  IncidentListResponse,
  StatsResponse,
  TrafficControlsResponse,
  TrafficPolicyRequestPayload,
  TrafficPolicyType,
} from "./api/types";
import { AISecurityAnalyst } from "./components/AISecurityAnalyst";
import { AlertExplanationModal } from "./components/AlertExplanationModal";
import { AlertsTable } from "./components/AlertsTable";
import { AttackChart } from "./components/AttackChart";
import { Blocklist, type ActionFeedback } from "./components/Blocklist";
import { Header } from "./components/Header";
import { KPICards } from "./components/KPICards";
import { SettingsPanel } from "./components/SettingsPanel";
import { NAV_ITEMS, Sidebar, type NavSectionId } from "./components/Sidebar";
import { SystemStatusPanel } from "./components/SystemStatusPanel";
import { TopSuspiciousIPs } from "./components/TopSuspiciousIPs";
import { TrafficChart } from "./components/TrafficChart";
import { TrafficControls } from "./components/TrafficControls";
import { TrafficMonitorIPs } from "./components/TrafficMonitorIPs";

const POLL_INTERVAL_MS = 2000;

const SECTION_DESCRIPTIONS: Record<NavSectionId, string> = {
  overview:
    "Real-time network intrusion visibility, threat distribution, and service health.",
  traffic:
    "Minute-by-minute normal vs. malicious flow telemetry and observed host policies.",
  controls:
    "Administrator manual block, allowlist, and monitor-only IP policies with audit log.",
  alerts:
    "Newest security detections flagged or auto-blocked by the Random Forest policy.",
  ai:
    "Advisory AI alert explanations, correlated incident investigations, and controlled SOC chat.",
  analysis:
    "Attack category breakdown, source host rankings, and detection telemetry.",
  blocklist:
    "Actively blocked source IPs with simulated enforcement expiry and manual unblock.",
  settings:
    "Backend API bindings, polling status, enforcement scope, and demo data reset.",
};

function App() {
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
  const [explainingAlert, setExplainingAlert] = useState<AlertItem | null>(null);
  const [explainModalOpen, setExplainModalOpen] = useState<boolean>(false);
  const [explainLoading, setExplainLoading] = useState<boolean>(false);
  const [explainError, setExplainError] = useState<string | null>(null);
  const [explainData, setExplainData] =
    useState<AlertExplanationResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);

  const isMountedRef = useRef<boolean>(true);

  const fetchTelemetry = useCallback(async () => {
    const [
      healthResult,
      statsResult,
      alertsResult,
      blocklistResult,
      hybridResult,
      controlsResult,
      aiStatusResult,
      aiIncidentsResult,
    ] = await Promise.allSettled([
      getHealth(),
      getStats(),
      getAlerts(20),
      getBlocklist(),
      getHybridStatus(),
      getTrafficControls(),
      getAIStatus(),
      getAIIncidents(),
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

    setErrorMessage(errors.length > 0 ? errors[0] : null);
    setLoading(false);
  }, []);

  useEffect(() => {
    isMountedRef.current = true;
    void fetchTelemetry();

    const intervalId = window.setInterval(() => {
      void fetchTelemetry();
    }, POLL_INTERVAL_MS);

    return () => {
      isMountedRef.current = false;
      window.clearInterval(intervalId);
    };
  }, [fetchTelemetry]);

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

  const busyBlockIp = blockingIp ?? unblockingIp;

  const newAlertCount =
    alertsError === null && apiConnected
      ? alerts.filter((item) => item.status.trim().toLowerCase() === "new").length
      : null;

  const currentItem =
    NAV_ITEMS.find((item) => item.id === activeSection) ?? NAV_ITEMS[0];

  return (
    <div className="app-shell">
      <Sidebar
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        alertCount={newAlertCount ?? undefined}
        blockCount={blocklistError === null ? blocklist.length : undefined}
        policyCount={trafficControls?.active_policies.length}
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
          sectionDescription={SECTION_DESCRIPTIONS[activeSection]}
          apiConnected={apiConnected}
          modelLoaded={modelLoaded}
          searchQuery={searchQuery}
          onSearchChange={setSearchQuery}
          alertCount={newAlertCount}
          onOpenAlerts={() => setActiveSection("alerts")}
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

          {activeSection !== "blocklist" && blockFeedback && (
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

          {activeSection === "overview" && (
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
                  busyIp={busyBlockIp}
                  explainingAlertId={explainLoading && explainingAlert ? explainingAlert.id : null}
                  onExplain={(alert) => void handleExplainAlert(alert, false)}
                  onBlock={(ip, reason) => handleBlock(ip, reason, 15)}
                  onUnblock={handleUnblock}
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
                    onBlock={(ip, reason) => handleBlock(ip, reason, 15)}
                    onUnblock={handleUnblock}
                  />
                </div>
              </div>
            </>
          )}

          {activeSection === "traffic" && (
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
                onSelectForControl={handleSelectIpFromMonitor}
              />
              <TopSuspiciousIPs
                items={filteredSuspiciousIps}
                loading={loading}
                error={statsError}
                searchQuery={searchQuery}
                blockedIps={blockedIpSet}
                busyIp={busyBlockIp}
                onBlock={(ip, reason) => handleBlock(ip, reason, 15)}
                onUnblock={handleUnblock}
              />
            </>
          )}

          {activeSection === "controls" && (
            <TrafficControls
              data={trafficControls}
              loading={loading}
              error={controlsError}
              prefillIp={prefillControlIp}
              onClearPrefillIp={() => setPrefillControlIp(null)}
              globalSearchQuery={searchQuery}
              saving={controlsSaving}
              feedback={controlsFeedback}
              onSavePolicy={handleSaveTrafficPolicy}
              onRemovePolicy={handleRemoveTrafficPolicy}
            />
          )}

          {activeSection === "alerts" && (
            <AlertsTable
              alerts={filteredAlerts}
              loading={loading}
              error={alertsError}
              searchQuery={searchQuery}
              blockedIps={blockedIpSet}
              busyIp={busyBlockIp}
              explainingAlertId={explainLoading && explainingAlert ? explainingAlert.id : null}
              onExplain={(alert) => void handleExplainAlert(alert, false)}
              onBlock={(ip, reason) => handleBlock(ip, reason, 15)}
              onUnblock={handleUnblock}
            />
          )}

          {activeSection === "ai" && (
            <AISecurityAnalyst
              aiStatus={aiStatus}
              incidentsData={aiIncidents}
              loading={loading}
              error={aiError}
              globalSearchQuery={searchQuery}
              onRefreshAIState={fetchTelemetry}
            />
          )}

          {activeSection === "analysis" && (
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
                  onBlock={(ip, reason) => handleBlock(ip, reason, 15)}
                  onUnblock={handleUnblock}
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

          {activeSection === "blocklist" && (
            <Blocklist
              items={filteredBlocklist}
              loading={loading}
              error={blocklistError}
              searchQuery={searchQuery}
              unblockingIp={unblockingIp}
              blockingIp={blockingIp}
              actionFeedback={blockFeedback}
              onBlock={handleBlock}
              onUnblock={handleUnblock}
            />
          )}

          {activeSection === "settings" && (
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
