import { useCallback, useEffect, useRef, useState } from "react";
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  ShieldCheck,
} from "lucide-react";
import {
  getAlerts,
  getBlocklist,
  getHealth,
  getStats,
  resetDemoData,
  unblockIp,
} from "./api/client";
import type { AlertItem, BlocklistItem, StatsResponse } from "./api/types";
import { AlertsTable } from "./components/AlertsTable";
import { AttackChart } from "./components/AttackChart";
import { Blocklist, type ActionFeedback } from "./components/Blocklist";
import { Header } from "./components/Header";
import { KPICards } from "./components/KPICards";
import { NAV_ITEMS, Sidebar, type NavSectionId } from "./components/Sidebar";
import { TopSuspiciousIPs } from "./components/TopSuspiciousIPs";
import { TrafficChart } from "./components/TrafficChart";

const POLL_INTERVAL_MS = 2000;

const SECTION_DESCRIPTIONS: Record<NavSectionId, string> = {
  overview:
    "Live KPI metrics and backend health refresh automatically every 2 seconds.",
  traffic:
    "Live network traffic trends and NSL-KDD attack class distributions from the FastAPI backend.",
  alerts:
    "Latest security events flagged or auto-blocked by the Random Forest policy engine.",
  blocklist:
    "Actively blocked source IPs with simulated enforcement expiry and manual unblock controls.",
};

function App() {
  const [activeSection, setActiveSection] = useState<NavSectionId>("overview");
  const [stats, setStats] = useState<StatsResponse | null>(null);
  const [statsError, setStatsError] = useState<string | null>(null);
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [alertsError, setAlertsError] = useState<string | null>(null);
  const [blocklist, setBlocklist] = useState<BlocklistItem[]>([]);
  const [blocklistError, setBlocklistError] = useState<string | null>(null);
  const [unblockingIp, setUnblockingIp] = useState<string | null>(null);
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
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<string | null>(null);

  const isMountedRef = useRef<boolean>(true);

  const fetchTelemetry = useCallback(async () => {
    const [healthResult, statsResult, alertsResult, blocklistResult] =
      await Promise.allSettled([
        getHealth(),
        getStats(),
        getAlerts(20),
        getBlocklist(),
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
        message: "Demo data reset: all flows, alerts, and blocklist entries were cleared.",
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

  const currentItem =
    NAV_ITEMS.find((item) => item.id === activeSection) ?? NAV_ITEMS[0];

  return (
    <div className="app-shell">
      <Sidebar
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        resetting={resetting}
        onRequestReset={() => {
          setResetFeedback(null);
          setResetConfirmOpen(true);
        }}
      />

      <div className="workspace">
        <Header
          sectionTitle={currentItem.label}
          apiConnected={apiConnected}
          modelLoaded={modelLoaded}
        />

        <main className="main-content">
          {errorMessage && (
            <div className="error-banner" role="alert">
              <AlertCircle size={18} />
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

          {activeSection === "overview" && (
            <KPICards stats={stats} loading={loading} />
          )}

          {(activeSection === "overview" || activeSection === "traffic") && (
            <TrafficChart
              data={stats?.flows_per_minute ?? []}
              loading={loading}
            />
          )}

          {activeSection === "traffic" && (
            <AttackChart
              attacksByType={stats?.attacks_by_type ?? null}
              loading={loading}
            />
          )}

          {activeSection === "overview" && (
            <TopSuspiciousIPs
              items={stats?.top_source_ips ?? []}
              loading={loading}
              error={statsError}
            />
          )}

          {activeSection === "alerts" ? (
            <AlertsTable alerts={alerts} loading={loading} error={alertsError} />
          ) : activeSection === "blocklist" ? (
            <Blocklist
              items={blocklist}
              loading={loading}
              error={blocklistError}
              unblockingIp={unblockingIp}
              actionFeedback={blockFeedback}
              onUnblock={handleUnblock}
            />
          ) : (
            <section
              className="overview-panel"
              aria-labelledby="section-heading"
            >
              <div className="overview-badge">
                <ShieldCheck size={15} />
                <span>Live Telemetry Active (2s Poll)</span>
              </div>
              <h2 id="section-heading" className="overview-title">
                {currentItem.label}
              </h2>
              <p className="overview-description">
                {SECTION_DESCRIPTIONS[activeSection]}
              </p>
              <div className="overview-meta">
                <span>
                  Proxy target: <code>/api -&gt; http://127.0.0.1:8000</code>
                </span>
                <span>
                  Last update: <code>{lastUpdated ?? "Waiting for API..."}</code>
                </span>
              </div>
            </section>
          )}
        </main>
      </div>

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
