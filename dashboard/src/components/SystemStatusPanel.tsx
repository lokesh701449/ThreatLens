import { Activity, Cpu, Database, Radio, ShieldCheck } from "lucide-react";
import type { HybridStatusResponse } from "../api/types";

interface SystemStatusPanelProps {
  apiConnected: boolean;
  modelLoaded: boolean;
  hybridStatus: HybridStatusResponse | null;
  statsAvailable: boolean;
  alertsAvailable: boolean;
  blocklistAvailable: boolean;
  avgLatencyMs: number | null;
  droppedFlows: number | null;
  lastUpdated: string | null;
}

/** Genuine backend, database, RF + Autoencoder readiness, and policy status card. */
export function SystemStatusPanel({
  apiConnected,
  modelLoaded,
  hybridStatus,
  statsAvailable,
  alertsAvailable,
  blocklistAvailable,
  avgLatencyMs,
  droppedFlows,
  lastUpdated,
}: SystemStatusPanelProps) {
  const dbHealthy = apiConnected && statsAvailable && alertsAvailable && blocklistAvailable;
  const aeLoaded = Boolean(hybridStatus?.ae_model_loaded);

  const aeDetail =
    hybridStatus && aeLoaded && hybridStatus.ae_threshold !== null
      ? `MSE > ${hybridStatus.ae_threshold.toFixed(4)} (${hybridStatus.unconfirmed_anomalies} unconfirmed)`
      : apiConnected
        ? "Optional anomaly signal missing"
        : "Awaiting backend";

  const rows = [
    {
      label: "Backend API",
      value: apiConnected ? "Connected" : "Disconnected",
      detail: "/api -> 127.0.0.1:8000",
      tone: apiConnected ? "ok" : "error",
      icon: Radio,
    },
    {
      label: "SQLite Storage",
      value: dbHealthy ? "Available" : apiConnected ? "Partial Error" : "Unavailable",
      detail: lastUpdated ? `Last sync ${lastUpdated}` : "Awaiting sync",
      tone: dbHealthy ? "ok" : apiConnected ? "warn" : "error",
      icon: Database,
    },
    {
      label: "Random Forest",
      value: apiConnected && modelLoaded ? "Loaded" : apiConnected ? "Not Loaded" : "Unknown",
      detail:
        avgLatencyMs !== null
          ? `Mean /predict time ${avgLatencyMs.toFixed(2)} ms`
          : "NSL-KDD 5-class primary",
      tone: apiConnected && modelLoaded ? "ok" : apiConnected ? "warn" : "error",
      icon: Cpu,
    },
    {
      label: "Autoencoder Anomaly",
      value: apiConnected
        ? aeLoaded
          ? "Active"
          : "Unavailable"
        : "Unknown",
      detail: aeDetail,
      tone: apiConnected && aeLoaded ? "ok" : apiConnected ? "warn" : "error",
      icon: Activity,
    },
    {
      label: "Simulated Policy",
      value: "Active (2s poll)",
      detail:
        droppedFlows !== null
          ? `${droppedFlows.toLocaleString()} flows dropped pre-ML`
          : "SQLite blocklist only",
      tone: apiConnected ? "accent" : "neutral",
      icon: ShieldCheck,
    },
  ] as const;

  return (
    <section className="panel" aria-labelledby="system-status-heading">
      <div className="panel-header">
        <div>
          <h2 id="system-status-heading" className="panel-title">
            System Status
          </h2>
          <p className="panel-subtitle">
            Live service, database, and hybrid ML readiness
          </p>
        </div>
        <span className={`status-tag is-${dbHealthy && modelLoaded ? "ok" : apiConnected ? "warn" : "error"}`}>
          {dbHealthy && modelLoaded
            ? "Healthy"
            : apiConnected
              ? "Degraded"
              : "Offline"}
        </span>
      </div>

      <div className="system-status-list">
        {rows.map((row) => {
          const Icon = row.icon;
          return (
            <div key={row.label} className="system-status-row">
              <div className="system-status-left">
                <span className={`system-status-icon is-${row.tone}`} aria-hidden="true">
                  <Icon size={15} />
                </span>
                <div>
                  <div className="system-status-name">{row.label}</div>
                  <div className="system-status-detail">{row.detail}</div>
                </div>
              </div>
              <span className={`system-status-state is-${row.tone}`}>
                <span className="status-dot" aria-hidden="true" />
                {row.value}
              </span>
            </div>
          );
        })}
      </div>
    </section>
  );
}
