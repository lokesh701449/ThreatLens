import {
  Activity,
  Ban,
  Gauge,
  Percent,
  ShieldAlert,
  Siren,
} from "lucide-react";
import type {
  AlertItem,
  HybridStatusResponse,
  StatsResponse,
} from "../api/types";

interface KPICardsProps {
  stats: StatsResponse | null;
  alerts: AlertItem[];
  alertsError: string | null;
  hybridStatus?: HybridStatusResponse | null;
  loading: boolean;
}

/** Compact horizontal row of SOC KPI cards powered exclusively by /stats and /alerts. */
export function KPICards({
  stats,
  alerts,
  alertsError,
  hybridStatus = null,
  loading,
}: KPICardsProps) {
  const unavailableText = loading ? "Loading..." : "Unavailable";

  const alertsAvailable = alertsError === null && !(loading && stats === null);
  const criticalAlertCount = alerts.filter(
    (alert) => alert.severity.trim().toLowerCase() === "critical"
  ).length;

  const attackRate =
    stats && stats.total_flows > 0
      ? `${((stats.total_attacks / stats.total_flows) * 100).toFixed(1)}%`
      : stats
        ? "0.0%"
        : "—";

  const cards = [
    {
      label: "Total Flows",
      value: stats ? stats.total_flows.toLocaleString() : "—",
      subtext: stats ? "Processed connections" : unavailableText,
      icon: Activity,
      tone: "accent",
    },
    {
      label: "Attacks Detected",
      value: stats ? stats.total_attacks.toLocaleString() : "—",
      subtext: stats
        ? hybridStatus && hybridStatus.unconfirmed_anomalies > 0
          ? `+ ${hybridStatus.unconfirmed_anomalies.toLocaleString()} AE unconfirmed`
          : "ML-classified non-normal"
        : unavailableText,
      icon: ShieldAlert,
      tone: stats && stats.total_attacks > 0 ? "warning" : "neutral",
    },
    {
      label: "Critical Alerts",
      value: alertsAvailable ? criticalAlertCount.toLocaleString() : "—",
      subtext: alertsAvailable
        ? `Severity=critical (latest ${alerts.length})`
        : unavailableText,
      icon: Siren,
      tone: alertsAvailable && criticalAlertCount > 0 ? "danger" : "neutral",
    },
    {
      label: "Blocklisted IPs",
      value: stats ? stats.active_blocks.toLocaleString() : "—",
      subtext: stats
        ? `${stats.dropped_by_blocklist.toLocaleString()} flows dropped`
        : unavailableText,
      icon: Ban,
      tone: stats && stats.active_blocks > 0 ? "warning" : "neutral",
    },
    {
      label: "Attack Rate",
      value: attackRate,
      subtext: stats ? "ML-classified / total flows" : unavailableText,
      icon: Percent,
      tone: stats && stats.total_attacks > 0 ? "accent" : "neutral",
    },
    {
      label: "Avg API Latency",
      value: stats ? `${stats.avg_latency_ms.toFixed(2)} ms` : "—",
      subtext: stats ? "Mean /predict request time" : unavailableText,
      icon: Gauge,
      tone: "ok",
    },
  ] as const;

  return (
    <section className="kpi-grid" aria-label="Key security metrics">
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
  );
}
