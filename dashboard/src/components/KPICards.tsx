import {
  Activity,
  Ban,
  Gauge,
  ShieldAlert,
  ShieldOff,
} from "lucide-react";
import type { StatsResponse } from "../api/types";

interface KPICardsProps {
  stats: StatsResponse | null;
  loading: boolean;
}

/** Five live SOC KPI cards driven exclusively by GET /stats. */
export function KPICards({ stats, loading }: KPICardsProps) {
  const unavailableText = loading ? "Loading..." : "Unavailable";

  const cards = [
    {
      label: "Total Flows",
      value: stats ? stats.total_flows.toLocaleString() : "—",
      subtext: stats ? "Processed connections" : unavailableText,
      icon: Activity,
      tone: "neutral",
    },
    {
      label: "Attacks Detected",
      value: stats ? stats.total_attacks.toLocaleString() : "—",
      subtext: stats ? "Classified non-normal flows" : unavailableText,
      icon: ShieldAlert,
      tone: stats && stats.total_attacks > 0 ? "danger" : "neutral",
    },
    {
      label: "Active Blocks",
      value: stats ? stats.active_blocks.toLocaleString() : "—",
      subtext: stats ? "Currently enforced in DB" : unavailableText,
      icon: Ban,
      tone: stats && stats.active_blocks > 0 ? "warning" : "neutral",
    },
    {
      label: "Dropped Flows",
      value: stats ? stats.dropped_by_blocklist.toLocaleString() : "—",
      subtext: stats ? "Skipped before ML inference" : unavailableText,
      icon: ShieldOff,
      tone: stats && stats.dropped_by_blocklist > 0 ? "accent" : "neutral",
    },
    {
      label: "Average Latency",
      value: stats ? `${stats.avg_latency_ms.toFixed(2)} ms` : "—",
      subtext: stats ? "Mean backend processing time" : unavailableText,
      icon: Gauge,
      tone: "neutral",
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
                <Icon size={17} />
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
