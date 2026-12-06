import { PieChart as PieChartIcon } from "lucide-react";
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from "recharts";
import type { AttacksByType } from "../api/types";

interface AttackChartProps {
  attacksByType: AttacksByType | null;
  loading: boolean;
  error?: string | null;
}

const ATTACK_CLASSES: Array<{
  key: keyof AttacksByType;
  label: string;
  color: string;
}> = [
  { key: "DoS", label: "DoS", color: "#ef4444" },
  { key: "Probe", label: "Probe", color: "#f97316" },
  { key: "R2L", label: "R2L", color: "#eab308" },
  { key: "U2R", label: "U2R", color: "#6366f1" },
];

/** Responsive donut chart displaying detected attack categories and counts from GET /stats. */
export function AttackChart({
  attacksByType,
  loading,
  error = null,
}: AttackChartProps) {
  const allCategories = ATTACK_CLASSES.map(({ key, label, color }) => ({
    attackClass: label,
    count: attacksByType ? (attacksByType[key] ?? 0) : 0,
    color,
  }));

  const totalCount = allCategories.reduce((sum, item) => sum + item.count, 0);
  const activeSlices = allCategories.filter((item) => item.count > 0);

  return (
    <section className="panel" aria-labelledby="attack-chart-heading">
      <div className="panel-header">
        <div>
          <h2 id="attack-chart-heading" className="panel-title">
            Attack Distribution
          </h2>
          <p className="panel-subtitle">
            Detected NSL-KDD categories (DoS, Probe, R2L, U2R)
          </p>
        </div>
        <span className="panel-badge">
          <PieChartIcon size={13} />
          <span>{totalCount.toLocaleString()} total</span>
        </span>
      </div>

      {attacksByType === null || totalCount === 0 ? (
        <div className="panel-empty" role="status">
          {error
            ? "Attack distribution is unavailable while the backend is unreachable."
            : loading && attacksByType === null
              ? "Loading attack distribution from backend..."
              : "No attack flows recorded yet. Run an attack or demo replay to populate category counts."}
        </div>
      ) : (
        <div className="donut-layout">
          <div className="donut-canvas">
            <ResponsiveContainer width="100%" height={210}>
              <PieChart>
                <Pie
                  data={activeSlices}
                  dataKey="count"
                  nameKey="attackClass"
                  cx="50%"
                  cy="50%"
                  innerRadius={56}
                  outerRadius={84}
                  paddingAngle={2}
                  stroke="#0f172a"
                  strokeWidth={2}
                  isAnimationActive={false}
                >
                  {activeSlices.map((entry) => (
                    <Cell key={entry.attackClass} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: "#0b1120",
                    border: "1px solid #293548",
                    borderRadius: "8px",
                    color: "#f1f5f9",
                    fontSize: "12px",
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
          </div>

          <ul className="donut-legend" aria-label="Attack category counts">
            {allCategories.map((entry) => {
              const pct =
                totalCount > 0 ? ((entry.count / totalCount) * 100).toFixed(1) : "0.0";
              return (
                <li key={entry.attackClass} className="donut-legend-item">
                  <span className="donut-legend-left">
                    <span
                      className="donut-swatch"
                      style={{ backgroundColor: entry.color }}
                      aria-hidden="true"
                    />
                    <span className="donut-legend-name">{entry.attackClass}</span>
                  </span>
                  <span className="donut-legend-right">
                    <span className="donut-legend-count">
                      {entry.count.toLocaleString()}
                    </span>
                    <span className="donut-legend-pct">{pct}%</span>
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </section>
  );
}
