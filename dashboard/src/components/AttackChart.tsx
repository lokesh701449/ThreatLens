import { BarChart3 } from "lucide-react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { AttacksByType } from "../api/types";

interface AttackChartProps {
  attacksByType: AttacksByType | null;
  loading: boolean;
}

const ATTACK_CLASSES: Array<{ key: keyof AttacksByType; label: string; color: string }> = [
  { key: "DoS", label: "DoS", color: "#ef4444" },
  { key: "Probe", label: "Probe", color: "#f59e0b" },
  { key: "R2L", label: "R2L", color: "#fb923c" },
  { key: "U2R", label: "U2R", color: "#ec4899" },
];

/** Responsive bar chart displaying attack counts by class from GET /stats. */
export function AttackChart({ attacksByType, loading }: AttackChartProps) {
  const chartData = ATTACK_CLASSES.map(({ key, label, color }) => ({
    attackClass: label,
    count: attacksByType ? (attacksByType[key] ?? 0) : 0,
    color,
  }));

  const totalCount = chartData.reduce((sum, item) => sum + item.count, 0);

  return (
    <section className="chart-panel" aria-labelledby="attack-chart-heading">
      <div className="chart-header">
        <div>
          <h2 id="attack-chart-heading" className="chart-title">
            Attack Distribution by Class
          </h2>
          <p className="chart-subtitle">
            Detected attack flows grouped by NSL-KDD category (DoS, Probe, R2L, U2R)
          </p>
        </div>
        <span className="chart-badge">
          <BarChart3 size={14} />
          <span>Attacks by Type</span>
        </span>
      </div>

      {attacksByType === null || totalCount === 0 ? (
        <div className="chart-empty" role="status">
          {loading && attacksByType === null
            ? "Loading attack distribution from backend..."
            : "No attack flows recorded yet. Run an attack or demo replay to populate attack class counts."}
        </div>
      ) : (
        <div className="chart-container">
          <ResponsiveContainer width="100%" height={300}>
            <BarChart
              data={chartData}
              margin={{ top: 12, right: 20, left: 4, bottom: 16 }}
            >
              <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
              <XAxis
                dataKey="attackClass"
                stroke="#94a3b8"
                tick={{ fill: "#94a3b8", fontSize: 12 }}
                label={{
                  value: "Attack Class",
                  position: "insideBottom",
                  offset: -10,
                  fill: "#64748b",
                  fontSize: 12,
                }}
              />
              <YAxis
                allowDecimals={false}
                stroke="#94a3b8"
                tick={{ fill: "#94a3b8", fontSize: 12 }}
                label={{
                  value: "Detected Flows",
                  angle: -90,
                  position: "insideLeft",
                  fill: "#64748b",
                  fontSize: 12,
                }}
              />
              <Tooltip
                cursor={{ fill: "rgba(56, 189, 248, 0.06)" }}
                contentStyle={{
                  backgroundColor: "#0f172a",
                  border: "1px solid #2d3d5a",
                  borderRadius: "8px",
                  color: "#f1f5f9",
                }}
                labelStyle={{ color: "#94a3b8", marginBottom: "4px" }}
              />
              <Bar
                dataKey="count"
                name="Detected Flows"
                radius={[6, 6, 0, 0]}
                isAnimationActive={false}
              >
                {chartData.map((entry) => (
                  <Cell key={entry.attackClass} fill={entry.color} />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
}
