import { Activity } from "lucide-react";
import {
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type { MinuteBucket } from "../api/types";

interface TrafficChartProps {
  data: MinuteBucket[];
  loading: boolean;
}

/** Responsive line chart plotting Normal vs. Attack flows per minute. */
export function TrafficChart({ data, loading }: TrafficChartProps) {
  return (
    <section className="chart-panel" aria-labelledby="traffic-chart-heading">
      <div className="chart-header">
        <div>
          <h2 id="traffic-chart-heading" className="chart-title">
            Network Traffic Over Time (Last 30 Minutes)
          </h2>
          <p className="chart-subtitle">
            Normal vs. attack connection counts grouped by UTC minute
          </p>
        </div>
        <span className="chart-badge">
          <Activity size={14} />
          <span>Flows / Minute</span>
        </span>
      </div>

      {data.length === 0 ? (
        <div className="chart-empty" role="status">
          {loading
            ? "Loading traffic telemetry from backend..."
            : "No traffic recorded in the last 30 minutes. Send flows or run the replay simulator to populate the chart."}
        </div>
      ) : (
        <div className="chart-container">
          <ResponsiveContainer width="100%" height={300}>
            <LineChart
              data={data}
              margin={{ top: 12, right: 20, left: 4, bottom: 16 }}
            >
              <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
              <XAxis
                dataKey="minute"
                stroke="#94a3b8"
                tick={{ fill: "#94a3b8", fontSize: 12 }}
                label={{
                  value: "Time (UTC Minute)",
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
                  value: "Flows",
                  angle: -90,
                  position: "insideLeft",
                  fill: "#64748b",
                  fontSize: 12,
                }}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: "#0f172a",
                  border: "1px solid #2d3d5a",
                  borderRadius: "8px",
                  color: "#f1f5f9",
                }}
                labelStyle={{ color: "#94a3b8", marginBottom: "4px" }}
              />
              <Legend
                verticalAlign="top"
                height={32}
                wrapperStyle={{ color: "#cbd5e1", fontSize: "13px" }}
              />
              <Line
                type="monotone"
                dataKey="normal"
                name="Normal"
                stroke="#38bdf8"
                strokeWidth={2.5}
                dot={{ r: 3, fill: "#38bdf8" }}
                activeDot={{ r: 5 }}
                isAnimationActive={false}
              />
              <Line
                type="monotone"
                dataKey="attack"
                name="Attack"
                stroke="#ef4444"
                strokeWidth={2.5}
                dot={{ r: 3, fill: "#ef4444" }}
                activeDot={{ r: 5 }}
                isAnimationActive={false}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      )}
    </section>
  );
}
