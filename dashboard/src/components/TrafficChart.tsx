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
  totalFlows?: number | null;
  loading: boolean;
  error?: string | null;
}

/** Responsive line chart plotting Normal vs. Malicious/Attack flows per UTC minute. */
export function TrafficChart({
  data,
  totalFlows = null,
  loading,
  error = null,
}: TrafficChartProps) {
  const isSingleBucket = data.length === 1;

  return (
    <section className="panel" aria-labelledby="traffic-chart-heading">
      <div className="panel-header">
        <div>
          <h2 id="traffic-chart-heading" className="panel-title">
            Traffic Overview
          </h2>
          <p className="panel-subtitle">
            Normal vs. malicious flows grouped by UTC minute (last 30 minutes)
          </p>
        </div>
        <span className="panel-badge">
          <Activity size={13} />
          <span>{data.length} UTC {data.length === 1 ? "bucket" : "buckets"}</span>
        </span>
      </div>

      {data.length === 0 ? (
        <div className="panel-empty" role="status">
          {error
            ? "Traffic telemetry is unavailable while the backend is unreachable."
            : loading
              ? "Loading traffic telemetry from backend..."
              : totalFlows !== null && totalFlows > 0
                ? `No flows recorded in the last 30 UTC minutes (${totalFlows.toLocaleString()} historical flows exist outside the 30-minute window). Run the replay simulator to stream live traffic.`
                : "No traffic recorded in the last 30 UTC minutes. Send flows or run the replay simulator to populate the chart."}
        </div>
      ) : (
        <>
          <div className="chart-container">
            <ResponsiveContainer width="100%" height={280}>
              <LineChart
                data={data}
                margin={{ top: 10, right: 16, left: 0, bottom: 12 }}
              >
                <CartesianGrid
                  stroke="#1e293b"
                  strokeDasharray="3 3"
                  vertical={false}
                />
                <XAxis
                  dataKey="minute"
                  stroke="#64748b"
                  tick={{ fill: "#94a3b8", fontSize: 11 }}
                  tickLine={false}
                  padding={isSingleBucket ? { left: 32, right: 32 } : { left: 8, right: 8 }}
                />
                <YAxis
                  allowDecimals={false}
                  stroke="#64748b"
                  tick={{ fill: "#94a3b8", fontSize: 11 }}
                  tickLine={false}
                  width={42}
                />
                <Tooltip
                  labelFormatter={(label) => `${String(label)} UTC`}
                  contentStyle={{
                    backgroundColor: "#0b1120",
                    border: "1px solid #293548",
                    borderRadius: "8px",
                    color: "#f1f5f9",
                    fontSize: "12px",
                  }}
                  labelStyle={{ color: "#94a3b8", marginBottom: "4px" }}
                />
                <Legend
                  verticalAlign="top"
                  align="right"
                  height={30}
                  wrapperStyle={{ color: "#cbd5e1", fontSize: "12px" }}
                />
                <Line
                  type="monotone"
                  dataKey="normal"
                  name="Normal"
                  stroke="#22c55e"
                  strokeWidth={2}
                  dot={{
                    r: isSingleBucket ? 4.5 : 2.5,
                    fill: "#22c55e",
                    strokeWidth: 0,
                  }}
                  activeDot={{ r: 5 }}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="attack"
                  name="Malicious"
                  stroke="#ef4444"
                  strokeWidth={2}
                  dot={{
                    r: isSingleBucket ? 4.5 : 2.5,
                    fill: "#ef4444",
                    strokeWidth: 0,
                  }}
                  activeDot={{ r: 5 }}
                  isAnimationActive={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
          {isSingleBucket && (
            <p className="chart-single-note" role="note">
              Only 1 UTC minute bucket ({data[0].minute} UTC) falls inside the
              last 30 minutes; trend lines connect once traffic spans multiple
              UTC minutes.
            </p>
          )}
        </>
      )}
    </section>
  );
}
