import { RotateCcw, Server, Shield } from "lucide-react";

interface SettingsPanelProps {
  apiConnected: boolean;
  modelLoaded: boolean;
  lastUpdated: string | null;
  isAdmin: boolean;
  resetting: boolean;
  onRequestReset: () => void;
}

/** Operational settings view showing genuine API bindings, telemetry cadence, and admin reset control. */
export function SettingsPanel({
  apiConnected,
  modelLoaded,
  lastUpdated,
  isAdmin,
  resetting,
  onRequestReset,
}: SettingsPanelProps) {
  return (
    <div className="settings-grid">
      <section className="panel" aria-labelledby="settings-api-heading">
        <div className="panel-header">
          <div>
            <h2 id="settings-api-heading" className="panel-title">
              Telemetry &amp; Backend Integration
            </h2>
            <p className="panel-subtitle">
              Active REST endpoints and polling configuration
            </p>
          </div>
          <span className="panel-badge">
            <Server size={13} />
            <span>2s Polling</span>
          </span>
        </div>

        <dl className="settings-kv-list">
          <div className="settings-kv-row">
            <dt>Vite API Proxy</dt>
            <dd>
              <code>/api -&gt; http://127.0.0.1:8000</code>
            </dd>
          </div>
          <div className="settings-kv-row">
            <dt>Health Check</dt>
            <dd>
              <code>GET /health</code> ({apiConnected ? "Connected" : "Offline"})
            </dd>
          </div>
          <div className="settings-kv-row">
            <dt>ML Pipeline</dt>
            <dd>
              {modelLoaded ? "Random Forest (Loaded)" : "Unavailable / Not Loaded"}
            </dd>
          </div>
          <div className="settings-kv-row">
            <dt>Polled Endpoints</dt>
            <dd>
              <code>/health</code>, <code>/stats</code>, <code>/alerts?limit=20</code>,{" "}
              <code>/blocklist</code>
            </dd>
          </div>
          <div className="settings-kv-row">
            <dt>Last Telemetry Sync</dt>
            <dd>{lastUpdated ?? "Waiting for API..."}</dd>
          </div>
        </dl>
      </section>

      <section className="panel" aria-labelledby="settings-enforcement-heading">
        <div className="panel-header">
          <div>
            <h2 id="settings-enforcement-heading" className="panel-title">
              Enforcement &amp; Data Controls
            </h2>
            <p className="panel-subtitle">
              Simulated blocklist scope and database maintenance
            </p>
          </div>
          <span className="panel-badge">
            <Shield size={13} />
            <span>SQLite Only</span>
          </span>
        </div>

        <p className="settings-note">
          Automatic and manual blocks write to the backend SQLite{" "}
          <code>blocklist</code> table only. ThreatLens never modifies host
          firewall rules or OS network interfaces.
        </p>

        <div className="settings-action-box">
          <div>
            <div className="settings-action-title">Reset Demo Data</div>
            <div className="settings-action-desc">
              Clears recorded flows, alerts, and active blocks via{" "}
              <code>POST /reset</code> without altering the trained model or NSL-KDD
              files.
            </div>
          </div>
          {isAdmin ? (
            <button
              type="button"
              className="reset-demo-btn is-compact"
              disabled={resetting}
              onClick={onRequestReset}
            >
              <RotateCcw size={14} />
              <span>{resetting ? "Resetting..." : "Reset Demo Data"}</span>
            </button>
          ) : (
            <span className="panel-badge">ADMIN Required</span>
          )}
        </div>
      </section>
    </div>
  );
}
