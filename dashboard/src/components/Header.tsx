import { Cpu, Server } from "lucide-react";

interface HeaderProps {
  sectionTitle: string;
  apiConnected: boolean;
  modelLoaded: boolean;
}

/** Top SOC header displaying title, active section, and live API/model status. */
export function Header({
  sectionTitle,
  apiConnected,
  modelLoaded,
}: HeaderProps) {
  const apiStatusClass = apiConnected ? "is-ok" : "is-error";
  const modelStatusClass =
    apiConnected && modelLoaded ? "is-ok" : apiConnected ? "is-warn" : "is-error";

  return (
    <header className="top-header">
      <div className="header-titles">
        <span className="header-eyebrow">Network Detection &amp; Response</span>
        <div className="header-heading-row">
          <h1 className="header-title">ThreatLens Security Dashboard</h1>
          <span className="header-section">{sectionTitle}</span>
        </div>
      </div>

      <div className="header-statuses" aria-label="Live system status">
        <div className={`status-pill ${apiStatusClass}`}>
          <span className="status-dot" aria-hidden="true" />
          <Server size={14} />
          <span>API: {apiConnected ? "Connected" : "Disconnected"}</span>
        </div>
        <div className={`status-pill ${modelStatusClass}`}>
          <span className="status-dot" aria-hidden="true" />
          <Cpu size={14} />
          <span>Model: {modelLoaded ? "Loaded" : "Not Loaded"}</span>
        </div>
      </div>
    </header>
  );
}
