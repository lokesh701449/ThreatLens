import { Bell, Cpu, Search, Server, User, X } from "lucide-react";

interface HeaderProps {
  sectionTitle: string;
  sectionDescription: string;
  apiConnected: boolean;
  modelLoaded: boolean;
  searchQuery: string;
  onSearchChange: (value: string) => void;
  alertCount: number | null;
  onOpenAlerts: () => void;
}

/** Top SOC bar with section title, live filter search, alert bell, and API/model status. */
export function Header({
  sectionTitle,
  sectionDescription,
  apiConnected,
  modelLoaded,
  searchQuery,
  onSearchChange,
  alertCount,
  onOpenAlerts,
}: HeaderProps) {
  const apiStatusClass = apiConnected ? "is-ok" : "is-error";
  const modelStatusClass =
    apiConnected && modelLoaded ? "is-ok" : apiConnected ? "is-warn" : "is-error";

  const bellDescription =
    alertCount === null
      ? "View recent alerts (status unavailable)"
      : `View recent alerts (${alertCount} in latest 20)`;

  return (
    <header className="top-header">
      <div className="header-titles">
        <div className="header-heading-row">
          <h1 className="header-title">{sectionTitle}</h1>
          <span className="header-eyebrow">SOC Live</span>
        </div>
        <p className="header-description">{sectionDescription}</p>
      </div>

      <div className="header-actions">
        <div className="header-search" role="search">
          <Search size={14} className="header-search-icon" aria-hidden="true" />
          <input
            type="search"
            name="soc-filter-search"
            autoComplete="off"
            spellCheck={false}
            className="header-search-input"
            value={searchQuery}
            onChange={(e) => onSearchChange(e.target.value)}
            placeholder="Filter IP, attack, severity..."
            aria-label="Filter alerts, suspicious IPs, and blocklist"
          />
          {searchQuery && (
            <button
              type="button"
              className="header-search-clear"
              onClick={() => onSearchChange("")}
              aria-label="Clear search filter"
            >
              <X size={13} />
            </button>
          )}
        </div>

        <button
          type="button"
          className="header-icon-btn"
          onClick={onOpenAlerts}
          title={bellDescription}
          aria-label={bellDescription}
        >
          <Bell size={16} />
          {alertCount !== null && alertCount > 0 && (
            <span className="header-bell-badge">{alertCount}</span>
          )}
        </button>

        <div className="header-statuses" aria-label="Live system status">
          <div className={`status-pill ${apiStatusClass}`}>
            <span className="status-dot" aria-hidden="true" />
            <Server size={13} />
            <span>{apiConnected ? "API Online" : "API Offline"}</span>
          </div>
          <div className={`status-pill ${modelStatusClass}`}>
            <span className="status-dot" aria-hidden="true" />
            <Cpu size={13} />
            <span>{modelLoaded ? "ML Ready" : "No Model"}</span>
          </div>
        </div>

        <div className="header-profile" title="Local SOC Operator">
          <span className="header-avatar" aria-hidden="true">
            <User size={14} />
          </span>
          <span className="header-profile-label">Analyst</span>
        </div>
      </div>
    </header>
  );
}
