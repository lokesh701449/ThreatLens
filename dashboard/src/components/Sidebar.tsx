import {
  Activity,
  Ban,
  Bell,
  Bot,
  LayoutDashboard,
  PieChart,
  RotateCcw,
  Settings,
  Shield,
  SlidersHorizontal,
} from "lucide-react";
import type { ComponentType } from "react";

export type NavSectionId =
  | "overview"
  | "traffic"
  | "controls"
  | "alerts"
  | "ai"
  | "analysis"
  | "blocklist"
  | "settings";

export interface NavItem {
  id: NavSectionId;
  label: string;
  icon: ComponentType<{ size?: number }>;
  badge?: number;
}

export const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "traffic", label: "Traffic Monitor", icon: Activity },
  { id: "controls", label: "Traffic Controls", icon: SlidersHorizontal },
  { id: "alerts", label: "Alerts", icon: Bell },
  { id: "ai", label: "AI Security Analyst", icon: Bot },
  { id: "analysis", label: "Analysis", icon: PieChart },
  { id: "blocklist", label: "Blocklist", icon: Ban },
  { id: "settings", label: "Settings", icon: Settings },
];

interface SidebarProps {
  activeSection: NavSectionId;
  onSelectSection: (section: NavSectionId) => void;
  alertCount?: number;
  blockCount?: number;
  policyCount?: number;
  aiIncidentCount?: number;
  resetting: boolean;
  onRequestReset: () => void;
}

/** Fixed left SOC navigation rail with ThreatLens branding, views, and Reset control. */
export function Sidebar({
  activeSection,
  onSelectSection,
  alertCount,
  blockCount,
  policyCount,
  aiIncidentCount,
  resetting,
  onRequestReset,
}: SidebarProps) {
  return (
    <aside className="sidebar" aria-label="Primary navigation">
      <div className="sidebar-top">
        <div className="sidebar-brand">
          <div className="sidebar-logo" aria-hidden="true">
            <Shield size={19} />
          </div>
          <div>
            <div className="sidebar-brand-title">ThreatLens</div>
            <div className="sidebar-brand-subtitle">NIDS Operations</div>
          </div>
        </div>

        <div className="sidebar-nav-label">Console</div>
        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            const countBadge =
              item.id === "alerts" && alertCount && alertCount > 0
                ? alertCount
                : item.id === "blocklist" && blockCount && blockCount > 0
                  ? blockCount
                  : item.id === "controls" && policyCount && policyCount > 0
                    ? policyCount
                    : item.id === "ai" && aiIncidentCount && aiIncidentCount > 0
                      ? aiIncidentCount
                      : undefined;

            return (
              <button
                key={item.id}
                type="button"
                className={`sidebar-nav-item${isActive ? " is-active" : ""}`}
                onClick={() => onSelectSection(item.id)}
                aria-current={isActive ? "page" : undefined}
              >
                <span className="sidebar-nav-left">
                  <Icon size={16} />
                  <span>{item.label}</span>
                </span>
                {countBadge !== undefined && (
                  <span
                    className={`sidebar-nav-badge${
                      item.id === "alerts"
                        ? " is-alert"
                        : item.id === "blocklist"
                          ? " is-block"
                          : " is-policy"
                    }`}
                  >
                    {countBadge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="sidebar-bottom">
        <button
          type="button"
          className="reset-demo-btn"
          disabled={resetting}
          onClick={onRequestReset}
        >
          <RotateCcw size={14} />
          <span>{resetting ? "Resetting..." : "Reset Demo Data"}</span>
        </button>

        <div className="sidebar-footer">
          <span className="sidebar-footer-title">Simulated Enforcement</span>
          Blocking is simulated in SQLite and does not modify the host firewall.
        </div>
      </div>
    </aside>
  );
}
