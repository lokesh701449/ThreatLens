import {
  Activity,
  AlertTriangle,
  Ban,
  LayoutDashboard,
  RotateCcw,
  Shield,
} from "lucide-react";
import type { ComponentType } from "react";

export type NavSectionId = "overview" | "traffic" | "alerts" | "blocklist";

export interface NavItem {
  id: NavSectionId;
  label: string;
  icon: ComponentType<{ size?: number }>;
}

export const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "traffic", label: "Traffic Analysis", icon: Activity },
  { id: "alerts", label: "Alerts", icon: AlertTriangle },
  { id: "blocklist", label: "Blocklist", icon: Ban },
];

interface SidebarProps {
  activeSection: NavSectionId;
  onSelectSection: (section: NavSectionId) => void;
  resetting: boolean;
  onRequestReset: () => void;
}

/** Left navigation rail with ThreatLens branding, section links, and Reset control. */
export function Sidebar({
  activeSection,
  onSelectSection,
  resetting,
  onRequestReset,
}: SidebarProps) {
  return (
    <aside className="sidebar" aria-label="Primary navigation">
      <div>
        <div className="sidebar-brand">
          <div className="sidebar-logo" aria-hidden="true">
            <Shield size={20} />
          </div>
          <div>
            <div className="sidebar-brand-title">ThreatLens</div>
            <div className="sidebar-brand-subtitle">SOC Anomaly Monitor</div>
          </div>
        </div>

        <div className="sidebar-nav-label">Navigation</div>
        <nav className="sidebar-nav">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                className={`sidebar-nav-item${isActive ? " is-active" : ""}`}
                onClick={() => onSelectSection(item.id)}
                aria-current={isActive ? "page" : undefined}
              >
                <Icon size={17} />
                <span>{item.label}</span>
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
          <RotateCcw size={15} />
          <span>{resetting ? "Resetting..." : "Reset Demo Data"}</span>
        </button>

        <div className="sidebar-footer">
          <span className="sidebar-footer-title">Simulated Enforcement</span>
          Blocking is simulated in the backend database and does not modify the
          operating system firewall.
        </div>
      </div>
    </aside>
  );
}
