import {
  Activity,
  Ban,
  Bell,
  Bot,
  ClipboardCheck,
  LayoutDashboard,
  PieChart,
  RotateCcw,
  Settings,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
  Users,
} from "lucide-react";
import type { ComponentType } from "react";
import type { UserRole } from "../api/types";

export type NavSectionId =
  | "overview"
  | "traffic"
  | "controls"
  | "approvals"
  | "firewall"
  | "alerts"
  | "ai"
  | "analysis"
  | "blocklist"
  | "users"
  | "settings";

export interface NavItem {
  id: NavSectionId;
  label: string;
  icon: ComponentType<{ size?: number }>;
  badge?: number;
  adminOnly?: boolean;
}

export const NAV_ITEMS: NavItem[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "traffic", label: "Traffic Monitor", icon: Activity },
  { id: "controls", label: "Traffic Controls", icon: SlidersHorizontal },
  { id: "approvals", label: "Approvals", icon: ClipboardCheck },
  { id: "firewall", label: "Firewall Monitor", icon: ShieldCheck },
  { id: "alerts", label: "Alerts", icon: Bell },
  { id: "ai", label: "AI Security Analyst", icon: Bot },
  { id: "analysis", label: "Analysis", icon: PieChart },
  { id: "blocklist", label: "Blocklist", icon: Ban },
  { id: "users", label: "User Management", icon: Users, adminOnly: true },
  { id: "settings", label: "Settings", icon: Settings },
];

interface SidebarProps {
  activeSection: NavSectionId;
  onSelectSection: (section: NavSectionId) => void;
  userRole: UserRole;
  alertCount?: number;
  blockCount?: number;
  policyCount?: number;
  pendingApprovalCount?: number;
  firewallAlertCount?: number;
  aiIncidentCount?: number;
  resetting: boolean;
  onRequestReset: () => void;
}

/** Fixed left SOC navigation rail with ThreatLens branding, RBAC views, and Reset control. */
export function Sidebar({
  activeSection,
  onSelectSection,
  userRole,
  alertCount,
  blockCount,
  policyCount,
  pendingApprovalCount,
  firewallAlertCount,
  aiIncidentCount,
  resetting,
  onRequestReset,
}: SidebarProps) {
  const isAdmin = userRole === "ADMIN";
  const visibleItems = NAV_ITEMS.filter((item) => !item.adminOnly || isAdmin);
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
          {visibleItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            const countBadge =
              item.id === "alerts" && alertCount && alertCount > 0
                ? alertCount
                : item.id === "blocklist" && blockCount && blockCount > 0
                  ? blockCount
                  : item.id === "controls" && policyCount && policyCount > 0
                    ? policyCount
                    : item.id === "approvals" &&
                        pendingApprovalCount &&
                        pendingApprovalCount > 0
                      ? pendingApprovalCount
                      : item.id === "firewall" &&
                          firewallAlertCount &&
                          firewallAlertCount > 0
                        ? firewallAlertCount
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
                      item.id === "alerts" || item.id === "firewall"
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
        {isAdmin && (
          <button
            type="button"
            className="reset-demo-btn"
            disabled={resetting}
            onClick={onRequestReset}
          >
            <RotateCcw size={14} />
            <span>{resetting ? "Resetting..." : "Reset Demo Data"}</span>
          </button>
        )}

        <div className="sidebar-footer">
          <span className="sidebar-footer-title">Simulated Enforcement</span>
          Blocking is simulated in SQLite and does not modify the host firewall.
        </div>
      </div>
    </aside>
  );
}
