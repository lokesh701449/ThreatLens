import { useEffect, useRef, useState } from "react";
import {
  AlertTriangle,
  Bell,
  Check,
  CheckCheck,
  Cpu,
  LogOut,
  Search,
  Server,
  User,
  X,
} from "lucide-react";
import type { NotificationItem, UserPublic } from "../api/types";

interface HeaderProps {
  sectionTitle: string;
  sectionDescription: string;
  apiConnected: boolean;
  modelLoaded: boolean;
  searchQuery: string;
  onSearchChange: (value: string) => void;
  alertCount: number | null;
  onOpenAlerts: () => void;
  notifications: NotificationItem[];
  unreadNotificationCount: number | null;
  notificationsLoading: boolean;
  notificationsError: string | null;
  notificationsMutating: boolean;
  onMarkNotificationRead: (notificationId: number) => Promise<void>;
  onMarkAllNotificationsRead: () => Promise<void>;
  onOpenNotificationApproval: (
    item: NotificationItem
  ) => Promise<void>;
  currentUser: UserPublic;
  loggingOut: boolean;
  onLogout: () => Promise<void>;
}

function formatNotifTs(ts: string): string {
  const parsed = new Date(ts);
  if (Number.isNaN(parsed.getTime())) {
    return ts;
  }
  return parsed.toLocaleString(undefined, {
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: false,
  });
}

function formatNotifType(kind: string): string {
  return kind.replace(/^APPROVAL_/, "");
}

/** Top SOC bar with section title, filter search, alert shortcut, in-app notifications bell, and status. */
export function Header({
  sectionTitle,
  sectionDescription,
  apiConnected,
  modelLoaded,
  searchQuery,
  onSearchChange,
  alertCount,
  onOpenAlerts,
  notifications,
  unreadNotificationCount,
  notificationsLoading,
  notificationsError,
  notificationsMutating,
  onMarkNotificationRead,
  onMarkAllNotificationsRead,
  onOpenNotificationApproval,
  currentUser,
  loggingOut,
  onLogout,
}: HeaderProps) {
  const [notifOpen, setNotifOpen] = useState<boolean>(false);
  const notifAnchorRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!notifOpen) {
      return;
    }
    const handleOutside = (event: MouseEvent) => {
      if (
        notifAnchorRef.current &&
        !notifAnchorRef.current.contains(event.target as Node)
      ) {
        setNotifOpen(false);
      }
    };
    const handleEsc = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setNotifOpen(false);
      }
    };
    document.addEventListener("mousedown", handleOutside);
    document.addEventListener("keydown", handleEsc);
    return () => {
      document.removeEventListener("mousedown", handleOutside);
      document.removeEventListener("keydown", handleEsc);
    };
  }, [notifOpen]);

  const apiStatusClass = apiConnected ? "is-ok" : "is-error";
  const modelStatusClass =
    apiConnected && modelLoaded ? "is-ok" : apiConnected ? "is-warn" : "is-error";

  const alertShortcutDesc =
    alertCount === null
      ? "View recent alerts (status unavailable)"
      : `View recent alerts (${alertCount} in latest 20)`;

  const unreadDisplay = unreadNotificationCount ?? 0;
  const bellDescription =
    unreadNotificationCount === null
      ? "In-app notifications (status unavailable)"
      : `In-app notifications (${unreadDisplay} unread)`;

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
          title={alertShortcutDesc}
          aria-label={alertShortcutDesc}
        >
          <AlertTriangle size={15} />
          {alertCount !== null && alertCount > 0 && (
            <span className="header-bell-badge">{alertCount}</span>
          )}
        </button>

        <div className="notif-anchor" ref={notifAnchorRef}>
          <button
            type="button"
            className={`header-icon-btn${notifOpen ? " is-open" : ""}`}
            onClick={() => setNotifOpen((prev) => !prev)}
            title={bellDescription}
            aria-label={bellDescription}
            aria-haspopup="dialog"
            aria-expanded={notifOpen}
          >
            <Bell size={16} />
            {unreadNotificationCount !== null && unreadNotificationCount > 0 && (
              <span className="header-notif-badge">
                {unreadNotificationCount > 99 ? "99+" : unreadNotificationCount}
              </span>
            )}
          </button>

          {notifOpen && (
            <div
              className="notif-dropdown"
              role="dialog"
              aria-label="In-app notifications"
            >
              <div className="notif-dropdown-header">
                <div className="notif-dropdown-title-row">
                  <span className="notif-dropdown-title">Notifications</span>
                  <span className="notif-unread-pill">
                    {unreadDisplay} unread
                  </span>
                </div>
                <div className="notif-dropdown-actions">
                  <button
                    type="button"
                    className="notif-mark-all-btn"
                    disabled={unreadDisplay === 0 || notificationsMutating}
                    onClick={() => void onMarkAllNotificationsRead()}
                  >
                    <CheckCheck size={13} />
                    <span>Mark all read</span>
                  </button>
                  <button
                    type="button"
                    className="notif-close-btn"
                    onClick={() => setNotifOpen(false)}
                    aria-label="Close notifications"
                  >
                    <X size={13} />
                  </button>
                </div>
              </div>

              {notificationsError && (
                <div className="notif-error-banner" role="alert">
                  {notificationsError}
                </div>
              )}

              <div className="notif-dropdown-body">
                {notificationsLoading && notifications.length === 0 ? (
                  <div className="notif-empty-state" role="status">
                    Loading notifications...
                  </div>
                ) : notifications.length === 0 ? (
                  <div className="notif-empty-state" role="status">
                    {notificationsError
                      ? "Notifications are unavailable while the backend is unreachable."
                      : "No notifications yet. Approval creation, decisions, and expiries will appear here."}
                  </div>
                ) : (
                  <ul className="notif-list">
                    {notifications.map((item) => {
                      const canNavigate = item.related_approval_id !== null;
                      return (
                        <li
                          key={item.id}
                          className={`notif-item${
                            item.is_read ? " is-read" : " is-unread"
                          }${canNavigate ? " is-clickable" : ""}`}
                        >
                          <div
                            className="notif-item-main"
                            role={canNavigate ? "button" : undefined}
                            tabIndex={canNavigate ? 0 : undefined}
                            onClick={
                              canNavigate
                                ? () => {
                                    setNotifOpen(false);
                                    void onOpenNotificationApproval(item);
                                  }
                                : undefined
                            }
                            onKeyDown={
                              canNavigate
                                ? (e) => {
                                    if (e.key === "Enter" || e.key === " ") {
                                      e.preventDefault();
                                      setNotifOpen(false);
                                      void onOpenNotificationApproval(item);
                                    }
                                  }
                                : undefined
                            }
                          >
                            <div className="notif-item-top">
                              <span className="notif-item-title-wrap">
                                <span
                                  className={`notif-read-dot${
                                    item.is_read ? " is-read" : " is-unread"
                                  }`}
                                  aria-hidden="true"
                                />
                                <span className="notif-item-title">
                                  {item.title}
                                </span>
                              </span>
                              <span
                                className={`notif-type-badge is-${formatNotifType(
                                  item.notification_type
                                ).toLowerCase()}`}
                              >
                                {formatNotifType(item.notification_type)}
                              </span>
                            </div>

                            <p className="notif-item-message">{item.message}</p>

                            <div className="notif-item-meta">
                              <span className="mono">
                                {formatNotifTs(item.created_at)}
                              </span>
                              <span>
                                {item.is_read ? "Read" : "Unread"}
                                {item.related_approval_id !== null &&
                                  !item.approval_exists &&
                                  " · Approval missing"}
                              </span>
                            </div>
                          </div>

                          {!item.is_read && (
                            <button
                              type="button"
                              className="notif-mark-read-btn"
                              title="Mark as read"
                              aria-label={`Mark notification ${item.id} as read`}
                              disabled={notificationsMutating}
                              onClick={(e) => {
                                e.stopPropagation();
                                void onMarkNotificationRead(item.id);
                              }}
                            >
                              <Check size={12} />
                            </button>
                          )}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </div>
            </div>
          )}
        </div>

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

        <div
          className="header-profile"
          title={`Authenticated user ${currentUser.username} (${currentUser.role})`}
        >
          <span className="header-avatar" aria-hidden="true">
            <User size={14} />
          </span>
          <span className="header-profile-label">{currentUser.username}</span>
          <span
            className={`header-role-pill is-${currentUser.role.toLowerCase()}`}
          >
            {currentUser.role}
          </span>
        </div>

        <button
          type="button"
          className="header-logout-btn"
          disabled={loggingOut}
          onClick={() => void onLogout()}
          title="Sign out and revoke session"
        >
          <LogOut size={14} />
          <span>{loggingOut ? "Signing out..." : "Logout"}</span>
        </button>
      </div>
    </header>
  );
}
