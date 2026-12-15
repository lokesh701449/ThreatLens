import { useState, type FormEvent } from "react";
import {
  AlertCircle,
  CheckCircle2,
  KeyRound,
  RefreshCw,
  Shield,
  UserCheck,
  UserPlus,
  UserX,
  Users,
} from "lucide-react";
import { createUser, updateUser } from "../api/client";
import type { UserPublic, UserRole } from "../api/types";
import type { ActionFeedback } from "./Blocklist";

interface UserManagementPanelProps {
  users: UserPublic[];
  currentUser: UserPublic;
  loading: boolean;
  error: string | null;
  onRefreshUsers: () => Promise<void>;
}

function formatTs(ts: string | null | undefined): string {
  if (!ts) {
    return "Never";
  }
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

/** Administrator-only user and RBAC management console. */
export function UserManagementPanel({
  users,
  currentUser,
  loading,
  error,
  onRefreshUsers,
}: UserManagementPanelProps) {
  const [newUsername, setNewUsername] = useState<string>("");
  const [newRole, setNewRole] = useState<UserRole>("ANALYST");
  const [newPassword, setNewPassword] = useState<string>("");
  const [confirmPassword, setConfirmPassword] = useState<string>("");
  const [creating, setCreating] = useState<boolean>(false);
  const [busyUserId, setBusyUserId] = useState<number | null>(null);
  const [resetTarget, setResetTarget] = useState<UserPublic | null>(null);
  const [resetPasswordInput, setResetPasswordInput] = useState<string>("");
  const [feedback, setFeedback] = useState<ActionFeedback | null>(null);
  const [refreshing, setRefreshing] = useState<boolean>(false);

  const activeAdmins = users.filter((u) => u.role === "ADMIN" && u.is_active).length;
  const activeAnalysts = users.filter(
    (u) => u.role === "ANALYST" && u.is_active
  ).length;
  const disabledCount = users.filter((u) => !u.is_active).length;

  const handleCreateUser = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const cleaned = newUsername.trim();
    if (cleaned.length < 3) {
      setFeedback({
        type: "error",
        message: "Username must be at least 3 characters.",
      });
      return;
    }
    if (newPassword.length < 12) {
      setFeedback({
        type: "error",
        message: "Password must be at least 12 characters.",
      });
      return;
    }
    if (newPassword !== confirmPassword) {
      setFeedback({ type: "error", message: "Passwords do not match." });
      return;
    }

    setCreating(true);
    setFeedback(null);
    try {
      const created = await createUser({
        username: cleaned,
        password: newPassword,
        role: newRole,
      });
      setNewUsername("");
      setNewPassword("");
      setConfirmPassword("");
      setNewRole("ANALYST");
      setFeedback({
        type: "success",
        message: `Created ${created.role} user "${created.username}" (id=${created.id}).`,
      });
      await onRefreshUsers();
    } catch (err) {
      setFeedback({
        type: "error",
        message: err instanceof Error ? err.message : "Failed to create user.",
      });
    } finally {
      setCreating(false);
    }
  };

  const handleToggleRole = async (target: UserPublic) => {
    const nextRole: UserRole = target.role === "ADMIN" ? "ANALYST" : "ADMIN";
    setBusyUserId(target.id);
    setFeedback(null);
    try {
      const updated = await updateUser(target.id, { role: nextRole });
      setFeedback({
        type: "success",
        message: `Updated "${updated.username}" role to ${updated.role}. Existing sessions revoked.`,
      });
      await onRefreshUsers();
    } catch (err) {
      setFeedback({
        type: "error",
        message: err instanceof Error ? err.message : "Failed to update role.",
      });
    } finally {
      setBusyUserId(null);
    }
  };

  const handleToggleActive = async (target: UserPublic) => {
    setBusyUserId(target.id);
    setFeedback(null);
    try {
      const updated = await updateUser(target.id, { is_active: !target.is_active });
      setFeedback({
        type: "success",
        message: updated.is_active
          ? `Reactivated "${updated.username}".`
          : `Disabled "${updated.username}" and invalidated active sessions.`,
      });
      await onRefreshUsers();
    } catch (err) {
      setFeedback({
        type: "error",
        message:
          err instanceof Error ? err.message : "Failed to update account status.",
      });
    } finally {
      setBusyUserId(null);
    }
  };

  const handleResetPasswordSubmit = async (
    event: FormEvent<HTMLFormElement>
  ) => {
    event.preventDefault();
    if (!resetTarget) return;
    if (resetPasswordInput.length < 12) {
      setFeedback({
        type: "error",
        message: "New password must be at least 12 characters.",
      });
      return;
    }

    setBusyUserId(resetTarget.id);
    setFeedback(null);
    try {
      const updated = await updateUser(resetTarget.id, {
        password: resetPasswordInput,
      });
      setResetTarget(null);
      setResetPasswordInput("");
      setFeedback({
        type: "success",
        message: `Reset password for "${updated.username}" and revoked active sessions.`,
      });
      await onRefreshUsers();
    } catch (err) {
      setFeedback({
        type: "error",
        message:
          err instanceof Error ? err.message : "Failed to reset password.",
      });
    } finally {
      setBusyUserId(null);
    }
  };

  const handleRefresh = async () => {
    setRefreshing(true);
    try {
      await onRefreshUsers();
    } finally {
      setRefreshing(false);
    }
  };

  return (
    <div className="users-shell">
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-card-top">
            <span className="kpi-label">Total Operators</span>
            <span className="kpi-icon">
              <Users size={15} />
            </span>
          </div>
          <div className="kpi-value">{users.length}</div>
          <div className="kpi-desc">Registered SQLite accounts</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span className="kpi-label">Active Admins</span>
            <span className="kpi-icon">
              <Shield size={15} />
            </span>
          </div>
          <div className="kpi-value">{activeAdmins}</div>
          <div className="kpi-desc">Full RBAC &amp; policy controls</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span className="kpi-label">Active Analysts</span>
            <span className="kpi-icon">
              <UserCheck size={15} />
            </span>
          </div>
          <div className="kpi-value">{activeAnalysts}</div>
          <div className="kpi-desc">Triage, alerts &amp; approvals</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-card-top">
            <span className="kpi-label">Disabled</span>
            <span className="kpi-icon">
              <UserX size={15} />
            </span>
          </div>
          <div className="kpi-value">{disabledCount}</div>
          <div className="kpi-desc">Revoked accounts</div>
        </div>
      </div>

      {feedback && (
        <div className={`action-feedback is-${feedback.type}`} role="status">
          {feedback.type === "success" ? (
            <CheckCircle2 size={16} />
          ) : (
            <AlertCircle size={16} />
          )}
          <span>{feedback.message}</span>
        </div>
      )}

      {error && (
        <div className="table-error" role="alert">
          Unable to load operator accounts: {error}
        </div>
      )}

      <div className="users-layout">
        <section className="panel" aria-labelledby="create-user-heading">
          <div className="panel-header">
            <div>
              <h2 id="create-user-heading" className="panel-title">
                Provision Operator Account
              </h2>
              <p className="panel-subtitle">
                Only administrators can register new ANALYST or ADMIN accounts
              </p>
            </div>
            <span className="panel-badge">
              <UserPlus size={13} />
              <span>ADMIN Only</span>
            </span>
          </div>

          <form
            className="login-form"
            onSubmit={(e) => void handleCreateUser(e)}
          >
            <label className="login-field">
              <span>Username (3-32 chars, letters/digits/._-)</span>
              <input
                type="text"
                autoComplete="off"
                value={newUsername}
                onChange={(e) => setNewUsername(e.target.value)}
                disabled={creating}
                placeholder="e.g. analyst_bob"
                minLength={3}
                maxLength={32}
                required
              />
            </label>

            <label className="login-field">
              <span>Assigned Role</span>
              <select
                className="controls-select"
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as UserRole)}
                disabled={creating}
              >
                <option value="ANALYST">ANALYST (Alerts, Approvals, Read-Only Audit)</option>
                <option value="ADMIN">ADMIN (Full RBAC, Blocklist &amp; Traffic Controls)</option>
              </select>
            </label>

            <label className="login-field">
              <span>Password (min 12 chars, Argon2id hashed)</span>
              <input
                type="password"
                autoComplete="new-password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                disabled={creating}
                placeholder="At least 12 characters"
                minLength={12}
                maxLength={128}
                required
              />
            </label>

            <label className="login-field">
              <span>Confirm Password</span>
              <input
                type="password"
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                disabled={creating}
                placeholder="Repeat password"
                minLength={12}
                maxLength={128}
                required
              />
            </label>

            <button
              type="submit"
              className="login-submit-btn"
              disabled={creating}
            >
              <UserPlus size={15} />
              <span>{creating ? "Creating..." : "Create Operator Account"}</span>
            </button>
          </form>
        </section>

        <section className="panel" aria-labelledby="users-list-heading">
          <div className="panel-header">
            <div>
              <h2 id="users-list-heading" className="panel-title">
                Registered Operators
              </h2>
              <p className="panel-subtitle">
                Role changes or deactivations immediately revoke active server sessions
              </p>
            </div>
            <button
              type="button"
              className="unblock-btn"
              disabled={refreshing}
              onClick={() => void handleRefresh()}
            >
              <RefreshCw size={12} />
              <span>{refreshing ? "Refreshing..." : "Refresh"}</span>
            </button>
          </div>

          {loading && users.length === 0 ? (
            <div className="panel-empty" role="status">
              Loading operator accounts...
            </div>
          ) : users.length === 0 ? (
            <div className="panel-empty" role="status">
              No operator accounts found.
            </div>
          ) : (
            <div className="table-wrap">
              <table className="soc-table is-compact">
                <thead>
                  <tr>
                    <th scope="col">ID</th>
                    <th scope="col">Username</th>
                    <th scope="col">Role</th>
                    <th scope="col">Status</th>
                    <th scope="col">Last Login</th>
                    <th scope="col">Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {users.map((item) => {
                    const isSelf = item.id === currentUser.id;
                    const isBusy = busyUserId === item.id;
                    return (
                      <tr key={item.id}>
                        <td className="mono-cell">#{item.id}</td>
                        <td className="mono-cell">
                          {item.username}
                          {isSelf && (
                            <span className="status-badge user-self-badge">
                              You
                            </span>
                          )}
                        </td>
                        <td>
                          <span
                            className={`role-badge is-${item.role.toLowerCase()}`}
                          >
                            {item.role}
                          </span>
                        </td>
                        <td>
                          <span
                            className={`user-state-badge ${
                              item.is_active ? "is-active" : "is-disabled"
                            }`}
                          >
                            {item.is_active ? "Active" : "Disabled"}
                          </span>
                        </td>
                        <td className="mono-cell">
                          {formatTs(item.last_login_at)}
                        </td>
                        <td>
                          <div className="table-action-pair">
                            <button
                              type="button"
                              className="unblock-btn"
                              disabled={isBusy || isSelf}
                              title={
                                isSelf
                                  ? "Cannot demote your own active admin account"
                                  : `Switch role to ${
                                      item.role === "ADMIN" ? "ANALYST" : "ADMIN"
                                    }`
                              }
                              onClick={() => void handleToggleRole(item)}
                            >
                              {item.role === "ADMIN" ? "Make Analyst" : "Make Admin"}
                            </button>
                            <button
                              type="button"
                              className={
                                item.is_active ? "block-action-btn" : "unblock-btn"
                              }
                              disabled={isBusy || isSelf}
                              title={
                                isSelf
                                  ? "Cannot deactivate your own active admin account"
                                  : item.is_active
                                    ? "Disable account and revoke sessions"
                                    : "Reactivate account"
                              }
                              onClick={() => void handleToggleActive(item)}
                            >
                              {item.is_active ? "Disable" : "Enable"}
                            </button>
                            <button
                              type="button"
                              className="ai-explain-btn"
                              disabled={isBusy}
                              onClick={() => {
                                setResetTarget(item);
                                setResetPasswordInput("");
                              }}
                              title="Reset operator password"
                            >
                              <KeyRound size={12} />
                              <span>Reset PW</span>
                            </button>
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {resetTarget && (
            <form
              className="user-reset-pw-box"
              onSubmit={(e) => void handleResetPasswordSubmit(e)}
            >
              <div className="user-reset-pw-head">
                <strong>Reset Password for {resetTarget.username}</strong>
                <button
                  type="button"
                  className="modal-cancel-btn"
                  onClick={() => {
                    setResetTarget(null);
                    setResetPasswordInput("");
                  }}
                >
                  Cancel
                </button>
              </div>
              <div className="user-reset-pw-row">
                <input
                  type="password"
                  autoComplete="new-password"
                  className="manual-block-input"
                  value={resetPasswordInput}
                  onChange={(e) => setResetPasswordInput(e.target.value)}
                  minLength={12}
                  maxLength={128}
                  placeholder="New password (min 12 characters)"
                  required
                />
                <button
                  type="submit"
                  className="login-submit-btn is-inline"
                  disabled={busyUserId === resetTarget.id}
                >
                  Update Password
                </button>
              </div>
            </form>
          )}
        </section>
      </div>
    </div>
  );
}
