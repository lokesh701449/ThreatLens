import { useState, type FormEvent } from "react";
import { AlertCircle, KeyRound, Lock, Shield, Terminal, UserPlus } from "lucide-react";
import { bootstrapAdmin, login } from "../api/client";
import type { AuthSessionResponse, BootstrapStatusResponse } from "../api/types";

interface LoginPageProps {
  bootstrapStatus: BootstrapStatusResponse | null;
  sessionExpiredNotice: string | null;
  onAuthenticated: (session: AuthSessionResponse) => void;
  onRefreshBootstrapStatus: () => Promise<void>;
}

/** Dark SOC authentication screen supporting login and controlled first-admin setup. */
export function LoginPage({
  bootstrapStatus,
  sessionExpiredNotice,
  onAuthenticated,
  onRefreshBootstrapStatus,
}: LoginPageProps) {
  const [setupMode, setSetupMode] = useState<boolean>(
    Boolean(
      bootstrapStatus?.bootstrap_required && bootstrapStatus?.api_bootstrap_enabled
    )
  );
  const [username, setUsername] = useState<string>("");
  const [password, setPassword] = useState<string>("");
  const [confirmPassword, setConfirmPassword] = useState<string>("");
  const [bootstrapToken, setBootstrapToken] = useState<string>("");
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const showSetupForm =
    setupMode &&
    Boolean(
      bootstrapStatus?.bootstrap_required && bootstrapStatus?.api_bootstrap_enabled
    );

  const handleLoginSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const cleanedUser = username.trim();
    if (!cleanedUser || !password) {
      setErrorMessage("Enter your username and password.");
      return;
    }
    setSubmitting(true);
    setErrorMessage(null);
    try {
      const session = await login({
        username: cleanedUser,
        password,
      });
      setPassword("");
      onAuthenticated(session);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Authentication failed."
      );
    } finally {
      setSubmitting(false);
    }
  };

  const handleBootstrapSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const cleanedUser = username.trim();
    if (!bootstrapToken.trim()) {
      setErrorMessage("Bootstrap token is required.");
      return;
    }
    if (cleanedUser.length < 3) {
      setErrorMessage("Admin username must be at least 3 characters.");
      return;
    }
    if (password.length < 12) {
      setErrorMessage("Admin password must be at least 12 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setErrorMessage("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    setErrorMessage(null);
    try {
      const session = await bootstrapAdmin({
        bootstrap_token: bootstrapToken.trim(),
        username: cleanedUser,
        password,
      });
      setPassword("");
      setConfirmPassword("");
      setBootstrapToken("");
      onAuthenticated(session);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Initial admin setup failed."
      );
      await onRefreshBootstrapStatus();
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="login-shell">
      <div className="login-card" role="main" aria-labelledby="login-title">
        <div className="login-brand">
          <div className="sidebar-logo" aria-hidden="true">
            <Shield size={22} />
          </div>
          <div>
            <h1 id="login-title" className="login-title">
              ThreatLens
            </h1>
            <p className="login-subtitle">
              NIDS Operations Console · Authenticated Access
            </p>
          </div>
        </div>

        {sessionExpiredNotice && (
          <div className="login-notice is-warn" role="status">
            <AlertCircle size={15} aria-hidden="true" />
            <span>{sessionExpiredNotice}</span>
          </div>
        )}

        {errorMessage && (
          <div className="login-notice is-error" role="alert">
            <AlertCircle size={15} aria-hidden="true" />
            <span>{errorMessage}</span>
          </div>
        )}

        {bootstrapStatus?.bootstrap_required &&
          !bootstrapStatus.api_bootstrap_enabled && (
            <div className="login-bootstrap-callout" role="note">
              <div className="login-callout-head">
                <Terminal size={15} aria-hidden="true" />
                <span>Initial Administrator Setup Required</span>
              </div>
              <p>
                No user accounts exist yet. Run the local CLI bootstrap command
                on the server to create the first <code>ADMIN</code> account
                securely (no default password is shipped):
              </p>
              <code className="login-cli-snippet">
                .venv/bin/python -m backend.bootstrap_admin --username secadmin
              </code>
            </div>
          )}

        {bootstrapStatus?.bootstrap_required &&
          bootstrapStatus.api_bootstrap_enabled && (
            <div className="login-mode-tabs" role="tablist">
              <button
                type="button"
                role="tab"
                aria-selected={!showSetupForm}
                className={`login-mode-tab${!showSetupForm ? " is-active" : ""}`}
                onClick={() => {
                  setSetupMode(false);
                  setErrorMessage(null);
                }}
              >
                <Lock size={13} />
                <span>Operator Sign In</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={showSetupForm}
                className={`login-mode-tab${showSetupForm ? " is-active" : ""}`}
                onClick={() => {
                  setSetupMode(true);
                  setErrorMessage(null);
                }}
              >
                <UserPlus size={13} />
                <span>First Admin Setup</span>
              </button>
            </div>
          )}

        {showSetupForm ? (
          <form
            className="login-form"
            onSubmit={(e) => void handleBootstrapSubmit(e)}
          >
            <label className="login-field">
              <span>Bootstrap Setup Token</span>
              <input
                type="password"
                autoComplete="off"
                value={bootstrapToken}
                onChange={(e) => setBootstrapToken(e.target.value)}
                disabled={submitting}
                placeholder="THREATLENS_BOOTSTRAP_TOKEN"
                required
              />
            </label>

            <label className="login-field">
              <span>Initial Admin Username</span>
              <input
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                disabled={submitting}
                placeholder="e.g. secadmin (3-32 chars)"
                minLength={3}
                maxLength={32}
                required
              />
            </label>

            <label className="login-field">
              <span>Admin Password (min 12 chars)</span>
              <input
                type="password"
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={submitting}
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
                disabled={submitting}
                placeholder="Re-enter password"
                minLength={12}
                maxLength={128}
                required
              />
            </label>

            <button
              type="submit"
              className="login-submit-btn"
              disabled={submitting}
            >
              <KeyRound size={15} />
              <span>
                {submitting ? "Initializing..." : "Create First ADMIN Account"}
              </span>
            </button>
          </form>
        ) : (
          <form
            className="login-form"
            onSubmit={(e) => void handleLoginSubmit(e)}
          >
            <label className="login-field">
              <span>Username</span>
              <input
                type="text"
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                disabled={submitting}
                placeholder="Enter username"
                required
              />
            </label>

            <label className="login-field">
              <span>Password</span>
              <input
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                disabled={submitting}
                placeholder="Enter password"
                required
              />
            </label>

            <button
              type="submit"
              className="login-submit-btn"
              disabled={submitting}
            >
              <Lock size={15} />
              <span>{submitting ? "Signing In..." : "Sign In to Console"}</span>
            </button>
          </form>
        )}

        <div className="login-footer-note">
          Server-verified Argon2id authentication · HttpOnly session cookies ·
          Simulated SQLite policy enforcement
        </div>
      </div>
    </div>
  );
}
