import type {
  AIStatusResponse,
  AlertExplanationResponse,
  AlertItem,
  ApprovalDetailResponse,
  ApprovalListResponse,
  ApprovalOrigin,
  ApprovalReviewPayload,
  ApprovalStatus,
  AuthSessionResponse,
  BlocklistItem,
  BlockRequestPayload,
  BlockResponse,
  BootstrapAdminPayload,
  BootstrapStatusResponse,
  ChatHistoryTurn,
  ChatResponse,
  CreateApprovalPayload,
  CreateUserPayload,
  FirewallDryRunTestPayload,
  FirewallDryRunTestResponse,
  FirewallHealthStatus,
  FirewallIPStatusResponse,
  FirewallOverviewResponse,
  FirewallSyncResponse,
  HealthResponse,
  HybridStatusResponse,
  IncidentDetailResponse,
  IncidentListResponse,
  LoginPayload,
  LogoutResponse,
  MarkAllReadResponse,
  NotificationItem,
  NotificationListResponse,
  RemoveTrafficPolicyResponse,
  ResetResponse,
  SaveTrafficPolicyResponse,
  StatsResponse,
  TrafficControlsResponse,
  TrafficPolicyRequestPayload,
  TrafficPolicyType,
  UnblockResponse,
  UnreadCountResponse,
  UpdateUserPayload,
  UserListResponse,
  UserPublic,
} from "./types.ts";

const API_BASE = "/api";
const STATE_CHANGING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);
const AUTH_EXEMPT_401_PATHS = new Set(["/auth/login", "/auth/bootstrap", "/auth/me"]);
const AUTH_EXEMPT_CSRF_PATHS = new Set(["/auth/login", "/auth/bootstrap"]);

let activeCsrfToken: string | null = null;
let onUnauthorizedCallback: (() => void) | null = null;

function readCsrfCookie(): string | null {
  if (typeof document === "undefined") {
    return null;
  }
  const match = document.cookie.match(/(?:^|;\s*)threatlens_csrf=([^;]+)/);
  return match ? decodeURIComponent(match[1]) : null;
}

export function setCsrfToken(token: string | null): void {
  activeCsrfToken = token;
}

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  onUnauthorizedCallback = handler;
}

/** Error raised for API HTTP errors, invalid JSON, or network failures. */
export class ApiError extends Error {
  readonly status?: number;

  constructor(message: string, status?: number) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function requestJson<T>(path: string, init?: RequestInit): Promise<T> {
  const url = `${API_BASE}${path}`;
  const method = (init?.method ?? "GET").toUpperCase();
  const basePath = path.split("?")[0];
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...((init?.headers as Record<string, string> | undefined) ?? {}),
  };

  if (STATE_CHANGING_METHODS.has(method) && !AUTH_EXEMPT_CSRF_PATHS.has(basePath)) {
    const token = activeCsrfToken ?? readCsrfCookie();
    if (token) {
      headers["X-CSRF-Token"] = token;
    }
  }

  let response: Response;

  try {
    response = await fetch(url, {
      ...init,
      credentials: "include",
      headers,
    });
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Unknown network error";
    throw new ApiError(`Network error while requesting ${path}: ${reason}`);
  }

  const rawBody = await response.text();

  if (!response.ok) {
    if (response.status === 401 && !AUTH_EXEMPT_401_PATHS.has(basePath)) {
      activeCsrfToken = null;
      onUnauthorizedCallback?.();
    }
    let detail = response.statusText || "Request failed";
    if (rawBody) {
      try {
        const parsed = JSON.parse(rawBody) as { detail?: unknown };
        if (typeof parsed.detail === "string") {
          detail = parsed.detail;
        } else {
          detail = rawBody;
        }
      } catch {
        detail = rawBody;
      }
    }
    throw new ApiError(
      `API request ${path} failed (${response.status}): ${detail}`,
      response.status
    );
  }

  if (!rawBody) {
    throw new ApiError(
      `API request ${path} returned an empty response body`,
      response.status
    );
  }

  try {
    return JSON.parse(rawBody) as T;
  } catch {
    throw new ApiError(
      `Invalid JSON received from ${path}`,
      response.status
    );
  }
}

/** Fetch backend health and model load status (GET /health). */
export function getHealth(): Promise<HealthResponse> {
  return requestJson<HealthResponse>("/health");
}

/** Fetch hybrid RF + Autoencoder readiness and anomaly counts (GET /hybrid-status). */
export function getHybridStatus(): Promise<HybridStatusResponse> {
  return requestJson<HybridStatusResponse>("/hybrid-status");
}

/** Fetch dashboard KPI and chart statistics (GET /stats). */
export function getStats(): Promise<StatsResponse> {
  return requestJson<StatsResponse>("/stats");
}

/** Fetch newest alerts up to `limit` (GET /alerts?limit=20). */
export function getAlerts(
  limit = 20,
  attackType?: string
): Promise<AlertItem[]> {
  const params = new URLSearchParams({ limit: String(limit) });
  if (attackType) {
    params.set("attack_type", attackType);
  }
  return requestJson<AlertItem[]>(`/alerts?${params.toString()}`);
}

/** Fetch currently active, non-expired blocklist entries (GET /blocklist). */
export function getBlocklist(): Promise<BlocklistItem[]> {
  return requestJson<BlocklistItem[]>("/blocklist");
}

/** Manually block an IP address (POST /blocklist). */
export function blockIp(payload: BlockRequestPayload): Promise<BlockResponse> {
  return requestJson<BlockResponse>("/blocklist", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

/** Manually unblock an active IP address (DELETE /blocklist/{ip}). */
export function unblockIp(ip: string): Promise<UnblockResponse> {
  return requestJson<UnblockResponse>(
    `/blocklist/${encodeURIComponent(ip)}`,
    { method: "DELETE" }
  );
}

/** Fetch unified Traffic Controls state (GET /traffic-controls). */
export function getTrafficControls(): Promise<TrafficControlsResponse> {
  return requestJson<TrafficControlsResponse>("/traffic-controls");
}

/** Create or update a Traffic Controls policy (POST /traffic-controls). */
export function saveTrafficPolicy(
  payload: TrafficPolicyRequestPayload
): Promise<SaveTrafficPolicyResponse> {
  return requestJson<SaveTrafficPolicyResponse>("/traffic-controls", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

/** Remove an active Traffic Controls policy (DELETE /traffic-controls/{type}/{ip}). */
export function removeTrafficPolicy(
  policyType: TrafficPolicyType,
  ip: string
): Promise<RemoveTrafficPolicyResponse> {
  return requestJson<RemoveTrafficPolicyResponse>(
    `/traffic-controls/${encodeURIComponent(policyType)}/${encodeURIComponent(ip)}`,
    { method: "DELETE" }
  );
}

/** Clear all demo flows, alerts, and blocklist entries (POST /reset). */
export function resetDemoData(): Promise<ResetResponse> {
  return requestJson<ResetResponse>("/reset", { method: "POST" });
}

/** Fetch safe AI readiness status and stored investigation summary (GET /ai/status). */
export function getAIStatus(): Promise<AIStatusResponse> {
  return requestJson<AIStatusResponse>("/ai/status");
}

/** Generate or load cached AI explanation for a specific alert (POST /ai/explain-alert/{id}). */
export function explainAlert(
  alertId: number,
  refresh = false
): Promise<AlertExplanationResponse> {
  const qs = refresh ? "?refresh=true" : "";
  return requestJson<AlertExplanationResponse>(
    `/ai/explain-alert/${encodeURIComponent(String(alertId))}${qs}`,
    { method: "POST" }
  );
}

/** Fetch deterministically correlated security incidents (GET /ai/incidents). */
export function getAIIncidents(): Promise<IncidentListResponse> {
  return requestJson<IncidentListResponse>("/ai/incidents");
}

/** Fetch single incident detail and evidence bundle (GET /ai/incidents/{id}). */
export function getAIIncidentDetail(
  incidentId: string
): Promise<IncidentDetailResponse> {
  return requestJson<IncidentDetailResponse>(
    `/ai/incidents/${encodeURIComponent(incidentId)}`
  );
}

/** Generate or refresh AI investigation report for an incident (POST /ai/investigate/{id}). */
export function investigateAIIncident(
  incidentId: string,
  refresh = false
): Promise<IncidentDetailResponse> {
  const qs = refresh ? "?refresh=true" : "";
  return requestJson<IncidentDetailResponse>(
    `/ai/investigate/${encodeURIComponent(incidentId)}${qs}`,
    { method: "POST" }
  );
}

/** Ask ThreatLens AI Security Chat grounded in read-only SQLite telemetry (POST /ai/chat). */
export function sendAIChat(
  question: string,
  history: ChatHistoryTurn[] = []
): Promise<ChatResponse> {
  return requestJson<ChatResponse>("/ai/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ question, history }),
  });
}

/** Fetch human-in-the-loop approval requests (GET /approvals). */
export function getApprovals(params?: {
  status?: ApprovalStatus;
  origin?: ApprovalOrigin;
  alert_id?: number;
  limit?: number;
}): Promise<ApprovalListResponse> {
  const qs = new URLSearchParams();
  if (params?.status) {
    qs.set("status", params.status);
  }
  if (params?.origin) {
    qs.set("origin", params.origin);
  }
  if (params?.alert_id !== undefined) {
    qs.set("alert_id", String(params.alert_id));
  }
  if (params?.limit !== undefined) {
    qs.set("limit", String(params.limit));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return requestJson<ApprovalListResponse>(`/approvals${suffix}`);
}

/** Submit a new human-in-the-loop approval request (POST /approvals). */
export function createApprovalRequest(
  payload: CreateApprovalPayload
): Promise<ApprovalDetailResponse> {
  return requestJson<ApprovalDetailResponse>("/approvals", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

/** Fetch single approval request detail with audit history (GET /approvals/{id}). */
export function getApprovalDetail(
  approvalId: number
): Promise<ApprovalDetailResponse> {
  return requestJson<ApprovalDetailResponse>(
    `/approvals/${encodeURIComponent(String(approvalId))}`
  );
}

/** Atomically approve a pending response request (POST /approvals/{id}/approve). */
export function approveApprovalRequest(
  approvalId: number,
  payload?: ApprovalReviewPayload
): Promise<ApprovalDetailResponse> {
  return requestJson<ApprovalDetailResponse>(
    `/approvals/${encodeURIComponent(String(approvalId))}/approve`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload ?? {}),
    }
  );
}

/** Atomically reject a pending response request (POST /approvals/{id}/reject). */
export function rejectApprovalRequest(
  approvalId: number,
  payload?: ApprovalReviewPayload
): Promise<ApprovalDetailResponse> {
  return requestJson<ApprovalDetailResponse>(
    `/approvals/${encodeURIComponent(String(approvalId))}/reject`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload ?? {}),
    }
  );
}

/** Fetch persistent in-app notifications newest first (GET /notifications). */
export function getNotifications(params?: {
  unreadOnly?: boolean;
  limit?: number;
}): Promise<NotificationListResponse> {
  const qs = new URLSearchParams();
  if (params?.unreadOnly) {
    qs.set("unread_only", "true");
  }
  if (params?.limit !== undefined) {
    qs.set("limit", String(params.limit));
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return requestJson<NotificationListResponse>(`/notifications${suffix}`);
}

/** Fetch current unread notification count (GET /notifications/unread-count). */
export function getUnreadNotificationCount(): Promise<UnreadCountResponse> {
  return requestJson<UnreadCountResponse>("/notifications/unread-count");
}

/** Mark one notification as read (POST /notifications/{id}/read). */
export function markNotificationRead(
  notificationId: number
): Promise<NotificationItem> {
  return requestJson<NotificationItem>(
    `/notifications/${encodeURIComponent(String(notificationId))}/read`,
    { method: "POST" }
  );
}

/** Mark all unread notifications as read (POST /notifications/read-all). */
export function markAllNotificationsRead(): Promise<MarkAllReadResponse> {
  return requestJson<MarkAllReadResponse>("/notifications/read-all", {
    method: "POST",
  });
}

/** Check whether first-admin bootstrap is required (GET /auth/bootstrap-status). */
export function getBootstrapStatus(): Promise<BootstrapStatusResponse> {
  return requestJson<BootstrapStatusResponse>("/auth/bootstrap-status");
}

/** Initialize the first ADMIN account using one-time bootstrap token (POST /auth/bootstrap). */
export async function bootstrapAdmin(
  payload: BootstrapAdminPayload
): Promise<AuthSessionResponse> {
  const session = await requestJson<AuthSessionResponse>("/auth/bootstrap", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  setCsrfToken(session.csrf_token);
  return session;
}

/** Authenticate an existing operator via POST /auth/login. */
export async function login(
  payload: LoginPayload
): Promise<AuthSessionResponse> {
  const session = await requestJson<AuthSessionResponse>("/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  setCsrfToken(session.csrf_token);
  return session;
}

/** Revoke current server-side session and clear cookies via POST /auth/logout. */
export async function logout(): Promise<LogoutResponse> {
  try {
    return await requestJson<LogoutResponse>("/auth/logout", {
      method: "POST",
    });
  } finally {
    setCsrfToken(null);
  }
}

/** Verify current session cookie and hydrate user profile + CSRF token (GET /auth/me). */
export async function getCurrentSession(): Promise<AuthSessionResponse> {
  const session = await requestJson<AuthSessionResponse>("/auth/me");
  setCsrfToken(session.csrf_token);
  return session;
}

/** List all operator accounts without password hashes (GET /auth/users, ADMIN only). */
export function getUsers(): Promise<UserListResponse> {
  return requestJson<UserListResponse>("/auth/users");
}

/** Create a new ADMIN or ANALYST account (POST /auth/users, ADMIN only). */
export function createUser(payload: CreateUserPayload): Promise<UserPublic> {
  return requestJson<UserPublic>("/auth/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

/** Update user role, active status, or password (PATCH /auth/users/{id}, ADMIN only). */
export function updateUser(
  userId: number,
  payload: UpdateUserPayload
): Promise<UserPublic> {
  return requestJson<UserPublic>(`/auth/users/${encodeURIComponent(String(userId))}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

/** Fetch firewall adapter health separately from SQLite blocklist (GET /firewall/status). */
export function getFirewallStatus(): Promise<FirewallHealthStatus> {
  return requestJson<FirewallHealthStatus>("/firewall/status");
}

/** Fetch full firewall monitoring state, metrics, active rules, and history (GET /firewall/overview). */
export function getFirewallOverview(
  historyLimit = 100
): Promise<FirewallOverviewResponse> {
  return requestJson<FirewallOverviewResponse>(
    `/firewall/overview?history_limit=${encodeURIComponent(String(historyLimit))}`
  );
}

/** Check SQLite policy state, protected-IP status, and firewall state for one IP (GET /firewall/status/{ip}). */
export function getFirewallIpStatus(
  ip: string
): Promise<FirewallIPStatusResponse> {
  return requestJson<FirewallIPStatusResponse>(
    `/firewall/status/${encodeURIComponent(ip)}`
  );
}

/** Run an admin-only non-destructive dry-run firewall test (POST /firewall/dry-run-test). */
export function runFirewallDryRunTest(
  payload: FirewallDryRunTestPayload
): Promise<FirewallDryRunTestResponse> {
  return requestJson<FirewallDryRunTestResponse>("/firewall/dry-run-test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

/** Expire stale temporary blocks and clear matching adapter rules (POST /firewall/sync-expired, ADMIN only). */
export function syncExpiredFirewallRules(): Promise<FirewallSyncResponse> {
  return requestJson<FirewallSyncResponse>("/firewall/sync-expired", {
    method: "POST",
  });
}

/** Idempotently execute or retry an APPROVED BLOCK approval (POST /approvals/{id}/execute, ADMIN only). */
export function executeApprovedBlock(
  approvalId: number
): Promise<ApprovalDetailResponse> {
  return requestJson<ApprovalDetailResponse>(
    `/approvals/${encodeURIComponent(String(approvalId))}/execute`,
    { method: "POST" }
  );
}

/** Roll back an executed APPROVED BLOCK approval (POST /approvals/{id}/rollback, ADMIN only). */
export function rollbackApprovedBlock(
  approvalId: number,
  reason?: string
): Promise<ApprovalDetailResponse> {
  return requestJson<ApprovalDetailResponse>(
    `/approvals/${encodeURIComponent(String(approvalId))}/rollback`,
    {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(reason ? { reason } : {}),
    }
  );
}
