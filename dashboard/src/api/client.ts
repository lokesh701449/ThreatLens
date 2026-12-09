import type {
  AIStatusResponse,
  AlertExplanationResponse,
  AlertItem,
  BlocklistItem,
  BlockRequestPayload,
  BlockResponse,
  ChatHistoryTurn,
  ChatResponse,
  HealthResponse,
  HybridStatusResponse,
  IncidentDetailResponse,
  IncidentListResponse,
  RemoveTrafficPolicyResponse,
  ResetResponse,
  SaveTrafficPolicyResponse,
  StatsResponse,
  TrafficControlsResponse,
  TrafficPolicyRequestPayload,
  TrafficPolicyType,
  UnblockResponse,
} from "./types.ts";

const API_BASE = "/api";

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
  let response: Response;

  try {
    response = await fetch(url, {
      ...init,
      headers: {
        Accept: "application/json",
        ...init?.headers,
      },
    });
  } catch (err) {
    const reason = err instanceof Error ? err.message : "Unknown network error";
    throw new ApiError(`Network error while requesting ${path}: ${reason}`);
  }

  const rawBody = await response.text();

  if (!response.ok) {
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
