import type {
  AlertItem,
  BlocklistItem,
  HealthResponse,
  HybridStatusResponse,
  ResetResponse,
  StatsResponse,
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

/** Manually unblock an active IP address (DELETE /blocklist/{ip}). */
export function unblockIp(ip: string): Promise<UnblockResponse> {
  return requestJson<UnblockResponse>(
    `/blocklist/${encodeURIComponent(ip)}`,
    { method: "DELETE" }
  );
}

/** Clear all demo flows, alerts, and blocklist entries (POST /reset). */
export function resetDemoData(): Promise<ResetResponse> {
  return requestJson<ResetResponse>("/reset", { method: "POST" });
}
