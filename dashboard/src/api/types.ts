/** Response from GET /health. */
export interface HealthResponse {
  status: string;
  model_loaded: boolean;
}

/** Per-minute traffic bucket inside GET /stats. */
export interface MinuteBucket {
  minute: string;
  normal: number;
  attack: number;
}

/** Top attack source entry inside GET /stats. */
export interface TopSourceIP {
  ip: string;
  count: number;
}

/** Attack counts grouped by ThreatLens class inside GET /stats. */
export interface AttacksByType {
  DoS: number;
  Probe: number;
  R2L: number;
  U2R: number;
  [key: string]: number;
}

/** Response from GET /stats. */
export interface StatsResponse {
  total_flows: number;
  total_attacks: number;
  dropped_by_blocklist: number;
  active_blocks: number;
  attacks_by_type: AttacksByType;
  flows_per_minute: MinuteBucket[];
  top_source_ips: TopSourceIP[];
  avg_latency_ms: number;
}

/** Item in the array returned by GET /alerts. */
export interface AlertItem {
  id: number;
  flow_id: number;
  ts: string;
  src_ip: string;
  attack_type: string;
  confidence: number;
  severity: string;
  status: string;
  anomaly_score?: number | null;
  is_anomalous?: number | boolean | null;
  detection_status?: string | null;
  detection_source?: string | null;
  detection_reason?: string | null;
}

/** Response from GET /hybrid-status. */
export interface HybridStatusResponse {
  rf_model_loaded: boolean;
  ae_model_loaded: boolean;
  ae_threshold: number | null;
  ae_threshold_key: string | null;
  ae_anomalies_detected: number;
  unconfirmed_anomalies: number;
  rf_only_attacks: number;
  hybrid_both_detected: number;
  recent_flows_with_ae: number;
}

/** Item in the array returned by GET /blocklist. */
export interface BlocklistItem {
  id: number;
  ip: string;
  reason: string;
  blocked_at: string;
  expires_at: string;
  blocked_by: string;
  active: number;
}

/** Response from DELETE /blocklist/{ip}. */
export interface UnblockResponse {
  status: string;
  ip: string;
  updated: number;
}

/** Response from POST /reset. */
export interface ResetResponse {
  status: string;
}
