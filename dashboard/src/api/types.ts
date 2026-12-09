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
  expires_at: string | null;
  blocked_by: string;
  active: number;
}

export type TrafficPolicyType = "block" | "allowlist" | "monitor";

export interface TrafficPolicyRequestPayload {
  ip: string;
  policy_type: TrafficPolicyType;
  reason: string;
  minutes: number | null;
  force?: boolean;
}

export interface TrafficControlSummary {
  blocked_count: number;
  manual_blocked_count: number;
  auto_blocked_count: number;
  allowlisted_count: number;
  monitored_count: number;
  conflict_count: number;
}

export interface TrafficPolicyItem {
  id: number;
  ip: string;
  policy_type: TrafficPolicyType;
  reason: string;
  created_at: string;
  expires_at: string | null;
  is_permanent: boolean;
  source: string;
  active: number;
  has_conflict: boolean;
  conflict_detail?: string | null;
}

export interface MonitoredIPStat {
  ip: string;
  reason: string;
  created_at: string;
  expires_at: string | null;
  is_permanent: boolean;
  total_flows: number;
  normal_flows: number;
  attack_flows: number;
  anomalous_flows: number;
  last_seen: string | null;
}

export interface ObservedIPSummary {
  ip: string;
  total_flows: number;
  normal_flows: number;
  attack_flows: number;
  anomalous_flows: number;
  last_seen: string | null;
  active_policies: string[];
}

export interface PolicyAuditItem {
  id: number;
  ip: string;
  action_type: string;
  reason: string | null;
  created_at: string;
  expires_at: string | null;
  active: number;
  source: string;
}

export interface TrafficControlsResponse {
  summary: TrafficControlSummary;
  active_policies: TrafficPolicyItem[];
  monitored_stats: MonitoredIPStat[];
  observed_ips: ObservedIPSummary[];
  audit_history: PolicyAuditItem[];
}

export interface SaveTrafficPolicyResponse {
  status: string;
  policy: TrafficPolicyItem;
  conflict_warning?: string | null;
}

export interface RemoveTrafficPolicyResponse {
  status: string;
  policy_type: TrafficPolicyType;
  ip: string;
  updated: number;
}

/** Request body for POST /blocklist. */
export interface BlockRequestPayload {
  ip: string;
  reason?: string;
  minutes?: number;
}

/** Response from POST /blocklist. */
export interface BlockResponse {
  status: string;
  block: BlocklistItem;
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

export interface RecentInvestigationPreview {
  investigation_id: string;
  target_type: "alert" | "incident";
  target_id: string;
  title: string;
  summary: string;
  provider: string;
  model: string;
  created_at: string;
}

export interface AIStatusResponse {
  configured: boolean;
  provider: string;
  model: string;
  base_url: string;
  total_investigations: number;
  total_incidents: number;
  investigated_incidents: number;
  awaiting_review_incidents: number;
  recent_investigations: RecentInvestigationPreview[];
}

export interface AlertExplanationReport {
  summary: string;
  attack_explanation: string;
  detection_reason: string;
  evidence: string[];
  risk_assessment: string;
  recommended_actions: string[];
  limitations: string[];
  confidence_note: string;
}

export interface AlertExplanationResponse {
  investigation_id: string;
  alert_id: number;
  provider: string;
  model: string;
  cached: boolean;
  created_at: string;
  alert_snapshot: Record<string, unknown>;
  policy_context: Record<string, unknown>;
  explanation: AlertExplanationReport;
}

export interface IncidentInvestigationReport {
  incident_title: string;
  summary: string;
  suspected_attack_category: string;
  supporting_evidence: string[];
  timeline: string[];
  risk_assessment: string;
  recommended_steps: string[];
  uncertainties_and_limitations: string[];
}

export interface IncidentSummaryItem {
  id: string;
  correlation_key: string;
  title: string;
  src_ip: string;
  attack_category: string;
  severity: string;
  detection_sources: string[];
  alert_ids: number[];
  alert_count: number;
  first_seen: string;
  last_seen: string;
  status: "open" | "investigated";
  updated_at: string;
  report: IncidentInvestigationReport | null;
  provider: string | null;
  model: string | null;
  investigated_at: string | null;
}

export interface IncidentListResponse {
  incidents: IncidentSummaryItem[];
  total_incidents: number;
  awaiting_review: number;
  investigated_count: number;
  total_ai_investigations: number;
}

export interface IncidentDetailResponse {
  incident: IncidentSummaryItem;
  related_alerts: Record<string, unknown>[];
  related_flows: Record<string, unknown>[];
  policy_context: Record<string, unknown>;
  cached: boolean;
}

export interface ChatHistoryTurn {
  role: "user" | "assistant";
  content: string;
}

export interface ChatResponse {
  provider: string;
  model: string;
  timestamp: string;
  answer: string;
  observed_facts: string[];
  interpretations: string[];
  referenced_entities: string[];
  data_gaps: string[];
}
