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
  approval_id?: number | null;
  enforcement_state?: string;
  firewall_adapter?: string | null;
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

export type ProposedAction = "BLOCK" | "INVESTIGATE";
export type ApprovalStatus = "PENDING" | "APPROVED" | "REJECTED" | "EXPIRED";
export type ApprovalOrigin = "ML" | "ADMIN" | "AUTO";
export type ExecutionStatus =
  | "NOT_EXECUTED"
  | "EXECUTED"
  | "FAILED"
  | "SKIPPED";

export interface CreateApprovalPayload {
  alert_id: number;
  source_ip?: string;
  proposed_action: ProposedAction;
  expires_in_minutes?: number;
  block_duration_minutes?: number;
  note?: string;
}

export interface ApprovalAuditItem {
  id: number;
  approval_id: number;
  event_type: string;
  previous_status: ApprovalStatus | null;
  new_status: ApprovalStatus;
  actor: string;
  actor_user_id?: number | null;
  actor_username?: string | null;
  execution_status?: ExecutionStatus | null;
  adapter_name?: string | null;
  error_detail?: string | null;
  rollback_info?: string | null;
  note: string | null;
  created_at: string;
}

export interface ApprovalRequestItem {
  id: number;
  alert_id: number | null;
  flow_id?: number | null;
  source_ip: string;
  proposed_action: ProposedAction;
  status: ApprovalStatus;
  origin: ApprovalOrigin;
  is_manual_override: boolean;
  backfilled: boolean;
  attack_classification?: string | null;
  confidence?: number | null;
  anomaly_score?: number | null;
  detection_source?: string | null;
  severity?: string | null;
  reason?: string | null;
  block_duration_minutes?: number | null;
  is_permanent_block: boolean;
  block_expires_at?: string | null;
  execution_status: ExecutionStatus;
  executed_at?: string | null;
  execution_error?: string | null;
  executed_block_id?: number | null;
  firewall_adapter?: string | null;
  firewall_status?: string;
  firewall_real_enforcement?: boolean;
  firewall_error?: string | null;
  firewall_executed_at?: string | null;
  rollback_status?: string | null;
  rollback_at?: string | null;
  rollback_reason?: string | null;
  requested_at: string;
  requested_by_user_id?: number | null;
  requested_by?: string | null;
  reviewed_at: string | null;
  reviewed_by_user_id?: number | null;
  reviewed_by: string | null;
  reviewer_note: string | null;
  expires_at: string | null;
}

export interface ApprovalDetailResponse extends ApprovalRequestItem {
  already_exists?: boolean;
  audit_history: ApprovalAuditItem[];
}

export interface ApprovalListResponse {
  total: number;
  pending_count: number;
  approved_count: number;
  rejected_count: number;
  expired_count: number;
  approvals: ApprovalRequestItem[];
}

export interface ApprovalReviewPayload {
  reviewer_note?: string;
  block_duration_minutes?: number | null;
  permanent?: boolean;
}

export type NotificationType =
  | "APPROVAL_CREATED"
  | "APPROVAL_APPROVED"
  | "APPROVAL_REJECTED"
  | "APPROVAL_EXPIRED"
  | string;

export interface NotificationItem {
  id: number;
  notification_type: NotificationType;
  title: string;
  message: string;
  related_approval_id: number | null;
  approval_exists: boolean;
  is_read: boolean;
  created_at: string;
}

export interface NotificationListResponse {
  total: number;
  unread_count: number;
  notifications: NotificationItem[];
}

export interface UnreadCountResponse {
  unread_count: number;
}

export interface MarkAllReadResponse {
  updated: number;
  unread_count: number;
}

export type UserRole = "ADMIN" | "ANALYST";

export interface UserPublic {
  id: number;
  username: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  updated_at: string;
  last_login_at: string | null;
}

export interface BootstrapStatusResponse {
  bootstrap_required: boolean;
  api_bootstrap_enabled: boolean;
}

export interface BootstrapAdminPayload {
  bootstrap_token: string;
  username: string;
  password: string;
}

export interface LoginPayload {
  username: string;
  password: string;
}

export interface AuthSessionResponse {
  user: UserPublic;
  csrf_token: string;
  expires_at: string;
}

export interface LogoutResponse {
  status: string;
}

export interface CreateUserPayload {
  username: string;
  password: string;
  role: UserRole;
}

export interface UpdateUserPayload {
  role?: UserRole;
  is_active?: boolean;
  password?: string;
}

export interface UserListResponse {
  total: number;
  users: UserPublic[];
}

export interface FirewallHealthStatus {
  healthy: boolean;
  adapter_name: string;
  mode: string;
  real_enforcement_enabled: boolean;
  os_enforcement_status: string;
  active_enforced_count: number;
  sqlite_active_policy_blocks: number;
  message: string;
  checked_at: string;
}

export interface FirewallIPStatusResponse {
  ip: string;
  policy_blocked: boolean;
  is_protected: boolean;
  protected_reason: string | null;
  adapter_name: string;
  enforced: boolean;
  blocked_at: string | null;
  expires_at: string | null;
  reason: string | null;
  reference_id: string | null;
  dry_run: boolean;
  real_enforcement: boolean;
}

export interface FirewallMetricsSummary {
  total_approved_requests: number;
  successfully_simulated_blocks: number;
  failed_executions: number;
  expired_rules: number;
  rolled_back_rules: number;
  active_simulated_rules: number;
  sqlite_active_policy_blocks: number;
}

export interface FirewallActiveRuleItem {
  ip: string;
  reason: string;
  approval_id: number | null;
  duration_minutes: number | null;
  created_at: string;
  expires_at: string | null;
  reference_id: string | null;
  adapter_name: string;
  mode: string;
  dry_run: boolean;
  real_enforcement: boolean;
}

export interface FirewallExecutionHistoryItem {
  id: number;
  approval_id: number;
  source_ip: string;
  proposed_action: ProposedAction;
  origin: ApprovalOrigin;
  approval_status: ApprovalStatus;
  current_execution_status: ExecutionStatus;
  current_firewall_status: string;
  rollback_status: string | null;
  block_duration_minutes: number | null;
  event_type: string;
  execution_status: ExecutionStatus | null;
  adapter_name: string | null;
  actor: string;
  actor_user_id: number | null;
  error_detail: string | null;
  rollback_info: string | null;
  note: string | null;
  created_at: string;
}

export interface FirewallOverviewResponse {
  health: FirewallHealthStatus;
  metrics: FirewallMetricsSummary;
  active_rules: FirewallActiveRuleItem[];
  execution_history: FirewallExecutionHistoryItem[];
}

export interface FirewallDryRunTestPayload {
  ip: string;
  duration_minutes: number | null;
  reason: string;
}

export interface FirewallDryRunTestResponse {
  ip: string;
  allowed: boolean;
  is_protected: boolean;
  protected_reason: string | null;
  adapter_name: string;
  active_configured_adapter: string;
  mode: string;
  dry_run: boolean;
  real_enforcement: boolean;
  duration_minutes: number | null;
  expires_at: string | null;
  status: "DRY_RUN_OK" | "PROTECTED_REFUSED" | "FAILED";
  message: string;
  checked_at: string;
}

export interface FirewallSyncResponse {
  adapter_name: string;
  cleaned_ips: string[];
  cleaned_count: number;
}
