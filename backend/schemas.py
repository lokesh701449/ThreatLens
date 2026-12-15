"""Pydantic request and response models for the ThreatLens FastAPI backend."""

import ipaddress
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


def validate_ip_string(value: str) -> str:
    """Normalize and validate an IPv4 or IPv6 address string."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("IP address must not be empty.")
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError("Invalid IPv4 or IPv6 address format.") from exc


class FlowFeatures(BaseModel):
    """All 41 NSL-KDD features in exact contract order (all required, finite numbers)."""

    model_config = ConfigDict(allow_inf_nan=False)

    duration: float
    protocol_type: str
    service: str
    flag: str
    src_bytes: float
    dst_bytes: float
    land: float
    wrong_fragment: float
    urgent: float
    hot: float
    num_failed_logins: float
    logged_in: float
    num_compromised: float
    root_shell: float
    su_attempted: float
    num_root: float
    num_file_creations: float
    num_shells: float
    num_access_files: float
    num_outbound_cmds: float
    is_host_login: float
    is_guest_login: float
    count: float
    srv_count: float
    serror_rate: float
    srv_serror_rate: float
    rerror_rate: float
    srv_rerror_rate: float
    same_srv_rate: float
    diff_srv_rate: float
    srv_diff_host_rate: float
    dst_host_count: float
    dst_host_srv_count: float
    dst_host_same_srv_rate: float
    dst_host_diff_srv_rate: float
    dst_host_same_src_port_rate: float
    dst_host_srv_diff_host_rate: float
    dst_host_serror_rate: float
    dst_host_srv_serror_rate: float
    dst_host_rerror_rate: float
    dst_host_srv_rerror_rate: float


class PredictRequest(BaseModel):
    """Input payload for POST /predict."""

    src_ip: str = Field(..., min_length=1)
    dst_ip: str = Field(..., min_length=1)
    features: FlowFeatures

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def _validate_ips(cls, value: str) -> str:
        return validate_ip_string(value)


class PredictResponse(BaseModel):
    """Output payload for POST /predict (preserves legacy + hybrid detection fields)."""

    flow_id: int
    timestamp: str
    label: str | None
    predicted_class: str | None = None
    is_attack: bool
    confidence: float | None
    anomaly_score: float | None = None
    is_anomalous: bool = False
    detection_status: str = "Normal"
    severity: str | None = None
    detection_source: str = "none"
    detection_reason: str = ""
    action: str
    latency_ms: float
    approval_request_id: int | None = None
    approval_status: str | None = None


class HealthResponse(BaseModel):
    """Output payload for GET /health."""

    status: str
    model_loaded: bool


class BlockRequest(BaseModel):
    """Input payload for POST /blocklist."""

    ip: str = Field(..., min_length=1)
    reason: str = "Manual block"
    minutes: int | None = Field(default=15, gt=0)

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return validate_ip_string(value)


class TrafficPolicyRequest(BaseModel):
    """Input payload for creating or updating a manual Traffic Controls policy."""

    ip: str = Field(..., min_length=1)
    policy_type: Literal["block", "allowlist", "monitor"]
    reason: str = Field(default="Manual administrator policy", min_length=1)
    minutes: int | None = Field(default=15, gt=0)
    force: bool = False

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return validate_ip_string(value)

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Reason must not be empty.")
        return cleaned


class MinuteBucket(BaseModel):
    """Per-minute traffic counts for GET /stats."""

    minute: str
    normal: int
    attack: int


class TopSourceIP(BaseModel):
    """Attack count per source IP for GET /stats."""

    ip: str
    count: int


class StatsResponse(BaseModel):
    """Dashboard summary returned by GET /stats."""

    total_flows: int
    total_attacks: int
    dropped_by_blocklist: int
    active_blocks: int
    attacks_by_type: dict[str, int]
    flows_per_minute: list[MinuteBucket]
    top_source_ips: list[TopSourceIP]
    avg_latency_ms: float


class HybridStatusResponse(BaseModel):
    """Hybrid model readiness and real anomaly breakdown from SQLite."""

    rf_model_loaded: bool
    ae_model_loaded: bool
    ae_threshold: float | None
    ae_threshold_key: str | None
    ae_anomalies_detected: int
    unconfirmed_anomalies: int
    rf_only_attacks: int
    hybrid_both_detected: int
    recent_flows_with_ae: int


class TrafficControlSummary(BaseModel):
    blocked_count: int
    manual_blocked_count: int
    auto_blocked_count: int
    allowlisted_count: int
    monitored_count: int
    conflict_count: int


class TrafficPolicyItem(BaseModel):
    id: int
    ip: str
    policy_type: Literal["block", "allowlist", "monitor"]
    reason: str
    created_at: str
    expires_at: str | None
    is_permanent: bool
    source: str
    active: int
    has_conflict: bool
    conflict_detail: str | None = None


class MonitoredIPStat(BaseModel):
    ip: str
    reason: str
    created_at: str
    expires_at: str | None
    is_permanent: bool
    total_flows: int
    normal_flows: int
    attack_flows: int
    anomalous_flows: int
    last_seen: str | None


class ObservedIPSummary(BaseModel):
    ip: str
    total_flows: int
    normal_flows: int
    attack_flows: int
    anomalous_flows: int
    last_seen: str | None
    active_policies: list[str]


class PolicyAuditItem(BaseModel):
    id: int
    ip: str
    action_type: str
    reason: str | None
    created_at: str
    expires_at: str | None
    active: int
    source: str


class TrafficControlsResponse(BaseModel):
    """Unified Traffic Controls dashboard state returned by GET /traffic-controls."""

    summary: TrafficControlSummary
    active_policies: list[TrafficPolicyItem]
    monitored_stats: list[MonitoredIPStat]
    observed_ips: list[ObservedIPSummary]
    audit_history: list[PolicyAuditItem]


ProposedAction = Literal["BLOCK", "INVESTIGATE"]
ApprovalStatus = Literal["PENDING", "APPROVED", "REJECTED", "EXPIRED"]
ApprovalOrigin = Literal["ML", "ADMIN", "AUTO"]
ExecutionStatus = Literal["NOT_EXECUTED", "EXECUTED", "FAILED", "SKIPPED"]


class CreateApprovalRequest(BaseModel):
    """Input payload for POST /approvals."""

    model_config = ConfigDict(extra="forbid")

    alert_id: int = Field(..., gt=0)
    source_ip: str | None = None
    proposed_action: ProposedAction
    expires_in_minutes: int | None = Field(default=None, gt=0, le=525600)
    block_duration_minutes: int | None = Field(default=None, gt=0, le=525600)
    note: str | None = Field(default=None, max_length=500)

    @field_validator("source_ip")
    @classmethod
    def _validate_source_ip(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_ip_string(value)

    @field_validator("note")
    @classmethod
    def _clean_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


APPROVED_BLOCK_DURATIONS = (5, 15, 30, 60, 360, 1440)


class ApprovalReviewRequest(BaseModel):
    """Input payload for POST /approvals/{id}/approve and /reject (reviewer identity is server-assigned)."""

    model_config = ConfigDict(extra="forbid")

    reviewer_note: str | None = Field(default=None, max_length=500)
    block_duration_minutes: int | None = Field(default=None)
    permanent: bool = False

    @field_validator("reviewer_note")
    @classmethod
    def _clean_reviewer_note(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None

    @field_validator("block_duration_minutes")
    @classmethod
    def _validate_duration(cls, value: int | None) -> int | None:
        if value is None:
            return None
        if value not in APPROVED_BLOCK_DURATIONS:
            raise ValueError(
                "block_duration_minutes must be one of 5, 15, 30, 60, 360, or 1440."
            )
        return value

    @model_validator(mode="after")
    def _validate_permanent_combination(self) -> "ApprovalReviewRequest":
        if self.permanent and self.block_duration_minutes is not None:
            raise ValueError(
                "Cannot combine permanent=True with block_duration_minutes."
            )
        return self


class ApprovalAuditItem(BaseModel):
    """Immutable audit record for an approval request creation, decision, or execution."""

    id: int
    approval_id: int
    event_type: str
    previous_status: ApprovalStatus | None
    new_status: ApprovalStatus
    actor: str
    actor_user_id: int | None = None
    actor_username: str | None = None
    execution_status: ExecutionStatus | None = None
    adapter_name: str | None = None
    error_detail: str | None = None
    rollback_info: str | None = None
    note: str | None = None
    created_at: str


class ApprovalRequestItem(BaseModel):
    """Persisted HITL approval, execution, override, or backfilled block record."""

    id: int
    alert_id: int | None = None
    flow_id: int | None = None
    source_ip: str
    proposed_action: ProposedAction
    status: ApprovalStatus
    origin: ApprovalOrigin = "ADMIN"
    is_manual_override: bool = False
    backfilled: bool = False
    attack_classification: str | None = None
    confidence: float | None = None
    anomaly_score: float | None = None
    detection_source: str | None = None
    severity: str | None = None
    reason: str | None = None
    block_duration_minutes: int | None = None
    is_permanent_block: bool = False
    block_expires_at: str | None = None
    execution_status: ExecutionStatus = "NOT_EXECUTED"
    executed_at: str | None = None
    execution_error: str | None = None
    executed_block_id: int | None = None
    firewall_adapter: str | None = None
    firewall_status: str = "NOT_ENFORCED"
    firewall_real_enforcement: bool = False
    firewall_error: str | None = None
    firewall_executed_at: str | None = None
    rollback_status: str | None = None
    rollback_at: str | None = None
    rollback_reason: str | None = None
    requested_at: str
    requested_by_user_id: int | None = None
    requested_by: str | None = None
    reviewed_at: str | None = None
    reviewed_by_user_id: int | None = None
    reviewed_by: str | None = None
    reviewer_note: str | None = None
    expires_at: str | None = None


class ApprovalDetailResponse(ApprovalRequestItem):
    """Approval request details including full chronological audit history."""

    already_exists: bool = False
    audit_history: list[ApprovalAuditItem]


class ApprovalListResponse(BaseModel):
    """Response payload for GET /approvals."""

    total: int
    pending_count: int
    approved_count: int
    rejected_count: int
    expired_count: int
    approvals: list[ApprovalRequestItem]


NotificationType = Literal[
    "APPROVAL_CREATED",
    "APPROVAL_APPROVED",
    "APPROVAL_REJECTED",
    "APPROVAL_EXPIRED",
]


class NotificationItem(BaseModel):
    """Persistent in-app notification record."""

    id: int
    notification_type: str
    title: str
    message: str
    related_approval_id: int | None = None
    approval_exists: bool = False
    is_read: bool
    created_at: str


class NotificationListResponse(BaseModel):
    """Response payload for GET /notifications."""

    total: int
    unread_count: int
    notifications: list[NotificationItem]


class UnreadCountResponse(BaseModel):
    """Response payload for GET /notifications/unread-count."""

    unread_count: int


class MarkAllReadResponse(BaseModel):
    """Response payload for POST /notifications/read-all."""

    updated: int
    unread_count: int


UserRole = Literal["ADMIN", "ANALYST"]


class UserPublic(BaseModel):
    """Sanitized public user view (password hashes are never exposed)."""

    id: int
    username: str
    role: UserRole
    is_active: bool
    created_at: str
    updated_at: str
    last_login_at: str | None = None


class BootstrapStatusResponse(BaseModel):
    """Public non-sensitive indicator of whether first-admin setup is required."""

    bootstrap_required: bool
    api_bootstrap_enabled: bool


class BootstrapAdminRequest(BaseModel):
    """Controlled first-admin bootstrap request protected by THREATLENS_BOOTSTRAP_TOKEN."""

    model_config = ConfigDict(extra="forbid")

    bootstrap_token: str = Field(..., min_length=1, max_length=256)
    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=12, max_length=128)


class LoginRequest(BaseModel):
    """Credentials payload for POST /auth/login."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class AuthSessionResponse(BaseModel):
    """Authenticated user profile + synchronizer CSRF token (no raw session token)."""

    user: UserPublic
    csrf_token: str
    expires_at: str


class LogoutResponse(BaseModel):
    """Response payload for POST /auth/logout."""

    status: str


class CreateUserRequest(BaseModel):
    """Admin-only user account creation payload."""

    model_config = ConfigDict(extra="forbid")

    username: str = Field(..., min_length=3, max_length=32)
    password: str = Field(..., min_length=12, max_length=128)
    role: UserRole = "ANALYST"


class UpdateUserRequest(BaseModel):
    """Admin-only user role/status/password update payload."""

    model_config = ConfigDict(extra="forbid")

    role: UserRole | None = None
    is_active: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=128)


class UserListResponse(BaseModel):
    """Response payload for GET /auth/users."""

    total: int
    users: list[UserPublic]


class FirewallRollbackRequest(BaseModel):
    """Optional rationale payload for POST /approvals/{id}/rollback."""

    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)

    @field_validator("reason")
    @classmethod
    def _clean_reason(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None


class FirewallHealthResponse(BaseModel):
    """Firewall adapter readiness contrasted with SQLite application policy block count."""

    healthy: bool
    adapter_name: str
    mode: str
    real_enforcement_enabled: bool
    os_enforcement_status: str = "DISABLED"
    active_enforced_count: int
    sqlite_active_policy_blocks: int
    message: str
    checked_at: str


class FirewallIPStatusResponse(BaseModel):
    """Combined SQLite policy state, protected-IP check, and firewall adapter enforcement status."""

    ip: str
    policy_blocked: bool
    is_protected: bool = False
    protected_reason: str | None = None
    adapter_name: str
    enforced: bool
    blocked_at: str | None = None
    expires_at: str | None = None
    reason: str | None = None
    reference_id: str | None = None
    dry_run: bool = True
    real_enforcement: bool = False


class FirewallSyncResponse(BaseModel):
    """Result payload for POST /firewall/sync-expired."""

    adapter_name: str
    cleaned_ips: list[str]
    cleaned_count: int


class FirewallMetricsSummary(BaseModel):
    """Aggregate execution and rule counts across approval enforcement lifecycle."""

    total_approved_requests: int
    successfully_simulated_blocks: int
    failed_executions: int
    expired_rules: int
    rolled_back_rules: int
    active_simulated_rules: int
    sqlite_active_policy_blocks: int


class FirewallActiveRuleItem(BaseModel):
    """Currently active rule tracked in the controlled simulation firewall adapter."""

    ip: str
    reason: str
    approval_id: int | None = None
    duration_minutes: int | None = None
    created_at: str
    expires_at: str | None = None
    reference_id: str | None = None
    adapter_name: str
    mode: str
    dry_run: bool
    real_enforcement: bool


class FirewallExecutionHistoryItem(BaseModel):
    """Chronological enforcement execution, rollback, or expiry audit item."""

    id: int
    approval_id: int
    source_ip: str
    proposed_action: ProposedAction
    origin: ApprovalOrigin
    approval_status: ApprovalStatus
    current_execution_status: ExecutionStatus
    current_firewall_status: str = "NOT_ENFORCED"
    rollback_status: str | None = None
    block_duration_minutes: int | None = None
    event_type: str
    execution_status: ExecutionStatus | None = None
    adapter_name: str | None = None
    actor: str
    actor_user_id: int | None = None
    error_detail: str | None = None
    rollback_info: str | None = None
    note: str | None = None
    created_at: str


class FirewallOverviewResponse(BaseModel):
    """Complete monitoring state returned by GET /firewall/overview."""

    health: FirewallHealthResponse
    metrics: FirewallMetricsSummary
    active_rules: list[FirewallActiveRuleItem]
    execution_history: list[FirewallExecutionHistoryItem]


class FirewallDryRunTestRequest(BaseModel):
    """Admin-only non-destructive firewall adapter dry-run check input."""

    model_config = ConfigDict(extra="forbid")

    ip: str = Field(..., min_length=1)
    duration_minutes: int | None = Field(default=15, gt=0, le=525600)
    reason: str = Field(
        default="Admin manual firewall dry-run test", min_length=1, max_length=500
    )

    @field_validator("ip")
    @classmethod
    def _validate_ip(cls, value: str) -> str:
        return validate_ip_string(value)

    @field_validator("reason")
    @classmethod
    def _clean_reason(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Reason must not be empty.")
        return cleaned


class FirewallDryRunTestResponse(BaseModel):
    """Result of an admin-only dry-run firewall validation (never alters OS firewall or SQLite)."""

    ip: str
    allowed: bool
    is_protected: bool
    protected_reason: str | None = None
    adapter_name: str
    active_configured_adapter: str
    mode: str
    dry_run: bool
    real_enforcement: bool
    duration_minutes: int | None = None
    expires_at: str | None = None
    status: Literal["DRY_RUN_OK", "PROTECTED_REFUSED", "FAILED"]
    message: str
    checked_at: str
