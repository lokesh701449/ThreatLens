"""Pydantic request and response models for the ThreatLens FastAPI backend."""

import ipaddress
from typing import Literal

from pydantic import BaseModel, Field, field_validator


def validate_ip_string(value: str) -> str:
    """Normalize and validate an IPv4 or IPv6 address string."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("IP address must not be empty.")
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: {value!r}") from exc


class FlowFeatures(BaseModel):
    """All 41 NSL-KDD features in exact contract order (all required)."""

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
