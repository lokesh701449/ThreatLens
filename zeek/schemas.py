"""Pydantic contracts for parsed Zeek JSON logs, collector checkpoints, and zeek_v1 normalized flows."""

from datetime import datetime
from typing import Literal, Union

from pydantic import BaseModel, ConfigDict, Field

ZeekLogType = Literal["conn", "dns", "ssl", "quic", "x509"]
IngestionMode = Literal["collector_ingest", "historical_unrecorded"]
EmissionTimeQuality = Literal["collector_ingest", "estimated", "unknown"]
CloseEstimateStatus = Literal["observed_end", "unknown_null_duration"]

ZEEK_LOG_FILENAMES: dict[ZeekLogType, str] = {
    "conn": "conn.log",
    "dns": "dns.log",
    "ssl": "ssl.log",
    "quic": "quic.log",
    "x509": "x509.log",
}


class IngestionStamp(BaseModel):
    """Availability timing and source provenance recorded when reading a log record."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    t_ingest_utc: datetime | None = None
    ingestion_mode: IngestionMode
    source_file: str | None = None
    byte_offset: int | None = None
    ingest_lag_sec: float | None = None
    clock_skew_detected: bool = False


class ZeekBaseRecord(BaseModel):
    """Common metadata shared by all parsed Zeek log entries."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    log_type: ZeekLogType
    ts_utc: datetime
    dedup_key: str
    stamp: IngestionStamp
    ingest_seq: int = 0


class ParsedConnRecord(ZeekBaseRecord):
    """Parsed conn.log row preserving missing telemetry as None."""

    log_type: Literal["conn"] = "conn"
    uid: str
    src_ip: str
    orig_port: int | None = None
    dst_ip: str
    resp_port: int | None = None
    proto: str | None = None
    ip_proto: int | None = None
    service: str | None = None
    conn_state: str | None = None
    history: str | None = None
    local_orig: bool | None = None
    local_resp: bool | None = None
    duration: float | None = None
    orig_bytes: int | None = None
    resp_bytes: int | None = None
    orig_ip_bytes: int | None = None
    resp_ip_bytes: int | None = None
    orig_pkts: int | None = None
    resp_pkts: int | None = None
    missed_bytes: int | None = None


class ParsedDnsRecord(ZeekBaseRecord):
    """Parsed dns.log row preserving unanswered queries and omitted timing fields as None."""

    log_type: Literal["dns"] = "dns"
    uid: str
    src_ip: str | None = None
    resp_ip: str | None = None
    trans_id: int | None = None
    query: str | None = None
    qtype_name: str | None = None
    rcode_name: str | None = None
    answers: list[str] | None = None
    ttls: list[float] | None = None
    rtt: float | None = None
    rejected: bool | None = None


class ParsedSslRecord(ZeekBaseRecord):
    """Parsed ssl.log row preserving encrypted/omitted certificate telemetry as None."""

    log_type: Literal["ssl"] = "ssl"
    uid: str
    src_ip: str | None = None
    resp_ip: str | None = None
    version: str | None = None
    established: bool | None = None
    resumed: bool | None = None
    server_name: str | None = None
    cert_chain_fps: list[str] | None = None
    sni_matches_cert: bool | None = None


class ParsedQuicRecord(ZeekBaseRecord):
    """Parsed quic.log row."""

    log_type: Literal["quic"] = "quic"
    uid: str
    src_ip: str | None = None
    resp_ip: str | None = None
    version: str | None = None
    client_protocol: str | None = None
    server_name: str | None = None


class ParsedX509Record(ZeekBaseRecord):
    """Parsed x509.log row keyed by SHA-256 certificate fingerprint."""

    log_type: Literal["x509"] = "x509"
    fingerprint: str
    not_valid_before: float | None = None
    not_valid_after: float | None = None
    san_dns: list[str] | None = None
    key_length: int | None = None
    key_type: str | None = None


ParsedZeekRecord = Union[
    ParsedConnRecord,
    ParsedDnsRecord,
    ParsedSslRecord,
    ParsedQuicRecord,
    ParsedX509Record,
]


class ZeekEventMetadata(BaseModel):
    """Non-ML timing, correlation, and endpoint identifiers for a normalized zeek_v1 flow."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    flow_uid: str
    ts_utc: datetime
    t_close_est_utc: datetime | None = None
    t_close_est_status: CloseEstimateStatus
    t_ingest_utc: datetime | None = None
    emission_time_quality: EmissionTimeQuality
    t_predict_utc: datetime | None = None
    src_ip: str
    dst_ip: str
    capture_session_id: str
    ingest_lag_sec: float | None = None
    clock_skew_detected: bool = False


class ZeekFlowFeatures(BaseModel):
    """All 64 flow-level zeek_v1 features (Sections 3.2-3.4 of zeek_feature_schema_design.md)."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    # Core conn.log (28)
    proto: str
    ip_proto: int
    dst_port: int
    dst_port_bucket: str
    orig_port_bucket: str
    service: str
    service_identified: bool
    conn_state: str
    has_history: bool
    history_len: int | None = None
    hist_has_syn: bool | None = None
    hist_has_rst: bool | None = None
    hist_has_data: bool | None = None
    local_orig: bool | None = None
    local_resp: bool | None = None
    duration_sec: float | None = None
    duration_missing: bool
    orig_payload_bytes: int | None = None
    resp_payload_bytes: int | None = None
    conn_payload_telemetry_missing: bool
    orig_ip_bytes: int | None = None
    resp_ip_bytes: int | None = None
    orig_pkts: int | None = None
    resp_pkts: int | None = None
    orig_bytes_per_pkt: float | None = None
    resp_to_orig_pkt_ratio: float | None = None
    resp_to_orig_ip_byte_ratio: float | None = None
    missed_bytes: int | None = None

    # Deterministic per-UID dns.log (19)
    has_dns_enrichment: bool
    dns_uid_query_count: int
    dns_uid_primary_qtype: str
    dns_uid_distinct_qtypes: int
    dns_uid_unanswered_count: int | None = None
    dns_uid_unanswered_rate: float | None = None
    dns_uid_nxdomain_count: int | None = None
    dns_uid_nxdomain_rate: float | None = None
    dns_uid_noerror_count: int | None = None
    dns_uid_answered_query_count: int | None = None
    dns_uid_mean_answer_count: float | None = None
    dns_uid_max_answer_count: int | None = None
    dns_uid_min_ttl: float | None = None
    dns_uid_ttl_missing: bool
    dns_uid_mean_rtt_sec: float | None = None
    dns_uid_rtt_missing: bool
    dns_uid_mean_query_len: float | None = None
    dns_uid_mean_query_entropy: float | None = None
    dns_uid_max_query_entropy: float | None = None

    # Causal ssl.log, quic.log, and x509.log (17)
    has_ssl_enrichment: bool
    tls_version: str
    tls_established: bool | None = None
    tls_resumed: bool | None = None
    tls_has_sni: bool | None = None
    tls_cert_visible: bool
    tls_sni_matches_cert: bool | None = None
    tls_sni_check_missing: bool
    has_quic_enrichment: bool
    quic_version: str
    quic_alpn: str
    x509_enriched: bool
    x509_valid_days: float | None = None
    x509_san_count: int | None = None
    x509_key_length: int | None = None
    x509_key_type: str
    x509_is_expired: bool | None = None


class EnrichmentAudit(BaseModel):
    """Diagnostics separating structural joins from causal availability checks."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    causal_availability_verified: bool
    causal_cutoff_utc: datetime | None = None
    dns_records_matched: int = 0
    dns_records_excluded_late: int = 0
    ssl_records_matched: int = 0
    ssl_records_excluded_late: int = 0
    quic_records_matched: int = 0
    quic_records_excluded_late: int = 0
    x509_fingerprint_matched: bool = False
    x509_causal_eligible: bool | None = None
    x509_excluded_late: bool = False


class NormalizedZeekFlow(BaseModel):
    """Normalized zeek_v1 flow record ready for downstream storage or windowing."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    schema_version: Literal["zeek_v1"] = "zeek_v1"
    telemetry_origin: str = "zeek_live"
    event_metadata: ZeekEventMetadata
    flow_features: ZeekFlowFeatures
    enrichment_audit: EnrichmentAudit


class FileCheckpointState(BaseModel):
    """Durable file tailing position and rotation verification metadata."""

    model_config = ConfigDict(allow_inf_nan=False)

    inode: int
    committed_offset: int = 0
    last_line_sha256: str | None = None
    last_line_length: int = 0


class CollectorDiagnostics(BaseModel):
    """Observable counters for collector tailing, duplicates, skew, and evictions."""

    model_config = ConfigDict(allow_inf_nan=False)

    records_parsed: int = 0
    duplicates_suppressed: int = 0
    dedup_cache_evictions: int = 0
    clock_skew_records: int = 0
    rotations_or_truncations: int = 0
    malformed_lines_skipped: int = 0


class NormalizerDiagnostics(BaseModel):
    """Observable retention, deduplication, and eviction diagnostics for ZeekNormalizer."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    flows_emitted: int = 0
    duplicate_flows_skipped: int = 0
    duplicate_enrichments_skipped: int = 0
    dns_uid_evictions: int = 0
    dns_active_uid_evictions: int = 0
    dns_record_evictions: int = 0
    ssl_uid_evictions: int = 0
    ssl_active_uid_evictions: int = 0
    ssl_record_evictions: int = 0
    quic_uid_evictions: int = 0
    quic_active_uid_evictions: int = 0
    quic_record_evictions: int = 0
    x509_evictions: int = 0
    x509_record_evictions: int = 0
    seen_enrichment_key_evictions: int = 0
    emitted_uid_evictions: int = 0
    emitted_flow_evictions: int = 0
    emitted_leaf_assoc_evictions: int = 0
    late_enrichment_events_recorded: int = 0
    late_enrichment_log_evictions: int = 0
    warnings: tuple[str, ...] = ()


class CollectorCheckpoint(BaseModel):
    """Atomic JSON checkpoint persisted only after downstream batch acceptance."""

    model_config = ConfigDict(allow_inf_nan=False)

    version: int = 1
    generation: int = 0
    files: dict[ZeekLogType, FileCheckpointState] = Field(default_factory=dict)
    recent_dedup_keys: dict[ZeekLogType, list[str]] = Field(default_factory=dict)
    next_ingest_seq: int = 0
    diagnostics: CollectorDiagnostics = Field(default_factory=CollectorDiagnostics)


class ZeekPollBatch(BaseModel):
    """Incremental poll output pairing parsed records with a staged checkpoint.

    NOTE: Phase C Step 1 retains records in memory only and does not provide
    durable downstream storage. Callers must call commit_checkpoint(batch)
    only after the batch has been durably accepted by downstream storage.
    """

    model_config = ConfigDict(allow_inf_nan=False)

    records: list[ParsedZeekRecord]
    diagnostics: CollectorDiagnostics
    pending_checkpoint: CollectorCheckpoint
    durable_storage_confirmed: bool = False


class ZeekHostWindowMetadata(BaseModel):
    """Causal window boundaries and scope metadata for zeek_v1_host_window."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    capture_session_id: str
    src_ip: str
    window_start_utc: datetime
    window_end_t_predict_utc: datetime
    enrichment_cutoff_t_ingest_utc: datetime | None = None
    window_seconds: int
    trigger_flow_uid: str | None = None
    is_finalized: bool = False


class ZeekHostWindowFeatures(BaseModel):
    """Source-IP 60-second window features following zeek_v1_host_window semantics."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    win_observed_span_sec: float
    win_is_partial: bool
    win_flow_count: int
    win_flow_rate_per_sec: float
    win_unique_dst_ip_count: int
    win_unique_dst_port_count: int
    win_unique_dst_tuple_count: int
    win_s0_count: int
    win_s0_rate: float | None = None
    win_rej_rst_count: int
    win_rej_rst_rate: float | None = None
    win_sf_count: int
    win_sf_rate: float | None = None
    win_failed_conn_count: int
    win_failed_conn_rate: float | None = None
    win_tcp_count: int
    win_tcp_ratio: float | None = None
    win_udp_count: int
    win_udp_ratio: float | None = None
    win_icmp_count: int
    win_icmp_ratio: float | None = None
    win_other_proto_count: int
    win_other_proto_ratio: float | None = None
    win_unknown_service_ratio: float | None = None
    win_payload_missing_ratio: float | None = None
    win_mean_duration_sec: float | None = None
    win_duration_missing_ratio: float | None = None
    win_orig_ip_bytes_sum: int | None = None
    win_resp_ip_bytes_sum: int | None = None
    win_orig_payload_bytes_sum: int | None = None
    win_resp_payload_bytes_sum: int | None = None
    win_orig_pkts_sum: int | None = None
    win_resp_pkts_sum: int | None = None
    win_dns_query_count: int
    win_dns_empty: bool
    win_dns_nxdomain_count: int | None = None
    win_dns_nxdomain_rate: float | None = None
    win_dns_unanswered_count: int | None = None
    win_dns_unanswered_rate: float | None = None
    win_dns_mean_query_entropy: float | None = None
    win_tls_handshake_count: int
    win_tls_empty: bool
    win_tls_resumption_rate: float | None = None
    win_tls_unestablished_rate: float | None = None
    win_quic_flow_count: int


class HostWindowDiagnostics(BaseModel):
    """Observable retention, pruning, and eviction counters for host-window aggregation."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    records_ingested: int = 0
    duplicate_records_skipped: int = 0
    records_missing_src_ip: int = 0
    seen_key_evictions: int = 0
    host_evictions: int = 0
    active_host_evictions: int = 0
    host_record_evictions: int = 0
    active_record_evictions: int = 0
    windows_evaluated: int = 0
    windows_finalized: int = 0
    finalized_window_evictions: int = 0
    late_arrivals_for_finalized_windows: int = 0
    records_pruned_expired: int = 0
    warnings: tuple[str, ...] = ()


class NormalizedZeekHostWindow(BaseModel):
    """Normalized zeek_v1 source-IP window aggregate."""

    model_config = ConfigDict(allow_inf_nan=False, frozen=True)

    schema_version: Literal["zeek_v1"] = "zeek_v1"
    window_metadata: ZeekHostWindowMetadata
    host_window_features: ZeekHostWindowFeatures
