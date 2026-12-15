"""RF_4 feature schema definitions, missingness contracts, and leakage guards.

Preserves missing telemetry strictly as None/NaN and excludes raw ports,
port buckets, IP addresses, UIDs, scenario IDs, capture IDs, attack labels,
and capture-topology proxies (`local_orig`, `local_resp`).
"""

from ml.zeek.preprocessing import (
    BOOL_COLS as V1_BOOL_COLS,
    BOUNDED_NUMERIC_COLS as V1_BOUNDED_COLS,
    CATEGORICAL_COLS as V1_CATEGORICAL_COLS,
    NULLABLE_BOOL_COLS as V1_NULLABLE_BOOL_COLS,
    SKEWED_NUMERIC_COLS as V1_SKEWED_COLS,
    ZEEK_FORBIDDEN_IDENTIFIER_COLUMNS,
)

RF4_SCHEMA_VERSION = "zeek_rf4_offline_v1"
RF4_HISTORICAL_TIME_BASIS = "historical_capture_ts_non_causal"

# Explicitly excluded from RF_4 ML inputs to prevent memorization & topology shortcuts
RF4_EXCLUDED_V1_FLOW_COLS: frozenset[str] = frozenset(
    {
        "dst_port",
        "dst_port_bucket",
        "orig_port_bucket",
        "local_orig",
        "local_resp",
    }
)

# New flow-level behavioural features derived strictly from conn.log telemetry (None preserved)
RF4_NEW_FLOW_NULLABLE_BOOL_COLS: tuple[str, ...] = (
    "hist_has_fin",
    "hist_has_ack",
    "hist_bidi_data",
)
RF4_NEW_FLOW_SKEWED_NUMERIC_COLS: tuple[str, ...] = (
    "resp_bytes_per_pkt",
    "orig_pkt_rate",
)
RF4_NEW_FLOW_BOUNDED_NUMERIC_COLS: tuple[str, ...] = (
    "orig_payload_share",
    "resp_payload_share",
    "byte_asymmetry",
)

RF4_FLOW_CATEGORICAL_COLS: tuple[str, ...] = tuple(
    c for c in V1_CATEGORICAL_COLS if c not in RF4_EXCLUDED_V1_FLOW_COLS
)
RF4_FLOW_NULLABLE_BOOL_COLS: tuple[str, ...] = (
    tuple(c for c in V1_NULLABLE_BOOL_COLS if c not in RF4_EXCLUDED_V1_FLOW_COLS)
    + RF4_NEW_FLOW_NULLABLE_BOOL_COLS
)
RF4_FLOW_BOOL_COLS: tuple[str, ...] = tuple(
    c for c in V1_BOOL_COLS if c not in RF4_EXCLUDED_V1_FLOW_COLS
)
RF4_FLOW_SKEWED_NUMERIC_COLS: tuple[str, ...] = (
    tuple(c for c in V1_SKEWED_COLS if c not in RF4_EXCLUDED_V1_FLOW_COLS)
    + RF4_NEW_FLOW_SKEWED_NUMERIC_COLS
)
RF4_FLOW_BOUNDED_NUMERIC_COLS: tuple[str, ...] = (
    tuple(c for c in V1_BOUNDED_COLS if c not in RF4_EXCLUDED_V1_FLOW_COLS)
    + RF4_NEW_FLOW_BOUNDED_NUMERIC_COLS
)

RF4_FLOW_FEATURE_COLUMNS: tuple[str, ...] = (
    RF4_FLOW_CATEGORICAL_COLS
    + RF4_FLOW_NULLABLE_BOOL_COLS
    + RF4_FLOW_BOOL_COLS
    + RF4_FLOW_SKEWED_NUMERIC_COLS
    + RF4_FLOW_BOUNDED_NUMERIC_COLS
)

# Host-window behavioural features (60s sliding window per (capture_session_id, src_ip))
# Drops win_mean_duration_sec & raw unbounded byte/packet sums that caused RF_7 overfitting.
RF4_WIN_BOOL_COLS: tuple[str, ...] = (
    "win_is_partial",
    "win_dns_empty",
    "win_tls_empty",
    "flow_matches_win_dominant_proto",
)
RF4_WIN_SKEWED_NUMERIC_COLS: tuple[str, ...] = (
    "win_observed_span_sec",
    "win_flow_count",
    "win_flow_rate_per_sec",
    "win_unique_dst_ip_count",
    "win_unique_dst_port_count",
    "win_unique_dst_tuple_count",
    "win_s0_count",
    "win_rej_rst_count",
    "win_sf_count",
    "win_failed_conn_count",
    "win_tcp_count",
    "win_udp_count",
    "win_icmp_count",
    "win_other_proto_count",
    "win_dns_query_count",
    "win_dns_nxdomain_count",
    "win_dns_unanswered_count",
    "win_tls_handshake_count",
    "win_quic_flow_count",
    "win_ip_to_port_ratio",
    "win_same_state_count",
)
RF4_WIN_BOUNDED_NUMERIC_COLS: tuple[str, ...] = (
    "win_s0_rate",
    "win_rej_rst_rate",
    "win_sf_rate",
    "win_failed_conn_rate",
    "win_tcp_ratio",
    "win_udp_ratio",
    "win_icmp_ratio",
    "win_other_proto_ratio",
    "win_unknown_service_ratio",
    "win_payload_missing_ratio",
    "win_duration_missing_ratio",
    "win_dns_nxdomain_rate",
    "win_dns_unanswered_rate",
    "win_dns_mean_query_entropy",
    "win_tls_resumption_rate",
    "win_tls_unestablished_rate",
    "win_dst_ip_fanout_ratio",
    "win_dst_tuple_fanout_ratio",
    "win_max_same_dst_ip_share",
    "win_max_same_dst_tuple_share",
    "win_dns_per_flow_ratio",
    "win_same_proto_failed_rate",
)

RF4_WINDOW_FEATURE_COLUMNS: tuple[str, ...] = (
    RF4_WIN_BOOL_COLS + RF4_WIN_SKEWED_NUMERIC_COLS + RF4_WIN_BOUNDED_NUMERIC_COLS
)

RF4_FEATURE_COLUMNS: tuple[str, ...] = RF4_FLOW_FEATURE_COLUMNS + RF4_WINDOW_FEATURE_COLUMNS

RF4_METADATA_COLUMNS: tuple[str, ...] = (
    "scenario_id",
    "split",
    "device_or_family",
    "flow_uid",
    "binary_label",
    "detailed_label",
    "window_time_basis",
    "flow_slice_kind",
)

RF4_FORBIDDEN_COLUMNS: frozenset[str] = (
    ZEEK_FORBIDDEN_IDENTIFIER_COLUMNS
    | RF4_EXCLUDED_V1_FLOW_COLS
    | frozenset(
        {
            "orig_port",
            "id.orig_h",
            "id.resp_h",
            "id.orig_p",
            "id.resp_p",
            "window_time_basis",
            "flow_slice_kind",
            "missed_bytes",
            "win_mean_duration_sec",
            "win_orig_ip_bytes_sum",
            "win_resp_ip_bytes_sum",
            "win_orig_payload_bytes_sum",
            "win_resp_payload_bytes_sum",
            "win_orig_pkts_sum",
            "win_resp_pkts_sum",
        }
    )
)


def validate_rf4_schema_integrity() -> None:
    """Verify exact feature uniqueness and zero identifier, port, or label leakage."""
    all_cols = list(RF4_FEATURE_COLUMNS)
    unique_cols = set(all_cols)
    assert len(all_cols) == len(unique_cols), "Duplicate column in RF4_FEATURE_COLUMNS"
    assert not (unique_cols & RF4_FORBIDDEN_COLUMNS), (
        f"Forbidden column(s) leaked into RF4_FEATURE_COLUMNS: {sorted(unique_cols & RF4_FORBIDDEN_COLUMNS)}"
    )
    assert not (unique_cols & set(RF4_METADATA_COLUMNS)), "Metadata column overlapped ML features"


validate_rf4_schema_integrity()
