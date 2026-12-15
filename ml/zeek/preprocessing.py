"""Train-only preprocessing pipelines for Zeek zeek_v1 flow features.

Preserves missing telemetry explicitly via ternary boolean categories and
train-fitted missingness indicators without silent zero filling or target/ID leakage.
"""

import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.impute import SimpleImputer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler

from zeek.schemas import NormalizedZeekFlow, ZeekFlowFeatures

ZEEK_ML_SCHEMA_VERSION = "zeek_v1"

CATEGORICAL_COLS: tuple[str, ...] = (
    "proto",
    "dst_port_bucket",
    "orig_port_bucket",
    "service",
    "conn_state",
    "dns_uid_primary_qtype",
    "tls_version",
    "quic_version",
    "quic_alpn",
    "x509_key_type",
)

NULLABLE_BOOL_COLS: tuple[str, ...] = (
    "hist_has_syn",
    "hist_has_rst",
    "hist_has_data",
    "local_orig",
    "local_resp",
    "tls_established",
    "tls_resumed",
    "tls_has_sni",
    "tls_sni_matches_cert",
    "x509_is_expired",
)

BOOL_COLS: tuple[str, ...] = (
    "service_identified",
    "has_history",
    "duration_missing",
    "conn_payload_telemetry_missing",
    "has_dns_enrichment",
    "dns_uid_ttl_missing",
    "dns_uid_rtt_missing",
    "has_ssl_enrichment",
    "tls_cert_visible",
    "tls_sni_check_missing",
    "has_quic_enrichment",
    "x509_enriched",
)

SKEWED_NUMERIC_COLS: tuple[str, ...] = (
    "duration_sec",
    "orig_payload_bytes",
    "resp_payload_bytes",
    "orig_ip_bytes",
    "resp_ip_bytes",
    "orig_pkts",
    "resp_pkts",
    "orig_bytes_per_pkt",
    "resp_to_orig_pkt_ratio",
    "resp_to_orig_ip_byte_ratio",
    "dns_uid_query_count",
    "dns_uid_min_ttl",
    "dns_uid_mean_rtt_sec",
    "x509_valid_days",
    "x509_san_count",
)

BOUNDED_NUMERIC_COLS: tuple[str, ...] = (
    "ip_proto",
    "dst_port",
    "history_len",
    "dns_uid_distinct_qtypes",
    "dns_uid_unanswered_count",
    "dns_uid_unanswered_rate",
    "dns_uid_nxdomain_count",
    "dns_uid_nxdomain_rate",
    "dns_uid_noerror_count",
    "dns_uid_answered_query_count",
    "dns_uid_mean_answer_count",
    "dns_uid_max_answer_count",
    "dns_uid_mean_query_len",
    "dns_uid_mean_query_entropy",
    "dns_uid_max_query_entropy",
    "x509_key_length",
)

ZEEK_DIAGNOSTIC_EXCLUDED: tuple[str, ...] = ("missed_bytes",)

ZEEK_FLOW_FEATURE_COLUMNS: tuple[str, ...] = (
    CATEGORICAL_COLS
    + NULLABLE_BOOL_COLS
    + BOOL_COLS
    + SKEWED_NUMERIC_COLS
    + BOUNDED_NUMERIC_COLS
)

ZEEK_FORBIDDEN_IDENTIFIER_COLUMNS: frozenset[str] = frozenset(
    {
        "flow_uid",
        "uid",
        "ts_utc",
        "t_close_est_utc",
        "t_ingest_utc",
        "t_predict_utc",
        "src_ip",
        "dst_ip",
        "capture_session_id",
        "scenario_id",
        "split",
        "binary_label",
        "detailed_label",
        "device_or_family",
    }
)


def _nullable_bool_to_ternary_str(X: np.ndarray | pd.DataFrame) -> np.ndarray:
    arr = np.asarray(X, dtype=object)
    out = np.empty(arr.shape, dtype=object)
    it = np.nditer(arr, flags=["multi_index", "refs_ok"])
    for item in it:
        val = item.item()
        if val is None or pd.isna(val):
            out[it.multi_index] = "missing"
        elif bool(val):
            out[it.multi_index] = "true"
        else:
            out[it.multi_index] = "false"
    return out


def _bool_to_float(X: np.ndarray | pd.DataFrame) -> np.ndarray:
    arr = np.asarray(X, dtype=object)
    out = np.zeros(arr.shape, dtype=np.float64)
    it = np.nditer(arr, flags=["multi_index", "refs_ok"])
    for item in it:
        val = item.item()
        out[it.multi_index] = 1.0 if (val is not None and not pd.isna(val) and bool(val)) else 0.0
    return out


def _to_float_array(X: np.ndarray | pd.DataFrame) -> np.ndarray:
    arr = np.asarray(X, dtype=object)
    out = np.full(arr.shape, np.nan, dtype=np.float64)
    it = np.nditer(arr, flags=["multi_index", "refs_ok"])
    for item in it:
        val = item.item()
        if val is not None and not pd.isna(val):
            f = float(val)
            if np.isfinite(f):
                out[it.multi_index] = f
    return out


def _safe_log1p_preserve_nan(X: np.ndarray) -> np.ndarray:
    arr = _to_float_array(X)
    mask = ~np.isnan(arr)
    out = np.full(arr.shape, np.nan, dtype=np.float64)
    out[mask] = np.log1p(np.maximum(arr[mask], 0.0))
    return out


def validate_feature_schema_integrity() -> None:
    """Verify exact 63/64 feature accounting and zero identifier/label leakage."""
    all_schema = set(ZeekFlowFeatures.model_fields.keys())
    selected = set(ZEEK_FLOW_FEATURE_COLUMNS)
    excluded = set(ZEEK_DIAGNOSTIC_EXCLUDED)
    assert len(ZEEK_FLOW_FEATURE_COLUMNS) == len(selected), "Duplicate columns in ZEEK_FLOW_FEATURE_COLUMNS"
    assert selected | excluded == all_schema, "Feature list does not match ZeekFlowFeatures"
    assert not (selected & excluded), "Diagnostic column included in ML features"
    assert not (selected & ZEEK_FORBIDDEN_IDENTIFIER_COLUMNS), "Forbidden identifier/label column in ML features"


validate_feature_schema_integrity()


def flows_to_feature_dataframe(flows: list[NormalizedZeekFlow]) -> pd.DataFrame:
    """Extract ordered Zeek ML feature DataFrame from NormalizedZeekFlow records."""
    rows = [
        {col: getattr(flow.flow_features, col) for col in ZEEK_FLOW_FEATURE_COLUMNS}
        for flow in flows
    ]
    return pd.DataFrame(rows, columns=list(ZEEK_FLOW_FEATURE_COLUMNS))


def build_zeek_preprocessor(*, scale_numerics: bool = True) -> ColumnTransformer:
    """Construct a train-only scikit-learn preprocessor for Zeek zeek_v1 flow features."""
    cat_pipe = Pipeline(
        steps=[
            ("impute", SimpleImputer(strategy="constant", fill_value="unknown")),
            ("ohe", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )
    nullable_bool_pipe = Pipeline(
        steps=[
            (
                "ternary",
                FunctionTransformer(
                    _nullable_bool_to_ternary_str,
                    validate=False,
                    feature_names_out="one-to-one",
                ),
            ),
            (
                "ohe",
                OneHotEncoder(
                    categories=[["true", "false", "missing"]] * len(NULLABLE_BOOL_COLS),
                    handle_unknown="ignore",
                    sparse_output=False,
                ),
            ),
        ]
    )
    bool_pipe = FunctionTransformer(
        _bool_to_float, validate=False, feature_names_out="one-to-one"
    )

    skewed_steps: list[tuple[str, object]] = [
        (
            "log1p",
            FunctionTransformer(
                _safe_log1p_preserve_nan,
                validate=False,
                feature_names_out="one-to-one",
            ),
        ),
        ("impute", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
    ]
    bounded_steps: list[tuple[str, object]] = [
        (
            "to_float",
            FunctionTransformer(
                _to_float_array, validate=False, feature_names_out="one-to-one"
            ),
        ),
        ("impute", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
    ]
    if scale_numerics:
        skewed_steps.append(("scale", StandardScaler()))
        bounded_steps.append(("scale", StandardScaler()))

    return ColumnTransformer(
        transformers=[
            ("categoricals", cat_pipe, list(CATEGORICAL_COLS)),
            ("nullable_booleans", nullable_bool_pipe, list(NULLABLE_BOOL_COLS)),
            ("booleans", bool_pipe, list(BOOL_COLS)),
            ("skewed_numerics", Pipeline(steps=skewed_steps), list(SKEWED_NUMERIC_COLS)),
            ("bounded_numerics", Pipeline(steps=bounded_steps), list(BOUNDED_NUMERIC_COLS)),
        ],
        remainder="drop",
        sparse_threshold=0.0,
    )
