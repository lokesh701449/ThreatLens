"""Unit tests for RF_4 training pipeline, feature exclusion, weighting, and val threshold rules."""

import json
from pathlib import Path
import sys

import numpy as np
import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from experiments.zeek_rf4.schema import (  # noqa: E402
    RF4_FEATURE_COLUMNS,
    RF4_FORBIDDEN_COLUMNS,
    RF4_METADATA_COLUMNS,
)
from experiments.zeek_rf4.train_evaluate_rf4 import (  # noqa: E402
    build_rf4_preprocessor,
    compute_scenario_balanced_weights,
    load_active_rf4_features,
    select_threshold_on_val,
)


def test_load_active_rf4_features_excludes_manifest_unsupported_and_forbidden(tmp_path: Path):
    manifest_path = tmp_path / "rf4_dataset_manifest.json"
    unsupported = [
        "quic_version",
        "quic_alpn",
        "tls_resumed",
        "tls_sni_matches_cert",
        "x509_is_expired",
        "has_quic_enrichment",
        "x509_key_length",
        "win_other_proto_count",
        "win_quic_flow_count",
        "win_other_proto_ratio",
        "win_tls_resumption_rate",
    ]
    manifest_path.write_text(
        json.dumps({"unsupported_or_constant_features": unsupported}), encoding="utf-8"
    )

    active, excluded = load_active_rf4_features(manifest_path, include_host_windows=True)
    assert len(excluded) == 11
    assert set(excluded) == set(unsupported)
    assert len(active) == len(RF4_FEATURE_COLUMNS) - 11
    assert not (set(active) & set(unsupported))
    assert not (set(active) & RF4_FORBIDDEN_COLUMNS)
    assert not (set(active) & set(RF4_METADATA_COLUMNS))

    # Build preprocessor cleanly over active columns
    prep = build_rf4_preprocessor(active_columns=active)
    assert len(prep.transformers) == 5


def test_scenario_balanced_weights_prevent_huge_capture_dominance():
    # Capture A has 1,000 benign + 1,000 malicious; Capture B has 20 benign + 10 malicious
    n_a_b, n_a_m, n_b_b, n_b_m = 1000, 1000, 20, 10
    df = pd.DataFrame(
        {
            "scenario_id": (["A"] * (n_a_b + n_a_m)) + (["B"] * (n_b_b + n_b_m)),
            "binary_label": ([0] * n_a_b) + ([1] * n_a_m) + ([0] * n_b_b) + ([1] * n_b_m),
            "flow_slice_kind": (
                (["benign_other"] * n_a_b)
                + (["malicious_s0_tcp"] * 800)
                + (["malicious_non_syn"] * 200)
                + (["benign_s0_tcp"] * n_b_b)
                + (["malicious_non_syn"] * n_b_m)
            ),
        }
    )
    w, summary = compute_scenario_balanced_weights(df, max_multiplier=50.0)
    assert np.isclose(w.mean(), 1.0)
    # Huge Capture A must not hold > 90% of weight despite 66x more rows than B
    assert summary["scenario_weight_shares"]["A"] < 0.70
    assert summary["scenario_weight_shares"]["B"] > 0.30


def test_val_threshold_selection_enforces_worst_scenario_benign_fpr_and_macro_recall():
    # Two benign val scenarios: S1 benign stays <= 0.60, S2 benign goes up to 0.72.
    # At thr=0.65: S2 has 2/10 = 20% FPR (violates 2% cap!).
    # At thr=0.75: both S1 and S2 have 0% FPR (<= 2% cap!), while keeping SYN=0.8 and non-SYN=0.6.
    val_df = pd.DataFrame(
        {
            "scenario_id": ["S1"] * 10 + ["S2"] * 10 + ["S3"] * 10,
            "binary_label": [0] * 10 + [0] * 10 + [1] * 10,
            "flow_slice_kind": (
                ["benign_other"] * 10
                + ["benign_other"] * 10
                + ["malicious_s0_tcp"] * 5
                + ["malicious_non_syn"] * 5
            ),
        }
    )
    val_scores = np.array(
        [0.1] * 8 + [0.55, 0.58]  # S1 benign max = 0.58
        + [0.2] * 8 + [0.70, 0.72]  # S2 benign max = 0.72
        + [0.90, 0.85, 0.82, 0.76, 0.40]  # 4/5 SYN >= 0.75
        + [0.88, 0.80, 0.77, 0.60, 0.30]  # 3/5 non-SYN >= 0.75
    )

    chosen = select_threshold_on_val(val_df, val_scores, max_worst_benign_fpr=0.02)
    assert chosen["feasible_under_fpr_cap"] is True
    assert chosen["worst_scenario_benign_fpr"] <= 0.02
    assert chosen["threshold"] == 0.725
    assert chosen["val_syn_recall"] == 0.8
    assert chosen["val_non_syn_recall"] == 0.6
    assert chosen["val_macro_syn_nonsyn_recall"] == 0.7
