"""Unit tests for Phase C Step 4 generalization ablations and offline window replay."""

from pathlib import Path
import sys

import numpy as np
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from experiments.zeek_generalization.historical_windows import (  # noqa: E402
    compute_historical_windows_for_scenario,
)
from experiments.zeek_generalization.preprocessing_v2 import (  # noqa: E402
    build_ablation_preprocessor,
)
from experiments.zeek_generalization.run_generalization_experiments import (  # noqa: E402
    AEExperimentSpec,
    RFExperimentSpec,
    run_ae_experiment,
    run_rf_experiment,
)
from tests.test_zeek_ml_pipeline import _make_synthetic_scenario  # noqa: E402


def test_ablation_preprocessor_port_exclusion_and_clipped_ae_scaling(tmp_path: Path):
    import pandas as pd

    raw_root = tmp_path / "raw"
    _make_synthetic_scenario(
        raw_root,
        scenario_id="TR_1",
        split="train",
        device_or_family="Hue",
        benign_count=12,
        malicious_count=10,
        t_offset=0.0,
    )
    scen_dir = raw_root / "TR_1"
    meta_df, flow_df, win_df = compute_historical_windows_for_scenario(
        scen_dir / "zeek_json", "TR_1", scen_dir / "conn.log.labeled"
    )
    assert (meta_df["window_time_basis"] == "historical_capture_ts_non_causal").all()
    assert win_df["win_flow_count"].iloc[-1] >= 1

    combined = pd.concat([meta_df, flow_df, win_df], axis=1)

    prep_no_port, used_no_port = build_ablation_preprocessor(
        include_host_windows=True,
        port_mode="no_ports",
        clean_ae_scaling=True,
        scale_numerics=True,
    )
    assert "dst_port" not in used_no_port
    assert "dst_port_bucket" not in used_no_port
    assert "orig_port_bucket" not in used_no_port
    assert "win_flow_count" in used_no_port

    X_fit = np.asarray(prep_no_port.fit_transform(combined[used_no_port]), dtype=np.float32)
    assert np.isfinite(X_fit).all()

    # Extreme unseen ip_proto=58 (ICMPv6) and extreme duration should remain bounded cleanly!
    extreme = combined[used_no_port].iloc[[0]].copy()
    extreme["ip_proto"] = 58
    extreme["duration_sec"] = 1e9
    X_ext = np.asarray(prep_no_port.transform(extreme), dtype=np.float32)
    assert np.isfinite(X_ext).all()
    assert float(np.max(np.abs(X_ext))) <= 5.01


def test_rf_and_ae_experiment_runners_on_synthetic_splits(tmp_path: Path):
    import pandas as pd

    raw_root = tmp_path / "raw"
    specs = (
        ("S_TR_B", "train", "Hue", 25, 0, 0.0),
        ("S_TR_M", "train", "Mirai", 20, 25, 4000.0),
        ("S_VAL_B", "val", "Echo", 25, 0, 8000.0),
        ("S_VAL_M", "val", "Torii", 20, 10, 12000.0),
        ("S_TE_M", "test", "Hakai", 20, 20, 16000.0),
    )
    chunks = []
    for sid, sp, fam, nb, nm, off in specs:
        _make_synthetic_scenario(raw_root, scenario_id=sid, split=sp, device_or_family=fam, benign_count=nb, malicious_count=nm, t_offset=off)
        sdir = raw_root / sid
        m_df, f_df, w_df = compute_historical_windows_for_scenario(sdir / "zeek_json", sid, sdir / "conn.log.labeled")
        m_df["split"] = sp
        chunks.append(pd.concat([m_df, f_df, w_df], axis=1))
    df = pd.concat(chunks, ignore_index=True)

    rf_res, _, _ = run_rf_experiment(
        df,
        RFExperimentSpec("RF_test", True, "no_raw_dst_port", 12, 3, None, scenario_balanced_weights=True, n_estimators=20),
    )
    assert rf_res["test_metrics_at_val_threshold"]["roc_auc"] is not None

    ae_res, _, _ = run_ae_experiment(
        df,
        AEExperimentSpec("AE_test", True, "no_ports", True, max_epochs=5, batch_size=16),
    )
    assert ae_res["calibrated_thresholds"]["p95"] >= 0.0
    assert ae_res["test_metrics_p95"]["roc_auc"] is not None
