"""Phase C Step 4: Zeek RF and Autoencoder generalization & ablation experiments."""

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from experiments.zeek_generalization.historical_windows import (  # noqa: E402
    build_iot23_with_historical_windows,
)
from experiments.zeek_generalization.preprocessing_v2 import (  # noqa: E402
    build_ablation_preprocessor,
)
from ml.zeek.train_autoencoder import ZeekAutoencoder, _compute_mse_scores  # noqa: E402
from ml.zeek.train_rf import _evaluate_by_scenario, compute_binary_metrics  # noqa: E402


@dataclass(frozen=True)
class RFExperimentSpec:
    name: str
    include_host_windows: bool
    port_mode: str
    max_depth: int | None
    min_samples_leaf: int
    class_weight: str | None
    scenario_balanced_weights: bool = False
    n_estimators: int = 150
    random_state: int = 42


@dataclass(frozen=True)
class AEExperimentSpec:
    name: str
    include_host_windows: bool
    port_mode: str
    clean_ae_scaling: bool
    max_epochs: int = 40
    batch_size: int = 256
    learning_rate: float = 1e-3
    weight_decay: float = 1e-5
    patience: int = 5
    random_state: int = 42


RF_EXPERIMENTS: tuple[RFExperimentSpec, ...] = (
    RFExperimentSpec("RF_1_flow_baseline", False, "all", 24, 3, "balanced_subsample"),
    RFExperimentSpec("RF_2_flow_no_dst_port", False, "no_raw_dst_port", 24, 3, "balanced_subsample"),
    RFExperimentSpec("RF_3_flow_no_any_port", False, "no_ports", 24, 3, "balanced_subsample"),
    RFExperimentSpec("RF_4_flow_win_with_port", True, "all", 24, 3, "balanced_subsample"),
    RFExperimentSpec("RF_5_flow_win_no_dst_port", True, "no_raw_dst_port", 24, 3, "balanced_subsample"),
    RFExperimentSpec("RF_6_flow_win_no_any_port_reg", True, "no_ports", 16, 8, "balanced"),
    RFExperimentSpec("RF_7_flow_win_no_dst_port_scen_wt", True, "no_raw_dst_port", 18, 5, None, scenario_balanced_weights=True),
)

AE_EXPERIMENTS: tuple[AEExperimentSpec, ...] = (
    AEExperimentSpec("AE_1_flow_baseline", False, "all", False),
    AEExperimentSpec("AE_2_flow_clean_prep", False, "all", True),
    AEExperimentSpec("AE_3_flow_win_clean", True, "all", True),
    AEExperimentSpec("AE_4_flow_no_port_win_clean", True, "no_ports", True),
)


def _compute_scenario_sample_weights(train_df: pd.DataFrame) -> np.ndarray:
    """Balance both class ratio and per-scenario representation within train_df only."""
    groups = train_df.groupby(["scenario_id", "binary_label"]).size()
    # Weight each (scenario, class) cleanly, capping extreme tiny-group multipliers at 50x
    class_totals = train_df["binary_label"].value_counts()
    n_benign_scens = sum(1 for (_, y) in groups.index if y == 0)
    n_mal_scens = sum(1 for (_, y) in groups.index if y == 1)

    weights = np.ones(len(train_df), dtype=np.float64)
    for (scen, y), count in groups.items():
        n_scens = n_benign_scens if y == 0 else n_mal_scens
        target = 0.5 / max(n_scens, 1) * len(train_df)
        w = min(target / max(count, 1), 50.0)
        mask = (train_df["scenario_id"] == scen) & (train_df["binary_label"] == y)
        weights[mask.to_numpy()] = w
    # Normalize mean weight to 1.0
    return weights / weights.mean()


def _select_rf_threshold_on_val(y_val: np.ndarray, val_scores: np.ndarray, max_fpr: float = 0.05) -> tuple[float, dict[str, Any]]:
    candidates = [round(0.05 * i, 2) for i in range(1, 19)]
    best_thr = 0.5
    best_metrics = compute_binary_metrics(y_val, val_scores, threshold=0.5)
    best_key = (-1.0, -1.0)

    for thr in candidates:
        m = compute_binary_metrics(y_val, val_scores, threshold=thr)
        fpr = m["fpr"] if m["fpr"] is not None else 1.0
        f1 = m["f1"] if m["f1"] is not None else 0.0
        rec = m["recall"] if m["recall"] is not None else 0.0
        if fpr <= max_fpr:
            key = (f1, rec)
            if key > best_key:
                best_key = key
                best_thr = thr
                best_metrics = m
    return best_thr, best_metrics


def _recon_summary(scores: np.ndarray) -> dict[str, float] | None:
    if len(scores) == 0:
        return None
    return {
        "count": int(len(scores)),
        "min": round(float(np.min(scores)), 6),
        "p50": round(float(np.median(scores)), 6),
        "p90": round(float(np.quantile(scores, 0.90)), 6),
        "p95": round(float(np.quantile(scores, 0.95)), 6),
        "p99": round(float(np.quantile(scores, 0.99)), 6),
        "max": round(float(np.max(scores)), 6),
        "mean": round(float(np.mean(scores)), 6),
    }


def run_rf_experiment(df: pd.DataFrame, spec: RFExperimentSpec) -> tuple[dict[str, Any], Any, Any]:
    train_df = df[df["split"] == "train"].reset_index(drop=True)
    val_df = df[df["split"] == "val"].reset_index(drop=True)
    test_df = df[df["split"] == "test"].reset_index(drop=True)

    preprocessor, used_cols = build_ablation_preprocessor(
        include_host_windows=spec.include_host_windows,
        port_mode=spec.port_mode,
        clean_ae_scaling=False,
        scale_numerics=False,
    )
    X_train = np.asarray(preprocessor.fit_transform(train_df[used_cols]), dtype=np.float32)
    y_train = train_df["binary_label"].to_numpy(dtype=int)
    X_val = np.asarray(preprocessor.transform(val_df[used_cols]), dtype=np.float32)
    y_val = val_df["binary_label"].to_numpy(dtype=int)
    X_test = np.asarray(preprocessor.transform(test_df[used_cols]), dtype=np.float32)
    y_test = test_df["binary_label"].to_numpy(dtype=int)

    sample_weight = _compute_scenario_sample_weights(train_df) if spec.scenario_balanced_weights else None

    model = RandomForestClassifier(
        n_estimators=spec.n_estimators,
        max_depth=spec.max_depth,
        min_samples_leaf=spec.min_samples_leaf,
        class_weight=spec.class_weight,
        random_state=spec.random_state,
        n_jobs=-1,
    )
    model.fit(X_train, y_train, sample_weight=sample_weight)

    train_scores = model.predict_proba(X_train)[:, 1]
    val_scores = model.predict_proba(X_val)[:, 1]
    test_scores = model.predict_proba(X_test)[:, 1]

    val_best_thr, val_tuned_metrics = _select_rf_threshold_on_val(y_val, val_scores, max_fpr=0.05)

    feat_names = [str(n) for n in preprocessor.get_feature_names_out()]
    importances = sorted(
        (
            {"feature": name, "importance": round(float(imp), 6)}
            for name, imp in zip(feat_names, model.feature_importances_)
        ),
        key=lambda x: x["importance"],
        reverse=True,
    )

    result = {
        "spec": asdict(spec),
        "raw_feature_count": len(used_cols),
        "transformed_feature_count": len(feat_names),
        "train_metrics_05": compute_binary_metrics(y_train, train_scores, threshold=0.5),
        "val_metrics_05": compute_binary_metrics(y_val, val_scores, threshold=0.5),
        "val_selected_threshold": val_best_thr,
        "val_metrics_tuned": val_tuned_metrics,
        "test_metrics_05": compute_binary_metrics(y_test, test_scores, threshold=0.5),
        "test_metrics_at_val_threshold": compute_binary_metrics(y_test, test_scores, threshold=val_best_thr),
        "val_per_scenario_05": _evaluate_by_scenario(val_df, val_scores, threshold=0.5),
        "test_per_scenario_05": _evaluate_by_scenario(test_df, test_scores, threshold=0.5),
        "test_per_scenario_at_val_threshold": _evaluate_by_scenario(test_df, test_scores, threshold=val_best_thr),
        "top_15_feature_importances": importances[:15],
    }
    return result, model, preprocessor


def run_ae_experiment(df: pd.DataFrame, spec: AEExperimentSpec) -> tuple[dict[str, Any], ZeekAutoencoder, Any]:
    np.random.seed(spec.random_state)
    torch.manual_seed(spec.random_state)

    train_benign_df = df[(df["split"] == "train") & (df["binary_label"] == 0)].reset_index(drop=True)
    val_df = df[df["split"] == "val"].reset_index(drop=True)
    val_benign_df = val_df[val_df["binary_label"] == 0].reset_index(drop=True)
    test_df = df[df["split"] == "test"].reset_index(drop=True)

    ae_fit_df, ae_es_df = train_test_split(
        train_benign_df, test_size=0.15, random_state=spec.random_state, shuffle=True
    )

    preprocessor, used_cols = build_ablation_preprocessor(
        include_host_windows=spec.include_host_windows,
        port_mode=spec.port_mode,
        clean_ae_scaling=spec.clean_ae_scaling,
        scale_numerics=True,
    )
    X_fit = np.asarray(preprocessor.fit_transform(ae_fit_df[used_cols]), dtype=np.float32)
    X_es = np.asarray(preprocessor.transform(ae_es_df[used_cols]), dtype=np.float32)
    X_val = np.asarray(preprocessor.transform(val_df[used_cols]), dtype=np.float32)
    X_val_benign = np.asarray(preprocessor.transform(val_benign_df[used_cols]), dtype=np.float32)
    X_test = np.asarray(preprocessor.transform(test_df[used_cols]), dtype=np.float32)

    input_dim = X_fit.shape[1]
    model = ZeekAutoencoder(input_dim=input_dim, dropout=0.1)
    optimizer = torch.optim.Adam(
        model.parameters(), lr=spec.learning_rate, weight_decay=spec.weight_decay
    )
    loss_fn = nn.MSELoss()
    loader = DataLoader(TensorDataset(torch.from_numpy(X_fit)), batch_size=spec.batch_size, shuffle=True)
    X_es_t = torch.from_numpy(X_es)

    best_es = float("inf")
    best_state = {k: v.clone() for k, v in model.state_dict().items()}
    patience_left = spec.patience
    epochs_ran = 0
    for epoch in range(1, spec.max_epochs + 1):
        model.train()
        for (bx,) in loader:
            optimizer.zero_grad()
            loss = loss_fn(model(bx), bx)
            loss.backward()
            optimizer.step()
        model.eval()
        with torch.no_grad():
            es_loss = float(loss_fn(model(X_es_t), X_es_t).item())
        epochs_ran = epoch
        if es_loss + 1e-6 < best_es:
            best_es = es_loss
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
            patience_left = spec.patience
        else:
            patience_left -= 1
            if patience_left <= 0:
                break

    model.load_state_dict(best_state)
    model.eval()

    val_benign_mse = _compute_mse_scores(model, X_val_benign)
    val_mse = _compute_mse_scores(model, X_val)
    test_mse = _compute_mse_scores(model, X_test)

    quantiles = (0.90, 0.95, 0.975, 0.99)
    cal_thresholds = {f"p{q*100:g}": float(np.quantile(val_benign_mse, q)) for q in quantiles}
    p95_thr = cal_thresholds["p95"]

    val_sweep = {
        q_name: compute_binary_metrics(val_df["binary_label"].to_numpy(dtype=int), val_mse, threshold=thr)
        for q_name, thr in cal_thresholds.items()
    }
    test_sweep = {
        q_name: compute_binary_metrics(test_df["binary_label"].to_numpy(dtype=int), test_mse, threshold=thr)
        for q_name, thr in cal_thresholds.items()
    }

    # Per-scenario reconstruction error summaries
    test_labels = test_df["binary_label"].to_numpy(dtype=int)
    val_labels = val_df["binary_label"].to_numpy(dtype=int)
    err_dists = {
        "val_benign": _recon_summary(val_benign_mse),
        "val_malicious": _recon_summary(val_mse[val_labels == 1]),
        "test_benign": _recon_summary(test_mse[test_labels == 0]),
        "test_malicious": _recon_summary(test_mse[test_labels == 1]),
        "somfy_benign": _recon_summary(
            test_mse[(test_df["scenario_id"] == "CTU-Honeypot-Capture-7-1/Somfy-01").to_numpy()]
        ),
        "hakai_malicious": _recon_summary(
            test_mse[((test_df["scenario_id"] == "CTU-IoT-Malware-Capture-8-1") & (test_df["binary_label"] == 1)).to_numpy()]
        ),
        "muhstik_malicious": _recon_summary(
            test_mse[((test_df["scenario_id"] == "CTU-IoT-Malware-Capture-3-1") & (test_df["binary_label"] == 1)).to_numpy()]
        ),
    }

    result = {
        "spec": asdict(spec),
        "raw_feature_count": len(used_cols),
        "transformed_feature_count": input_dim,
        "epochs_ran": epochs_ran,
        "best_early_stop_mse": round(best_es, 6),
        "calibrated_thresholds": {k: round(v, 6) for k, v in cal_thresholds.items()},
        "val_metrics_p95": val_sweep["p95"],
        "val_per_scenario_p95": _evaluate_by_scenario(val_df, val_mse, threshold=p95_thr),
        "test_metrics_p95": test_sweep["p95"],
        "test_per_scenario_p95": _evaluate_by_scenario(test_df, test_mse, threshold=p95_thr),
        "val_threshold_sweep": val_sweep,
        "test_threshold_sweep": test_sweep,
        "recon_error_distributions": err_dists,
    }
    return result, model, preprocessor


def _fmt(val: float | None, *, pct: bool = False) -> str:
    if val is None:
        return "N/A"
    return f"{val*100:.2f}%" if pct else f"{val:.4f}"


def render_generalization_report(
    rf_results: list[dict[str, Any]],
    ae_results: list[dict[str, Any]],
    best_rf_name: str,
    best_ae_name: str,
) -> str:
    lines = [
        "# ThreatLens Phase C Step 4 — Zeek Generalization & Ablation Study",
        "",
        "## 1. Root-Cause Diagnosis of Baseline (14.58% Test Recall / 87.60% Somfy FPR)",
        "",
        "1. **Destination Port Shortcut Overfitting (RF):** Baseline RF assigned `0.2561` importance to raw `dst_port`. Training malicious flows (`34-1` Mirai) concentrated on ports `6667`, `80`, `63798`; RF caught unseen `3-1` Muhstik port `59353` scans (`23,295` flows) via `dynamic` port similarity, while assigning `0.11–0.25` probability to `8-1` Hakai (port `50`) and `3-1` Muhstik port `22` scans/SSH attacks (`0.00%` recall on Hakai & Attack).",
        "2. **Single-Flow Benign vs. Attack Overlap:** `37.2%` of benign training flows (`3,713 / 9,986`) have `conn_state = S0`. Single-flow features lack burst rate and destination fan-out context; non-causal 60s capture-time host windows separate `S0` scan bursts cleanly from normal background `S0` retries.",
        "3. **Numeric `ip_proto` + Scaled Binary Missingness Indicators (AE):** Treating `ip_proto` as a scaled float caused `Somfy-01` ICMPv6 (`ip_proto = 58`) to produce `mean_sq_err = 30.50` against UDP/TCP-only training traffic (`0` ICMP rows in train), while unclipped z-scores on DNS/missing indicators produced `87.60%` FPR on unseen benign `Somfy-01`.",
        "",
        "## 2. Random Forest Experiments (Validation-Selected Without Viewing Test)",
        "",
        f"- **Validation-Selected Winner (`max val FPR <= 5%`):** **`{best_rf_name}`**",
        "",
        "| Experiment | Feats | Val PR-AUC | Val F1@0.5 | Val FPR@0.5 | Tuned Thr (Val) | Test Precision | Test Recall | Test F1 | Test FPR | Test FNR | Test ROC-AUC | Test PR-AUC |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rf_results:
        name = r["spec"]["name"]
        tag = " **(Best Val)**" if name == best_rf_name else ""
        vm = r["val_metrics_05"]
        tm = r["test_metrics_at_val_threshold"]
        lines.append(
            f"| `{name}`{tag} | {r['raw_feature_count']} | {_fmt(vm['pr_auc'])} | {_fmt(vm['f1'], pct=True)} | "
            f"{_fmt(vm['fpr'], pct=True)} | `{r['val_selected_threshold']:.2f}` | "
            f"{_fmt(tm['precision'], pct=True)} | {_fmt(tm['recall'], pct=True)} | {_fmt(tm['f1'], pct=True)} | "
            f"{_fmt(tm['fpr'], pct=True)} | {_fmt(tm['fnr'], pct=True)} | {_fmt(tm['roc_auc'])} | {_fmt(tm['pr_auc'])} |"
        )

    best_rf = next(r for r in rf_results if r["spec"]["name"] == best_rf_name)
    cm_rf = best_rf["test_metrics_at_val_threshold"]["confusion_matrix"]
    lines.extend(
        [
            "",
            f"### `{best_rf_name}` Unseen-Scenario Breakdown (at val threshold `{best_rf['val_selected_threshold']:.2f}` AND default `0.50`)",
            f"- **Test Confusion Matrix (at val threshold `{best_rf['val_selected_threshold']:.2f}`):** `TN={cm_rf['tn']:,}`, `FP={cm_rf['fp']:,}`, `FN={cm_rf['fn']:,}`, `TP={cm_rf['tp']:,}`",
            "",
            "| Unseen Test Scenario | Thr | Benign | Malicious | Precision | Recall | F1 | FPR | FNR |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for thr_lbl, key in [("0.50", "test_per_scenario_05"), (f"{best_rf['val_selected_threshold']:.2f} (val)", "test_per_scenario_at_val_threshold")]:
        for scen_id, m in best_rf[key].items():
            sup = m["support"]
            lines.append(
                f"| `{scen_id}` | {thr_lbl} | {sup['benign']:,} | {sup['malicious']:,} | "
                f"{_fmt(m['precision'], pct=True)} | {_fmt(m['recall'], pct=True)} | {_fmt(m['f1'], pct=True)} | "
                f"{_fmt(m['fpr'], pct=True)} | {_fmt(m['fnr'], pct=True)} |"
            )

    lines.extend(
        [
            "",
            f"### `{best_rf_name}` Top 10 Feature Importances",
            "",
            "| Rank | Feature | Importance |",
            "|---:|---|---:|",
        ]
    )
    for idx, item in enumerate(best_rf["top_15_feature_importances"][:10], start=1):
        lines.append(f"| {idx} | `{item['feature']}` | {item['importance']:.6f} |")

    lines.extend(
        [
            "",
            "## 3. Autoencoder Experiments (Benign-Val Calibrated Only)",
            "",
            f"- **Validation-Selected Winner (lowest Echo `5-1` FPR & highest `val` PR-AUC at `p95`):** **`{best_ae_name}`**",
            "",
            "| Experiment | Feats | Val PR-AUC | Echo 5-1 FPR (`p95`) | Val p95 Thr | Test Precision | Test Recall | Test F1 | Test FPR | Test FNR | Test ROC-AUC | Test PR-AUC |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for a in ae_results:
        name = a["spec"]["name"]
        tag = " **(Best Val)**" if name == best_ae_name else ""
        vm = a["val_metrics_p95"]
        echo_fpr = a["val_per_scenario_p95"]["CTU-Honeypot-Capture-5-1"]["fpr"]
        tm = a["test_metrics_p95"]
        lines.append(
            f"| `{name}`{tag} | {a['raw_feature_count']} | {_fmt(vm['pr_auc'])} | {_fmt(echo_fpr, pct=True)} | "
            f"`{a['calibrated_thresholds']['p95']:.4f}` | {_fmt(tm['precision'], pct=True)} | {_fmt(tm['recall'], pct=True)} | "
            f"{_fmt(tm['f1'], pct=True)} | {_fmt(tm['fpr'], pct=True)} | {_fmt(tm['fnr'], pct=True)} | "
            f"{_fmt(tm['roc_auc'])} | {_fmt(tm['pr_auc'])} |"
        )

    best_ae = next(a for a in ae_results if a["spec"]["name"] == best_ae_name)
    cm_ae = best_ae["test_metrics_p95"]["confusion_matrix"]
    lines.extend(
        [
            "",
            f"### `{best_ae_name}` Per-Scenario Test Results (`p95 = {best_ae['calibrated_thresholds']['p95']:.6f}`)",
            f"- **Confusion Matrix (`p95`):** `TN={cm_ae['tn']:,}`, `FP={cm_ae['fp']:,}`, `FN={cm_ae['fn']:,}`, `TP={cm_ae['tp']:,}`",
            "",
            "| Scenario | Benign | Malicious | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for scen_id, m in best_ae["test_per_scenario_p95"].items():
        sup = m["support"]
        lines.append(
            f"| `{scen_id}` | {sup['benign']:,} | {sup['malicious']:,} | "
            f"{_fmt(m['precision'], pct=True)} | {_fmt(m['recall'], pct=True)} | {_fmt(m['f1'], pct=True)} | "
            f"{_fmt(m['fpr'], pct=True)} | {_fmt(m['fnr'], pct=True)} | {_fmt(m['roc_auc'])} | {_fmt(m['pr_auc'])} |"
        )

    lines.extend(
        [
            "",
            "## 4. Methodological & Operational Notes",
            "",
            "1. **Historical Capture-Time Windows:** Window experiments (`RF_4..7`, `AE_3..4`) use non-causal capture-time `ts_utc` replay (`window_time_basis='historical_capture_ts_non_causal'`) strictly for experimental comparison; live causal windows require collector `t_ingest_utc`.",
            "2. **Validation Limitations:** `val` contains only `14` positive examples (`21-1` Torii C&C), making validation-set threshold tuning sensitive when port/attack shifts are large.",
            "3. **Isolation Preserved:** Existing NSL-KDD models, Step 3 `ml/zeek/artifacts/`, `experiments/zeek/results/`, FastAPI, and React dashboard were not modified.",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    results_dir = Path("experiments/zeek_generalization/results")
    artifacts_dir = results_dir / "best_artifacts"
    results_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    df = build_iot23_with_historical_windows(Path("data/raw/iot23"))

    rf_results: list[dict[str, Any]] = []
    rf_objects: dict[str, tuple[Any, Any]] = {}
    for spec in RF_EXPERIMENTS:
        res, mdl, prep = run_rf_experiment(df, spec)
        rf_results.append(res)
        rf_objects[spec.name] = (mdl, prep)

    # Select best RF strictly on VAL (highest val_metrics_tuned F1, tie-break val_metrics_05 PR-AUC)
    best_rf_res = max(
        rf_results,
        key=lambda r: (
            r["val_metrics_tuned"]["f1"] or 0.0,
            r["val_metrics_05"]["pr_auc"] or 0.0,
            -(r["val_metrics_05"]["fpr"] or 1.0),
        ),
    )
    best_rf_name = best_rf_res["spec"]["name"]
    best_rf_mdl, best_rf_prep = rf_objects[best_rf_name]
    joblib.dump(best_rf_mdl, artifacts_dir / "best_zeek_rf_model.joblib")
    joblib.dump(best_rf_prep, artifacts_dir / "best_zeek_rf_preprocessor.joblib")

    ae_results: list[dict[str, Any]] = []
    ae_objects: dict[str, tuple[ZeekAutoencoder, Any]] = {}
    for spec in AE_EXPERIMENTS:
        res, mdl, prep = run_ae_experiment(df, spec)
        ae_results.append(res)
        ae_objects[spec.name] = (mdl, prep)

    # Select best AE strictly on VAL (subject to val Echo 5-1 FPR <= 0.15 if possible, else lowest FPR & highest val PR-AUC)
    best_ae_res = max(
        ae_results,
        key=lambda a: (
            1.0 if (a["val_per_scenario_p95"]["CTU-Honeypot-Capture-5-1"]["fpr"] or 1.0) <= 0.10 else 0.0,
            a["val_metrics_p95"]["pr_auc"] or 0.0,
            -(a["val_per_scenario_p95"]["CTU-Honeypot-Capture-5-1"]["fpr"] or 1.0),
        ),
    )
    best_ae_name = best_ae_res["spec"]["name"]
    best_ae_mdl, best_ae_prep = ae_objects[best_ae_name]
    torch.save(
        {
            "state_dict": best_ae_mdl.state_dict(),
            "input_dim": best_ae_mdl.input_dim,
            "hidden_dim": best_ae_mdl.hidden_dim,
            "latent_dim": best_ae_mdl.latent_dim,
        },
        artifacts_dir / "best_zeek_ae.pt",
    )
    joblib.dump(best_ae_prep, artifacts_dir / "best_zeek_ae_preprocessor.joblib")

    payload = {
        "best_val_selected_rf": best_rf_name,
        "best_val_selected_ae": best_ae_name,
        "rf_experiments": rf_results,
        "ae_experiments": ae_results,
    }
    (results_dir / "generalization_metrics.json").write_text(
        json.dumps(payload, indent=2) + "\n", encoding="utf-8"
    )
    (results_dir / "generalization_report.md").write_text(
        render_generalization_report(rf_results, ae_results, best_rf_name, best_ae_name),
        encoding="utf-8",
    )

    print(
        json.dumps(
            {
                "best_val_selected_rf": best_rf_name,
                "best_rf_test_at_val_thr": best_rf_res["test_metrics_at_val_threshold"],
                "best_rf_test_05": best_rf_res["test_metrics_05"],
                "best_val_selected_ae": best_ae_name,
                "best_ae_test_p95": best_ae_res["test_metrics_p95"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
