"""Isolated Phase 2.2 PyTorch Autoencoder experiment using KDDTrain+ only.

Trains an unsupervised Autoencoder exclusively on Normal training records for each
Phase 2.1 evaluation track (iid_stratified, subtype_option_a, subtype_option_b),
selects reconstruction-error thresholds solely from a held-out Normal calibration
subset, and evaluates binary anomaly detection on the identical validation rows
from Phase 2.1.

KDDTest+ is never loaded, evaluated, or tuned against in this script.
"""

import copy
import json
import platform
import random
import time
from pathlib import Path
from typing import Any

import matplotlib
import numpy as np
import pandas as pd
import sklearn
import torch
from sklearn.compose import ColumnTransformer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    precision_recall_curve,
    precision_recall_fscore_support,
    roc_auc_score,
    roc_curve,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from experiments.run_generalization_experiments import (  # noqa: E402
    build_splits,
    load_train_only,
)
from ml.schema import CATEGORICAL, CLASSES, NUMERIC  # noqa: E402

RANDOM_STATE = 42
RESULTS_DIR = Path("experiments/results")
PHASE_21_METRICS_PATH = RESULTS_DIR / "experiment_metrics.json"

# Heavy-tailed count/byte columns stabilized with log1p before StandardScaler.
LOG1P_NUMERIC = [
    "duration",
    "src_bytes",
    "dst_bytes",
    "wrong_fragment",
    "urgent",
    "hot",
    "num_failed_logins",
    "num_compromised",
    "num_root",
    "num_file_creations",
    "num_shells",
    "num_access_files",
    "count",
    "srv_count",
    "dst_host_count",
    "dst_host_srv_count",
]
LINEAR_NUMERIC = [col for col in NUMERIC if col not in LOG1P_NUMERIC]

# Autoencoder hyperparameters (documented and saved in autoencoder_model_config.json).
HYPERPARAMS = {
    "random_state": RANDOM_STATE,
    "device": "cpu",
    "hidden_dims": [64, 32],
    "latent_dim": 12,
    "activation": "ReLU",
    "dropout": 0.1,
    "optimizer": "Adam",
    "learning_rate": 1e-3,
    "weight_decay": 1e-5,
    "batch_size": 256,
    "max_epochs": 60,
    "early_stopping_patience": 8,
    "early_stopping_min_delta": 1e-5,
    "loss_function": "MSELoss",
    "normal_split_ratios": {
        "fit": 0.80,
        "early_stopping": 0.10,
        "threshold_calibration": 0.10,
    },
    "threshold_percentiles": [95.0, 97.5, 99.0],
}


def set_reproducible_seeds(seed: int = RANDOM_STATE) -> None:
    """Fix Python, NumPy, and PyTorch seeds for deterministic CPU execution."""
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def safe_log1p(arr: np.ndarray) -> np.ndarray:
    """Apply log1p safely after clamping negative inputs to zero."""
    return np.log1p(np.clip(arr, 0.0, None))


def make_ae_preprocessor() -> ColumnTransformer:
    """Preprocess 41 features: dense OHE + log1p/standardized heavy-tailed numerics."""
    return ColumnTransformer(
        transformers=[
            (
                "cat",
                OneHotEncoder(handle_unknown="ignore", sparse_output=False),
                CATEGORICAL,
            ),
            (
                "num_log",
                Pipeline(
                    [
                        ("log1p", FunctionTransformer(safe_log1p, validate=False)),
                        ("scaler", StandardScaler()),
                    ]
                ),
                LOG1P_NUMERIC,
            ),
            ("num_lin", StandardScaler(), LINEAR_NUMERIC),
        ]
    )


class NetworkAutoencoder(nn.Module):
    """Symmetric MLP Autoencoder trained to reconstruct Normal network connections."""

    def __init__(self, input_dim: int, hidden_dims: list[int], latent_dim: int, dropout: float):
        super().__init__()
        h1, h2 = hidden_dims
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, h1),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(h1, h2),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(h2, latent_dim),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(latent_dim, h2),
            nn.ReLU(),
            nn.Linear(h2, h1),
            nn.ReLU(),
            nn.Linear(h1, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        z = self.encoder(x)
        return self.decoder(z)


def compute_reconstruction_errors(
    model: nn.Module, X_tensor: torch.Tensor, batch_size: int = 1024
) -> np.ndarray:
    """Return per-sample MSE reconstruction errors in eval mode."""
    model.eval()
    errors: list[np.ndarray] = []
    with torch.no_grad():
        for start in range(0, len(X_tensor), batch_size):
            batch = X_tensor[start : start + batch_size]
            recon = model(batch)
            mse = torch.mean((recon - batch) ** 2, dim=1)
            errors.append(mse.cpu().numpy())
    return np.concatenate(errors, axis=0)


def train_autoencoder(
    X_fit: np.ndarray, X_es: np.ndarray
) -> tuple[NetworkAutoencoder, dict[str, Any]]:
    """Train the PyTorch Autoencoder on Normal-only fit data with ES on held-out Normal."""
    set_reproducible_seeds(RANDOM_STATE)

    fit_tensor = torch.tensor(X_fit, dtype=torch.float32)
    es_tensor = torch.tensor(X_es, dtype=torch.float32)

    generator = torch.Generator()
    generator.manual_seed(RANDOM_STATE)
    loader = DataLoader(
        TensorDataset(fit_tensor),
        batch_size=int(HYPERPARAMS["batch_size"]),
        shuffle=True,
        generator=generator,
    )

    model = NetworkAutoencoder(
        input_dim=X_fit.shape[1],
        hidden_dims=list(HYPERPARAMS["hidden_dims"]),
        latent_dim=int(HYPERPARAMS["latent_dim"]),
        dropout=float(HYPERPARAMS["dropout"]),
    )
    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=float(HYPERPARAMS["learning_rate"]),
        weight_decay=float(HYPERPARAMS["weight_decay"]),
    )
    criterion = nn.MSELoss()

    best_es_loss = float("inf")
    best_epoch = 0
    best_state = copy.deepcopy(model.state_dict())
    patience_counter = 0
    history: list[dict[str, float | int]] = []

    t0 = time.perf_counter()
    for epoch in range(1, int(HYPERPARAMS["max_epochs"]) + 1):
        model.train()
        total_loss = 0.0
        total_samples = 0

        for (batch,) in loader:
            optimizer.zero_grad()
            recon = model(batch)
            loss = criterion(recon, batch)
            loss.backward()
            optimizer.step()
            total_loss += float(loss.item()) * len(batch)
            total_samples += len(batch)

        train_loss = total_loss / max(1, total_samples)
        es_errors = compute_reconstruction_errors(model, es_tensor)
        es_loss = float(np.mean(es_errors))

        history.append(
            {
                "epoch": epoch,
                "train_mse": round(train_loss, 6),
                "es_normal_mse": round(es_loss, 6),
            }
        )

        if es_loss < best_es_loss - float(HYPERPARAMS["early_stopping_min_delta"]):
            best_es_loss = es_loss
            best_epoch = epoch
            best_state = copy.deepcopy(model.state_dict())
            patience_counter = 0
        else:
            patience_counter += 1
            if patience_counter >= int(HYPERPARAMS["early_stopping_patience"]):
                break

    train_seconds = round(time.perf_counter() - t0, 2)
    model.load_state_dict(best_state)

    return model, {
        "train_seconds": train_seconds,
        "epochs_ran": len(history),
        "best_epoch": best_epoch,
        "best_es_normal_mse": round(best_es_loss, 6),
        "final_train_mse": history[-1]["train_mse"],
        "history": history,
    }


def summarize_errors(values: np.ndarray) -> dict[str, float | int | None]:
    """Summarize reconstruction error distributions."""
    if len(values) == 0:
        return {
            "count": 0,
            "mean": None,
            "std": None,
            "median": None,
            "p25": None,
            "p75": None,
            "p90": None,
            "p95": None,
            "p99": None,
            "min": None,
            "max": None,
        }
    return {
        "count": int(len(values)),
        "mean": round(float(np.mean(values)), 6),
        "std": round(float(np.std(values)), 6),
        "median": round(float(np.median(values)), 6),
        "p25": round(float(np.percentile(values, 25)), 6),
        "p75": round(float(np.percentile(values, 75)), 6),
        "p90": round(float(np.percentile(values, 90)), 6),
        "p95": round(float(np.percentile(values, 95)), 6),
        "p99": round(float(np.percentile(values, 99)), 6),
        "min": round(float(np.min(values)), 6),
        "max": round(float(np.max(values)), 6),
    }


def evaluate_threshold(
    errors: np.ndarray,
    y_val: pd.Series,
    y_true_bin: np.ndarray,
    threshold: float,
) -> dict[str, Any]:
    """Evaluate binary anomaly detection and per-class attack recall at one threshold."""
    y_pred_bin = (errors > threshold).astype(int)
    acc = round(float(accuracy_score(y_true_bin, y_pred_bin)), 6)
    prec, rec, f1, _ = precision_recall_fscore_support(
        y_true_bin, y_pred_bin, average="binary", pos_label=1, zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
    fpr = round(float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0, 6)

    per_class_detection_recall: dict[str, dict[str, float | int]] = {}
    for cls in ["DoS", "Probe", "R2L", "U2R"]:
        cls_mask = y_val.values == cls
        support = int(cls_mask.sum())
        detected = int((cls_mask & (y_pred_bin == 1)).sum())
        cls_rec = round(detected / support, 6) if support > 0 else 0.0
        per_class_detection_recall[cls] = {
            "detected_as_anomaly": detected,
            "support": support,
            "detection_recall": cls_rec,
        }

    return {
        "threshold": round(float(threshold), 6),
        "accuracy_binary": acc,
        "precision_binary": round(float(prec), 6),
        "recall_binary": round(float(rec), 6),
        "f1_binary": round(float(f1), 6),
        "false_positive_rate": fpr,
        "tp": int(tp),
        "fp": int(fp),
        "tn": int(tn),
        "fn": int(fn),
        "per_class_attack_detection_recall": per_class_detection_recall,
    }


def measure_single_row_latency_ms(
    preprocessor: ColumnTransformer,
    model: nn.Module,
    X_val: pd.DataFrame,
    n_rows: int = 500,
) -> float:
    """Measure single-row end-to-end preprocessing + PyTorch inference latency in ms."""
    sample = X_val.iloc[: min(n_rows, len(X_val))]
    model.eval()
    start = time.perf_counter()
    with torch.no_grad():
        for i in range(len(sample)):
            arr = preprocessor.transform(sample.iloc[i : i + 1])
            t = torch.tensor(arr, dtype=torch.float32)
            recon = model(t)
            _ = float(torch.mean((recon - t) ** 2).item())
    elapsed_ms = (time.perf_counter() - start) * 1000.0
    return round(elapsed_ms / len(sample), 4)


def save_error_distribution_plot(
    errors: np.ndarray,
    y_val: pd.Series,
    thresholds: dict[str, float],
    output_path: Path,
) -> None:
    """Save boxplot of log10 reconstruction errors across Normal and attack classes."""
    fig, ax = plt.subplots(figsize=(9, 5.5))
    grouped_vals = []
    labels = []
    for cls in CLASSES:
        vals = errors[y_val.values == cls]
        grouped_vals.append(np.log10(np.clip(vals, 1e-8, None)))
        labels.append(f"{cls}\n(n={len(vals):,})")

    bp = ax.boxplot(grouped_vals, tick_labels=labels, patch_artist=True, showfliers=False)
    palette = ["#38bdf8", "#ef4444", "#f59e0b", "#fb923c", "#ec4899"]
    for patch, color in zip(bp["boxes"], palette):
        patch.set_facecolor(color)
        patch.set_alpha(0.65)

    for key, style, col in [
        ("p95", "--", "#22c55e"),
        ("p97_5", "-.", "#eab308"),
        ("p99", ":", "#ef4444"),
    ]:
        val = np.log10(max(thresholds[key], 1e-8))
        ax.axhline(val, linestyle=style, color=col, linewidth=1.6, label=f"{key} ({thresholds[key]:.4f})")

    ax.set_ylabel("log10(Reconstruction MSE)")
    ax.set_title("Autoencoder Reconstruction Error by Class (Subtype Option A)")
    ax.legend(loc="upper right")
    ax.grid(axis="y", linestyle="--", alpha=0.3)
    plt.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def save_roc_pr_plot(
    curve_data: dict[str, dict[str, Any]], output_path: Path
) -> None:
    """Save side-by-side ROC and Precision-Recall curves across all three tracks."""
    fig, (ax_roc, ax_pr) = plt.subplots(1, 2, figsize=(12, 5))
    colors = {
        "iid_stratified": "#38bdf8",
        "subtype_option_a": "#f59e0b",
        "subtype_option_b": "#ef4444",
    }

    for track_name, info in curve_data.items():
        col = colors.get(track_name, "#94a3b8")
        ax_roc.plot(
            info["fpr_curve"],
            info["tpr_curve"],
            color=col,
            linewidth=2,
            label=f"{track_name} (ROC-AUC={info['roc_auc']:.4f})",
        )
        ax_pr.plot(
            info["recall_curve"],
            info["precision_curve"],
            color=col,
            linewidth=2,
            label=f"{track_name} (PR-AUC={info['pr_auc']:.4f})",
        )

    ax_roc.plot([0, 1], [0, 1], "k--", alpha=0.4)
    ax_roc.set_xlabel("False Positive Rate")
    ax_roc.set_ylabel("True Positive Rate")
    ax_roc.set_title("Autoencoder ROC Curves")
    ax_roc.legend(loc="lower right", fontsize=8.5)
    ax_roc.grid(linestyle="--", alpha=0.3)

    ax_pr.set_xlabel("Recall")
    ax_pr.set_ylabel("Precision")
    ax_pr.set_title("Autoencoder Precision-Recall Curves")
    ax_pr.legend(loc="lower left", fontsize=8.5)
    ax_pr.grid(linestyle="--", alpha=0.3)

    plt.tight_layout()
    fig.savefig(output_path, dpi=150)
    plt.close(fig)


def main() -> None:
    """Execute Autoencoder training, threshold freezing, evaluation, and comparison."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    phase21 = json.loads(PHASE_21_METRICS_PATH.read_text(encoding="utf-8"))

    print("Loading KDDTrain+.txt only (KDDTest+ untouched)...")
    X, y, raw_subtypes = load_train_only()
    tracks = build_splits(X, y, raw_subtypes)

    ae_results: dict[str, Any] = {
        "library_versions": {
            "python": platform.python_version(),
            "torch": torch.__version__,
            "scikit-learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
        },
        "hyperparameters": HYPERPARAMS,
        "tracks": {},
    }

    curve_plot_data: dict[str, dict[str, Any]] = {}
    option_a_plot_payload: tuple[np.ndarray, pd.Series, dict[str, float]] | None = None
    track_input_dims: dict[str, int] = {}

    for spec, X_tr, X_va, y_tr, y_va, _, _ in tracks:
        # Strict Normal-only subset from training split (zero attacks, zero X_va).
        X_tr_normal = X_tr.loc[y_tr == "Normal"]
        assert (y_tr.loc[X_tr_normal.index] == "Normal").all()
        assert len(set(X_tr_normal.index).intersection(set(X_va.index))) == 0

        # 80% fit / 10% early stopping / 10% threshold calibration.
        X_ae_fit, X_ae_holdout = train_test_split(
            X_tr_normal, test_size=0.20, random_state=RANDOM_STATE
        )
        X_ae_es, X_ae_thresh = train_test_split(
            X_ae_holdout, test_size=0.50, random_state=RANDOM_STATE
        )

        # Fit preprocessing strictly on Normal fit data.
        preprocessor = make_ae_preprocessor()
        X_fit_mat = preprocessor.fit_transform(X_ae_fit)
        X_es_mat = preprocessor.transform(X_ae_es)
        X_thresh_mat = preprocessor.transform(X_ae_thresh)
        X_va_mat = preprocessor.transform(X_va)

        input_dim = int(X_fit_mat.shape[1])
        track_input_dims[spec.name] = input_dim

        print(
            f"\n=== Track: {spec.name} | Normal fit={len(X_ae_fit):,}, "
            f"ES={len(X_ae_es):,}, Thresh={len(X_ae_thresh):,}, "
            f"Val={len(X_va):,} | input_dim={input_dim} ==="
        )

        model, train_info = train_autoencoder(X_fit_mat, X_es_mat)
        print(
            f"Trained in {train_info['train_seconds']}s | "
            f"epochs={train_info['epochs_ran']} (best={train_info['best_epoch']}, "
            f"best_es_mse={train_info['best_es_normal_mse']})"
        )

        # Freeze thresholds exclusively from Normal threshold-calibration subset.
        thresh_tensor = torch.tensor(X_thresh_mat, dtype=torch.float32)
        thresh_errors = compute_reconstruction_errors(model, thresh_tensor)
        frozen_thresholds = {
            "p95": float(np.percentile(thresh_errors, 95.0)),
            "p97_5": float(np.percentile(thresh_errors, 97.5)),
            "p99": float(np.percentile(thresh_errors, 99.0)),
        }
        print(
            "Frozen thresholds (Normal calibration only): "
            f"p95={frozen_thresholds['p95']:.6f}, "
            f"p97.5={frozen_thresholds['p97_5']:.6f}, "
            f"p99={frozen_thresholds['p99']:.6f}"
        )

        # Evaluate untouched X_va once thresholds are frozen.
        val_tensor = torch.tensor(X_va_mat, dtype=torch.float32)
        t_batch = time.perf_counter()
        val_errors = compute_reconstruction_errors(model, val_tensor)
        batch_ms_per_row = round(
            ((time.perf_counter() - t_batch) * 1000.0) / len(X_va), 4
        )
        single_row_ms = measure_single_row_latency_ms(preprocessor, model, X_va, 500)

        y_true_bin = (y_va.values != "Normal").astype(int)
        roc_auc = round(float(roc_auc_score(y_true_bin, val_errors)), 6)
        pr_auc = round(float(average_precision_score(y_true_bin, val_errors)), 6)

        fpr_curve, tpr_curve, _ = roc_curve(y_true_bin, val_errors)
        prec_curve, rec_curve, _ = precision_recall_curve(y_true_bin, val_errors)
        curve_plot_data[spec.name] = {
            "fpr_curve": fpr_curve,
            "tpr_curve": tpr_curve,
            "roc_auc": roc_auc,
            "precision_curve": prec_curve,
            "recall_curve": rec_curve,
            "pr_auc": pr_auc,
        }

        if spec.name == "subtype_option_a":
            option_a_plot_payload = (val_errors, y_va, frozen_thresholds)

        threshold_evals: dict[str, Any] = {}
        print(
            f"{'Threshold':<8} {'Value':>9} {'BinP':>7} {'BinR':>7} {'BinF1':>7} "
            f"{'FPR':>7} {'DoS_R':>7} {'Probe_R':>8} {'R2L_R':>7} {'U2R_R':>7}"
        )
        for t_key, t_val in frozen_thresholds.items():
            ev = evaluate_threshold(val_errors, y_va, y_true_bin, t_val)
            threshold_evals[t_key] = ev
            pc = ev["per_class_attack_detection_recall"]
            print(
                f"{t_key:<8} {ev['threshold']:>9.5f} {ev['precision_binary']:>7.4f} "
                f"{ev['recall_binary']:>7.4f} {ev['f1_binary']:>7.4f} "
                f"{ev['false_positive_rate']:>7.4f} "
                f"{pc['DoS']['detection_recall']:>7.4f} "
                f"{pc['Probe']['detection_recall']:>8.4f} "
                f"{pc['R2L']['detection_recall']:>7.4f} "
                f"{pc['U2R']['detection_recall']:>7.4f}"
            )

        err_dist_by_class = {
            cls: summarize_errors(val_errors[y_va.values == cls]) for cls in CLASSES
        }

        # Pull Phase 2.1 classifier binary metrics for direct same-row comparison.
        p21_models = phase21["tracks"][spec.name]["models"]
        phase21_comparison = {
            m_key: {
                "precision_binary": p21_models[m_key]["binary"]["precision"],
                "recall_binary": p21_models[m_key]["binary"]["recall"],
                "f1_binary": p21_models[m_key]["binary"]["f1"],
                "false_positive_rate": p21_models[m_key]["binary"]["false_positive_rate"],
                "DoS_recall": p21_models[m_key]["per_class"]["DoS"]["recall"],
                "Probe_recall": p21_models[m_key]["per_class"]["Probe"]["recall"],
                "R2L_recall": p21_models[m_key]["per_class"]["R2L"]["recall"],
                "U2R_recall": p21_models[m_key]["per_class"]["U2R"]["recall"],
            }
            for m_key in ("baseline_rf", "regularized_rf", "extra_trees")
        }

        ae_results["tracks"][spec.name] = {
            "sample_counts": {
                "normal_train_total": int(len(X_tr_normal)),
                "normal_fit": int(len(X_ae_fit)),
                "normal_early_stopping": int(len(X_ae_es)),
                "normal_threshold_calibration": int(len(X_ae_thresh)),
                "val_total": int(len(X_va)),
                "val_normal": int((y_va.values == "Normal").sum()),
                "val_attack": int((y_va.values != "Normal").sum()),
            },
            "input_dim": input_dim,
            "training": {k: v for k, v in train_info.items() if k != "history"},
            "threshold_calibration_error_summary": summarize_errors(thresh_errors),
            "frozen_thresholds": {
                k: round(v, 6) for k, v in frozen_thresholds.items()
            },
            "roc_auc": roc_auc,
            "pr_auc": pr_auc,
            "inference_latency_ms": {
                "single_row_ms": single_row_ms,
                "batch_per_row_ms": batch_ms_per_row,
            },
            "threshold_evaluations": threshold_evals,
            "reconstruction_error_by_class": err_dist_by_class,
            "phase_2_1_comparison": phase21_comparison,
        }

    # Save configuration, metrics, and plots.
    config_payload = {
        "architecture": {
            "type": "Symmetric MLP Autoencoder (PyTorch)",
            "input_dim_by_track": track_input_dims,
            "encoder": ["Linear(D, 64)", "ReLU", "Dropout(0.1)", "Linear(64, 32)", "ReLU", "Dropout(0.1)", "Linear(32, 12)", "ReLU"],
            "decoder": ["Linear(12, 32)", "ReLU", "Linear(32, 64)", "ReLU", "Linear(64, D)"],
        },
        "preprocessing": {
            "categorical": CATEGORICAL,
            "categorical_encoder": "OneHotEncoder(handle_unknown='ignore', sparse_output=False)",
            "log1p_numeric": LOG1P_NUMERIC,
            "linear_numeric": LINEAR_NUMERIC,
            "numeric_scaler": "StandardScaler()",
            "fitted_on": "80% Normal-only training subset (X_ae_fit) per track",
        },
        "hyperparameters": HYPERPARAMS,
    }

    (RESULTS_DIR / "autoencoder_model_config.json").write_text(
        json.dumps(config_payload, indent=2), encoding="utf-8"
    )
    (RESULTS_DIR / "autoencoder_metrics.json").write_text(
        json.dumps(ae_results, indent=2), encoding="utf-8"
    )

    if option_a_plot_payload is not None:
        save_error_distribution_plot(
            *option_a_plot_payload,
            RESULTS_DIR / "autoencoder_error_distributions.png",
        )
    save_roc_pr_plot(curve_plot_data, RESULTS_DIR / "autoencoder_roc_pr_curves.png")

    print("\nSaved Autoencoder outputs in experiments/results/.")


if __name__ == "__main__":
    main()
