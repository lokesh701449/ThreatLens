"""Train and calibrate a Zeek-native PyTorch Autoencoder exclusively on benign traffic."""

from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from ml.zeek.preprocessing import (
    ZEEK_FLOW_FEATURE_COLUMNS,
    ZEEK_ML_SCHEMA_VERSION,
    build_zeek_preprocessor,
)
from ml.zeek.train_rf import _evaluate_by_scenario, compute_binary_metrics


@dataclass(frozen=True)
class ZeekAEConfig:
    """Reproducible Zeek Autoencoder architecture and calibration config."""

    batch_size: int = 256
    max_epochs: int = 40
    learning_rate: float = 1e-3
    weight_decay: float = 1e-5
    early_stopping_patience: int = 5
    early_stopping_fraction: float = 0.15
    dropout: float = 0.1
    calibration_quantiles: tuple[float, ...] = (0.90, 0.95, 0.975, 0.99)
    primary_quantile: float = 0.95
    random_state: int = 42


class ZeekAutoencoder(nn.Module):
    """Symmetric dense Autoencoder for Zeek flow anomaly reconstruction error."""

    def __init__(self, input_dim: int, *, hidden_dim: int | None = None, latent_dim: int | None = None, dropout: float = 0.1) -> None:
        super().__init__()
        h_dim = hidden_dim or max(16, input_dim // 2)
        z_dim = latent_dim or max(8, input_dim // 4)
        self.input_dim = input_dim
        self.hidden_dim = h_dim
        self.latent_dim = z_dim
        self.encoder = nn.Sequential(
            nn.Linear(input_dim, h_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(h_dim, z_dim),
            nn.ReLU(),
        )
        self.decoder = nn.Sequential(
            nn.Linear(z_dim, h_dim),
            nn.ReLU(),
            nn.Linear(h_dim, input_dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decoder(self.encoder(x))


def _set_seeds(seed: int) -> None:
    np.random.seed(seed)
    torch.manual_seed(seed)


def _compute_mse_scores(model: ZeekAutoencoder, X: np.ndarray, *, batch_size: int = 2048) -> np.ndarray:
    model.eval()
    scores: list[np.ndarray] = []
    with torch.no_grad():
        for start in range(0, len(X), batch_size):
            batch = torch.from_numpy(X[start : start + batch_size])
            recon = model(batch)
            mse = torch.mean((recon - batch) ** 2, dim=1)
            scores.append(mse.cpu().numpy())
    return np.concatenate(scores, axis=0) if scores else np.array([], dtype=np.float64)


def train_zeek_autoencoder(
    df: pd.DataFrame,
    *,
    artifacts_dir: Path,
    config: ZeekAEConfig | None = None,
) -> dict[str, Any]:
    """Train AE exclusively on benign train rows, calibrate thresholds on benign val, evaluate on test."""
    cfg = config or ZeekAEConfig()
    _set_seeds(cfg.random_state)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    train_benign_df = df[(df["split"] == "train") & (df["binary_label"] == 0)].reset_index(drop=True)
    val_df = df[df["split"] == "val"].reset_index(drop=True)
    val_benign_df = val_df[val_df["binary_label"] == 0].reset_index(drop=True)
    test_df = df[df["split"] == "test"].reset_index(drop=True)

    if len(train_benign_df) < 20 or len(val_benign_df) < 10 or test_df.empty:
        raise ValueError("Insufficient benign train/val or test rows for Zeek Autoencoder training.")

    feat_cols = list(ZEEK_FLOW_FEATURE_COLUMNS)
    ae_fit_df, ae_es_df = train_test_split(
        train_benign_df,
        test_size=cfg.early_stopping_fraction,
        random_state=cfg.random_state,
        shuffle=True,
    )

    preprocessor = build_zeek_preprocessor(scale_numerics=True)
    X_fit = np.asarray(preprocessor.fit_transform(ae_fit_df[feat_cols]), dtype=np.float32)
    X_es = np.asarray(preprocessor.transform(ae_es_df[feat_cols]), dtype=np.float32)
    X_val = np.asarray(preprocessor.transform(val_df[feat_cols]), dtype=np.float32)
    X_val_benign = np.asarray(preprocessor.transform(val_benign_df[feat_cols]), dtype=np.float32)
    X_test = np.asarray(preprocessor.transform(test_df[feat_cols]), dtype=np.float32)

    input_dim = X_fit.shape[1]
    model = ZeekAutoencoder(input_dim=input_dim, dropout=cfg.dropout)
    optimizer = torch.optim.Adam(
        model.parameters(),
        lr=cfg.learning_rate,
        weight_decay=cfg.weight_decay,
    )
    loss_fn = nn.MSELoss()

    loader = DataLoader(
        TensorDataset(torch.from_numpy(X_fit)),
        batch_size=cfg.batch_size,
        shuffle=True,
    )
    X_es_tensor = torch.from_numpy(X_es)

    best_es_loss = float("inf")
    best_state: dict[str, torch.Tensor] = {k: v.clone() for k, v in model.state_dict().items()}
    patience_left = cfg.early_stopping_patience
    epochs_ran = 0

    for epoch in range(1, cfg.max_epochs + 1):
        model.train()
        for (batch_x,) in loader:
            optimizer.zero_grad()
            recon = model(batch_x)
            loss = loss_fn(recon, batch_x)
            loss.backward()
            optimizer.step()

        model.eval()
        with torch.no_grad():
            es_loss = float(loss_fn(model(X_es_tensor), X_es_tensor).item())

        epochs_ran = epoch
        if es_loss + 1e-6 < best_es_loss:
            best_es_loss = es_loss
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
            patience_left = cfg.early_stopping_patience
        else:
            patience_left -= 1
            if patience_left <= 0:
                break

    model.load_state_dict(best_state)
    model.eval()

    # Calibrate thresholds EXCLUSIVELY on benign validation rows
    val_benign_mse = _compute_mse_scores(model, X_val_benign)
    calibrated_thresholds: dict[str, float] = {
        f"p{q * 100:g}": float(np.quantile(val_benign_mse, q))
        for q in cfg.calibration_quantiles
    }
    primary_key = f"p{cfg.primary_quantile * 100:g}"
    if primary_key not in calibrated_thresholds:
        calibrated_thresholds[primary_key] = float(np.quantile(val_benign_mse, cfg.primary_quantile))
    primary_threshold = calibrated_thresholds[primary_key]

    val_mse = _compute_mse_scores(model, X_val)
    test_mse = _compute_mse_scores(model, X_test)

    threshold_eval_test: dict[str, Any] = {}
    for label, thr in calibrated_thresholds.items():
        threshold_eval_test[label] = {
            "threshold": round(thr, 6),
            "val_metrics": compute_binary_metrics(val_df["binary_label"].to_numpy(dtype=int), val_mse, threshold=thr),
            "test_metrics": compute_binary_metrics(test_df["binary_label"].to_numpy(dtype=int), test_mse, threshold=thr),
        }

    # Sensitivity view: test rows not exact-overlapping training benign feature vectors
    train_tuples = set(train_benign_df[feat_cols].itertuples(index=False, name=None))
    non_overlap_mask = np.array(
        [row not in train_tuples for row in test_df[feat_cols].itertuples(index=False, name=None)],
        dtype=bool,
    )

    feature_names = [str(n) for n in preprocessor.get_feature_names_out()]
    weights_path = artifacts_dir / "zeek_autoencoder.pt"
    prep_path = artifacts_dir / "zeek_autoencoder_preprocessor.joblib"
    meta_path = artifacts_dir / "zeek_autoencoder_meta.json"

    torch.save(
        {
            "state_dict": best_state,
            "input_dim": input_dim,
            "hidden_dim": model.hidden_dim,
            "latent_dim": model.latent_dim,
            "dropout": cfg.dropout,
            "schema_version": ZEEK_ML_SCHEMA_VERSION,
        },
        weights_path,
    )
    joblib.dump(preprocessor, prep_path)

    primary_test_metrics = compute_binary_metrics(
        test_df["binary_label"].to_numpy(dtype=int),
        test_mse,
        threshold=primary_threshold,
    )

    metrics = {
        "model_type": "PyTorchAutoencoder",
        "schema_version": ZEEK_ML_SCHEMA_VERSION,
        "config": asdict(cfg),
        "architecture": {
            "input_dim": input_dim,
            "hidden_dim": model.hidden_dim,
            "latent_dim": model.latent_dim,
        },
        "training_summary": {
            "benign_train_fit_rows": len(ae_fit_df),
            "benign_train_early_stop_rows": len(ae_es_df),
            "benign_val_calibration_rows": len(val_benign_df),
            "epochs_ran": epochs_ran,
            "best_early_stop_mse": round(best_es_loss, 6),
        },
        "benign_val_mse_summary": {
            "min": round(float(val_benign_mse.min()), 6),
            "median": round(float(np.median(val_benign_mse)), 6),
            "mean": round(float(val_benign_mse.mean()), 6),
            "p95": round(float(np.quantile(val_benign_mse, 0.95)), 6),
            "p99": round(float(np.quantile(val_benign_mse, 0.99)), 6),
            "max": round(float(val_benign_mse.max()), 6),
        },
        "primary_threshold_name": primary_key,
        "primary_threshold": round(primary_threshold, 6),
        "calibrated_thresholds": {k: round(v, 6) for k, v in calibrated_thresholds.items()},
        "test_metrics_at_primary": primary_test_metrics,
        "test_non_overlapping_sensitivity": (
            compute_binary_metrics(
                test_df.loc[non_overlap_mask, "binary_label"].to_numpy(dtype=int),
                test_mse[non_overlap_mask],
                threshold=primary_threshold,
            )
            if non_overlap_mask.any()
            else None
        ),
        "threshold_sweep": threshold_eval_test,
        "test_per_scenario_at_primary": _evaluate_by_scenario(
            test_df,
            test_mse,
            threshold=primary_threshold,
        ),
        "transformed_feature_count": len(feature_names),
        "artifacts": {
            "weights_path": str(weights_path),
            "preprocessor_path": str(prep_path),
            "meta_path": str(meta_path),
        },
    }
    meta_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    return metrics
