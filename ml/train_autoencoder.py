"""Reproduce and persist the Phase 2.2 IID Normal-only Autoencoder artifacts.

Uses the exact preprocessing, 80/10/10 Normal-only split, random seed (42),
and architecture from experiments/run_autoencoder_experiment.py (iid_stratified
track) on KDDTrain+.txt only (KDDTest+.txt is never loaded or tuned against).
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
import platform
import random
import time

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.model_selection import train_test_split
import torch
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from ml.autoencoder import (
    DEFAULT_AE_META_PATH,
    DEFAULT_AE_MODEL_PATH,
    DEFAULT_AE_PREPROCESSOR_PATH,
    HYPERPARAMS,
    NetworkAutoencoder,
    RANDOM_STATE,
    make_ae_preprocessor,
)
from ml.schema import load_dataset

TRAIN_FILE = Path("data/KDDTrain+.txt")


def set_reproducible_seeds(seed: int = RANDOM_STATE) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)


def compute_errors(
    model: nn.Module, x_tensor: torch.Tensor, batch_size: int = 1024
) -> np.ndarray:
    model.eval()
    errors: list[np.ndarray] = []
    with torch.no_grad():
        for start in range(0, len(x_tensor), batch_size):
            batch = x_tensor[start : start + batch_size]
            recon = model(batch)
            mse = torch.mean((recon - batch) ** 2, dim=1)
            errors.append(mse.cpu().numpy())
    return np.concatenate(errors, axis=0)


def main() -> None:
    set_reproducible_seeds(RANDOM_STATE)
    print(f"Loading {TRAIN_FILE} (KDDTest+ untouched)...")
    X_full, y_full = load_dataset(TRAIN_FILE)

    # Exact 90/10 stratified split matching ml/train.py and iid_stratified track.
    X_tr, _, y_tr, _ = train_test_split(
        X_full,
        y_full,
        test_size=0.10,
        stratify=y_full,
        random_state=RANDOM_STATE,
    )

    X_tr_normal = X_tr.loc[y_tr == "Normal"]
    X_ae_fit, X_ae_holdout = train_test_split(
        X_tr_normal, test_size=0.20, random_state=RANDOM_STATE
    )
    X_ae_es, X_ae_thresh = train_test_split(
        X_ae_holdout, test_size=0.50, random_state=RANDOM_STATE
    )

    preprocessor = make_ae_preprocessor()
    X_fit_mat = preprocessor.fit_transform(X_ae_fit)
    X_es_mat = preprocessor.transform(X_ae_es)
    X_thresh_mat = preprocessor.transform(X_ae_thresh)
    input_dim = int(X_fit_mat.shape[1])

    print(
        f"Normal splits -> fit={len(X_ae_fit):,}, es={len(X_ae_es):,}, "
        f"thresh={len(X_ae_thresh):,} | input_dim={input_dim}"
    )

    fit_tensor = torch.tensor(X_fit_mat, dtype=torch.float32)
    es_tensor = torch.tensor(X_es_mat, dtype=torch.float32)
    generator = torch.Generator()
    generator.manual_seed(RANDOM_STATE)
    loader = DataLoader(
        TensorDataset(fit_tensor),
        batch_size=int(HYPERPARAMS["batch_size"]),
        shuffle=True,
        generator=generator,
    )

    model = NetworkAutoencoder(
        input_dim=input_dim,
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
    epochs_ran = 0

    t0 = time.perf_counter()
    for epoch in range(1, int(HYPERPARAMS["max_epochs"]) + 1):
        epochs_ran = epoch
        model.train()
        for (batch,) in loader:
            optimizer.zero_grad()
            recon = model(batch)
            loss = criterion(recon, batch)
            loss.backward()
            optimizer.step()

        es_loss = float(np.mean(compute_errors(model, es_tensor)))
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
    model.eval()

    thresh_errors = compute_errors(
        model, torch.tensor(X_thresh_mat, dtype=torch.float32)
    )
    frozen_thresholds = {
        "p95": round(float(np.percentile(thresh_errors, 95.0)), 6),
        "p97_5": round(float(np.percentile(thresh_errors, 97.5)), 6),
        "p99": round(float(np.percentile(thresh_errors, 99.0)), 6),
    }

    DEFAULT_AE_MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    torch.save(
        {
            "state_dict": model.state_dict(),
            "input_dim": input_dim,
            "hidden_dims": list(HYPERPARAMS["hidden_dims"]),
            "latent_dim": int(HYPERPARAMS["latent_dim"]),
            "dropout": float(HYPERPARAMS["dropout"]),
        },
        DEFAULT_AE_MODEL_PATH,
    )
    joblib.dump(preprocessor, DEFAULT_AE_PREPROCESSOR_PATH)

    meta = {
        "track": "iid_stratified",
        "dataset": str(TRAIN_FILE),
        "normal_counts": {
            "fit": int(len(X_ae_fit)),
            "early_stopping": int(len(X_ae_es)),
            "threshold_calibration": int(len(X_ae_thresh)),
        },
        "input_dim": input_dim,
        "training": {
            "train_seconds": train_seconds,
            "epochs_ran": epochs_ran,
            "best_epoch": best_epoch,
            "best_es_normal_mse": round(best_es_loss, 6),
        },
        "frozen_thresholds": frozen_thresholds,
        "threshold_key": "p97_5",
        "threshold": frozen_thresholds["p97_5"],
        "hyperparameters": HYPERPARAMS,
        "library_versions": {
            "python": platform.python_version(),
            "torch": torch.__version__,
            "scikit-learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
        },
    }
    DEFAULT_AE_META_PATH.write_text(json.dumps(meta, indent=2), encoding="utf-8")

    print(
        f"Trained in {train_seconds}s | epochs={epochs_ran} (best={best_epoch}, "
        f"es_mse={best_es_loss:.6f})"
    )
    print(f"Frozen thresholds: {frozen_thresholds}")
    print(f"Saved: {DEFAULT_AE_MODEL_PATH}, {DEFAULT_AE_PREPROCESSOR_PATH}, {DEFAULT_AE_META_PATH}")


if __name__ == "__main__":
    main()
