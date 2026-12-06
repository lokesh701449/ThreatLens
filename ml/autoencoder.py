"""Production NSL-KDD Deep Autoencoder model, preprocessing, and artifact loader."""

from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder, StandardScaler
import torch
from torch import nn

from ml.schema import CATEGORICAL, FEATURES, NUMERIC

RANDOM_STATE = 42

# Heavy-tailed count/byte columns stabilized with log1p before StandardScaler.
LOG1P_NUMERIC: list[str] = [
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
LINEAR_NUMERIC: list[str] = [col for col in NUMERIC if col not in LOG1P_NUMERIC]

HYPERPARAMS: dict[str, Any] = {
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

DEFAULT_AE_MODEL_PATH = Path("ml/artifacts/autoencoder.pt")
DEFAULT_AE_PREPROCESSOR_PATH = Path("ml/artifacts/autoencoder_preprocessor.pkl")
DEFAULT_AE_META_PATH = Path("ml/artifacts/autoencoder_meta.json")


def safe_log1p(arr: np.ndarray) -> np.ndarray:
    """Apply log1p safely after clamping negative values to zero."""
    return np.log1p(np.clip(arr, 0.0, None))


def make_ae_preprocessor() -> ColumnTransformer:
    """Create the exact 41-feature preprocessing ColumnTransformer used in Phase 2.2."""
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
    """Symmetric MLP Autoencoder trained to reconstruct Normal NSL-KDD traffic."""

    def __init__(
        self,
        input_dim: int,
        hidden_dims: list[int],
        latent_dim: int,
        dropout: float,
    ) -> None:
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


@dataclass
class AutoencoderBundle:
    """Loaded Autoencoder weights, fitted preprocessor, and anomaly threshold."""

    model: NetworkAutoencoder
    preprocessor: ColumnTransformer
    threshold: float
    threshold_key: str
    input_dim: int


def load_autoencoder_bundle(
    model_path: Path = DEFAULT_AE_MODEL_PATH,
    preprocessor_path: Path = DEFAULT_AE_PREPROCESSOR_PATH,
    meta_path: Path = DEFAULT_AE_META_PATH,
    threshold_override: float | None = None,
) -> AutoencoderBundle | None:
    """Load saved Autoencoder artifacts from disk; return None if any file is missing."""
    if (
        not model_path.exists()
        or not preprocessor_path.exists()
        or not meta_path.exists()
    ):
        return None

    checkpoint = torch.load(model_path, map_location="cpu", weights_only=True)
    preprocessor = joblib.load(preprocessor_path)
    meta = json.loads(meta_path.read_text(encoding="utf-8"))

    input_dim = int(checkpoint["input_dim"])
    hidden_dims = list(checkpoint.get("hidden_dims", HYPERPARAMS["hidden_dims"]))
    latent_dim = int(checkpoint.get("latent_dim", HYPERPARAMS["latent_dim"]))
    dropout = float(checkpoint.get("dropout", HYPERPARAMS["dropout"]))

    model = NetworkAutoencoder(
        input_dim=input_dim,
        hidden_dims=hidden_dims,
        latent_dim=latent_dim,
        dropout=dropout,
    )
    model.load_state_dict(checkpoint["state_dict"])
    model.eval()

    threshold_key = str(meta.get("threshold_key", "p97_5"))
    threshold = (
        float(threshold_override)
        if threshold_override is not None
        else float(meta["threshold"])
    )

    return AutoencoderBundle(
        model=model,
        preprocessor=preprocessor,
        threshold=threshold,
        threshold_key=threshold_key,
        input_dim=input_dim,
    )


def score_autoencoder(
    bundle: AutoencoderBundle, row_df: pd.DataFrame
) -> tuple[float, bool]:
    """Compute reconstruction MSE and binary anomaly flag for a single/batch DataFrame."""
    aligned = row_df[FEATURES]
    transformed = bundle.preprocessor.transform(aligned)
    tensor = torch.tensor(transformed, dtype=torch.float32)
    bundle.model.eval()
    with torch.no_grad():
        recon = bundle.model(tensor)
        mse = float(torch.mean((recon - tensor) ** 2, dim=1).item())
    return round(mse, 6), mse > bundle.threshold
