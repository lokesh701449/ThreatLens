"""Isolated UNSW-NB15 (NF-UNSW-NB15-v2) binary classification experiment.

Compares RandomForestClassifier, ExtraTreesClassifier, and a small CPU PyTorch
MLP across three feature configurations:
  - Config A: all 41 non-IP, non-target features
  - Config B: Config A excluding MIN_TTL and MAX_TTL (39 features)
  - Config C: MIN_TTL and MAX_TTL only (2 features)

Designed for an 8 GB RAM CPU-only machine using chunked CSV loading,
feature-hash deduplication to prevent identical feature vectors from leaking
across train and validation splits, compact float32 matrices, and sequential
model execution. Does not modify production ThreatLens code or artifacts.
"""

from __future__ import annotations

import gc
import json
import os
import time
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedShuffleSplit
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from torch.utils.data import DataLoader, TensorDataset

RANDOM_STATE = 42
CHUNK_SIZE = 100_000
TRAIN_SAMPLE_SIZE = 250_000
VAL_FRACTION = 0.20

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CSV_PATH = os.path.join(
    PROJECT_ROOT,
    "data",
    "raw",
    "unsw_nb15",
    "fe6cb615d161452c_MOHANAD_A4706",
    "data",
    "NF-UNSW-NB15-v2.csv",
)
RESULTS_DIR = os.path.join(PROJECT_ROOT, "experiments", "results")

EXCLUDED_ID_COLS = ("IPV4_SRC_ADDR", "IPV4_DST_ADDR")
TARGET_COLS = ("Label", "Attack")
TTL_COLS = ("MIN_TTL", "MAX_TTL")

# Discrete protocol / application codes with manageable cardinality for min-freq OHE
CATEGORICAL_COLS = [
    "PROTOCOL",
    "L7_PROTO",
    "DNS_QUERY_TYPE",
    "FTP_COMMAND_RET_CODE",
]

# Heavy-tailed volume, count, duration, rate, and throughput features
SKEWED_NUMERIC_COLS = [
    "IN_BYTES",
    "OUT_BYTES",
    "IN_PKTS",
    "OUT_PKTS",
    "FLOW_DURATION_MILLISECONDS",
    "DURATION_IN",
    "DURATION_OUT",
    "SRC_TO_DST_SECOND_BYTES",
    "DST_TO_SRC_SECOND_BYTES",
    "RETRANSMITTED_IN_BYTES",
    "RETRANSMITTED_IN_PKTS",
    "RETRANSMITTED_OUT_BYTES",
    "RETRANSMITTED_OUT_PKTS",
    "SRC_TO_DST_AVG_THROUGHPUT",
    "DST_TO_SRC_AVG_THROUGHPUT",
    "NUM_PKTS_UP_TO_128_BYTES",
    "NUM_PKTS_128_TO_256_BYTES",
    "NUM_PKTS_256_TO_512_BYTES",
    "NUM_PKTS_512_TO_1024_BYTES",
    "NUM_PKTS_1024_TO_1514_BYTES",
    "DNS_TTL_ANSWER",
]


def set_seeds(seed: int = RANDOM_STATE) -> None:
    np.random.seed(seed)
    torch.manual_seed(seed)


def load_deduplicated_splits() -> tuple[pd.DataFrame, pd.DataFrame, dict[str, Any]]:
    """Stream CSV in chunks, deduplicate 41-feature records, and split without leakage."""
    t0 = time.perf_counter()
    header = pd.read_csv(CSV_PATH, nrows=0).columns.tolist()
    usable_cols = [
        c for c in header if c not in EXCLUDED_ID_COLS and c not in TARGET_COLS
    ]
    non_ttl_cols = [c for c in usable_cols if c not in TTL_COLS]
    read_cols = usable_cols + list(TARGET_COLS)

    ha_chunks = []
    hb_chunks = []
    y_chunks = []
    total_raw_rows = 0

    for chunk in pd.read_csv(
        CSV_PATH, chunksize=CHUNK_SIZE, usecols=read_cols, low_memory=False
    ):
        total_raw_rows += len(chunk)
        ha_chunks.append(
            pd.util.hash_pandas_object(chunk[usable_cols], index=False).to_numpy(
                dtype=np.uint64
            )
        )
        hb_chunks.append(
            pd.util.hash_pandas_object(chunk[non_ttl_cols], index=False).to_numpy(
                dtype=np.uint64
            )
        )
        y_chunks.append(chunk["Label"].to_numpy(dtype=np.int8))

    ha_all = np.concatenate(ha_chunks)
    hb_all = np.concatenate(hb_chunks)
    y_all = np.concatenate(y_chunks)
    del ha_chunks, hb_chunks, y_chunks
    gc.collect()

    # Keep first occurrence of every unique 41-feature (Config A) vector
    _, first_idx = np.unique(ha_all, return_index=True)
    first_idx.sort()
    del ha_all

    y_uniq = y_all[first_idx]
    hb_uniq = hb_all[first_idx]
    del hb_all, y_all

    sss_outer = StratifiedShuffleSplit(
        n_splits=1, test_size=VAL_FRACTION, random_state=RANDOM_STATE
    )
    pool_pos, val_pos = next(sss_outer.split(np.zeros(len(y_uniq), dtype=np.int8), y_uniq))

    # Remove any validation rows whose 39-feature (Config B) vector also occurs in train pool
    train_hb_set = set(hb_uniq[pool_pos].tolist())
    val_keep_mask = np.array(
        [int(h) not in train_hb_set for h in hb_uniq[val_pos]], dtype=bool
    )
    dropped_config_b_overlap = int((~val_keep_mask).sum())
    val_pos = val_pos[val_keep_mask]
    del train_hb_set, val_keep_mask, hb_uniq

    # Subsample bounded training set from train pool for 8 GB RAM efficiency
    y_pool = y_uniq[pool_pos]
    sss_train = StratifiedShuffleSplit(
        n_splits=1, train_size=TRAIN_SAMPLE_SIZE, random_state=RANDOM_STATE
    )
    sub_idx, _ = next(sss_train.split(np.zeros(len(y_pool), dtype=np.int8), y_pool))
    train_pos = pool_pos[sub_idx]

    train_raw_indices = set(first_idx[train_pos].tolist())
    val_raw_indices = set(first_idx[val_pos].tolist())

    split_meta = {
        "total_raw_rows": int(total_raw_rows),
        "unique_41feat_rows": int(len(first_idx)),
        "train_pool_rows": int(len(pool_pos)),
        "train_sample_rows": int(len(train_pos)),
        "val_rows": int(len(val_pos)),
        "dropped_config_b_overlap": dropped_config_b_overlap,
        "usable_feature_count": len(usable_cols),
        "usable_features": usable_cols,
    }
    del first_idx, pool_pos, val_pos, train_pos, y_uniq, y_pool
    gc.collect()

    # Pass 2: materialize only the selected train and validation rows in memory
    train_frames = []
    val_frames = []
    row_offset = 0
    for chunk in pd.read_csv(
        CSV_PATH, chunksize=CHUNK_SIZE, usecols=read_cols, low_memory=False
    ):
        n = len(chunk)
        chunk_indices = np.arange(row_offset, row_offset + n)
        tr_mask = np.fromiter(
            (idx in train_raw_indices for idx in chunk_indices), dtype=bool, count=n
        )
        va_mask = np.fromiter(
            (idx in val_raw_indices for idx in chunk_indices), dtype=bool, count=n
        )
        if tr_mask.any():
            train_frames.append(chunk.loc[tr_mask].copy())
        if va_mask.any():
            val_frames.append(chunk.loc[va_mask].copy())
        row_offset += n

    df_train = pd.concat(train_frames, ignore_index=True)
    df_val = pd.concat(val_frames, ignore_index=True)
    del train_frames, val_frames
    gc.collect()

    split_meta["train_benign"] = int((df_train["Label"] == 0).sum())
    split_meta["train_attack"] = int((df_train["Label"] == 1).sum())
    split_meta["val_benign"] = int((df_val["Label"] == 0).sum())
    split_meta["val_attack"] = int((df_val["Label"] == 1).sum())
    split_meta["load_seconds"] = round(time.perf_counter() - t0, 2)
    return df_train, df_val, split_meta


def sanitize_features(df: pd.DataFrame, feature_cols: list[str]) -> pd.DataFrame:
    """Apply safe numeric clipping and log1p transforms for skewed columns."""
    out = df[feature_cols].copy()
    for col in feature_cols:
        arr = pd.to_numeric(out[col], errors="coerce").to_numpy(dtype=np.float64)
        arr = np.nan_to_num(arr, nan=0.0, posinf=0.0, neginf=0.0)
        arr = np.maximum(arr, 0.0)
        if col in SKEWED_NUMERIC_COLS:
            arr = np.log1p(arr)
        if col in CATEGORICAL_COLS:
            out[col] = arr.astype(np.int64).astype(str)
        else:
            out[col] = arr.astype(np.float32)
    return out


def build_preprocessor(feature_cols: list[str]) -> ColumnTransformer:
    cat_cols = [c for c in CATEGORICAL_COLS if c in feature_cols]
    num_cols = [c for c in feature_cols if c not in cat_cols]

    transformers = []
    if num_cols:
        transformers.append(("num", StandardScaler(), num_cols))
    if cat_cols:
        transformers.append(
            (
                "cat",
                OneHotEncoder(
                    min_frequency=0.001, handle_unknown="ignore", sparse_output=False
                ),
                cat_cols,
            )
        )
    return ColumnTransformer(transformers=transformers, remainder="drop")


class UNSWBinaryMLP(nn.Module):
    def __init__(self, input_dim: int) -> None:
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(input_dim, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Dropout(0.15),
            nn.Linear(128, 64),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.Dropout(0.15),
            nn.Linear(64, 32),
            nn.ReLU(),
            nn.Linear(32, 1),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x).squeeze(1)


def train_and_eval_dnn(
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_va: np.ndarray,
    y_va: np.ndarray,
    va_attacks: np.ndarray,
) -> dict[str, Any]:
    set_seeds(RANDOM_STATE)
    device = torch.device("cpu")
    t0 = time.perf_counter()

    # 10% internal early-stopping split from training set only
    sss_es = StratifiedShuffleSplit(
        n_splits=1, test_size=0.10, random_state=RANDOM_STATE
    )
    fit_idx, es_idx = next(sss_es.split(X_tr, y_tr))

    X_fit, y_fit = X_tr[fit_idx], y_tr[fit_idx]
    X_es, y_es = X_tr[es_idx], y_tr[es_idx]

    pos_count = float((y_fit == 1).sum())
    neg_count = float((y_fit == 0).sum())
    pos_weight = torch.tensor([neg_count / max(pos_count, 1.0)], dtype=torch.float32)

    train_loader = DataLoader(
        TensorDataset(
            torch.from_numpy(X_fit),
            torch.from_numpy(y_fit.astype(np.float32)),
        ),
        batch_size=1024,
        shuffle=True,
    )
    es_x_tensor = torch.from_numpy(X_es)
    es_y_tensor = torch.from_numpy(y_es.astype(np.float32))

    model = UNSWBinaryMLP(X_tr.shape[1]).to(device)
    criterion = nn.BCEWithLogitsLoss(pos_weight=pos_weight)
    optimizer = torch.optim.Adam(model.parameters(), lr=1e-3, weight_decay=1e-5)

    best_loss = float("inf")
    best_state = None
    best_epoch = 0
    patience = 4
    no_improve = 0
    max_epochs = 20

    for epoch in range(1, max_epochs + 1):
        model.train()
        for bx, by in train_loader:
            optimizer.zero_grad()
            logits = model(bx)
            loss = criterion(logits, by)
            loss.backward()
            optimizer.step()

        model.eval()
        with torch.no_grad():
            es_logits = model(es_x_tensor)
            es_loss = float(criterion(es_logits, es_y_tensor).item())

        if es_loss < best_loss - 1e-4:
            best_loss = es_loss
            best_state = {k: v.clone() for k, v in model.state_dict().items()}
            best_epoch = epoch
            no_improve = 0
        else:
            no_improve += 1
            if no_improve >= patience:
                break

    if best_state is not None:
        model.load_state_dict(best_state)
    train_seconds = time.perf_counter() - t0

    model.eval()
    # Measure single-row latency and full validation inference
    single_row = torch.from_numpy(X_va[:1])
    with torch.no_grad():
        _ = model(single_row)
    t_single = time.perf_counter()
    with torch.no_grad():
        for _ in range(50):
            _ = torch.sigmoid(model(single_row))
    single_row_ms = ((time.perf_counter() - t_single) / 50.0) * 1000.0

    probs = np.empty(len(X_va), dtype=np.float32)
    t_inf = time.perf_counter()
    with torch.no_grad():
        for start in range(0, len(X_va), 8192):
            end = min(start + 8192, len(X_va))
            bx = torch.from_numpy(X_va[start:end])
            probs[start:end] = torch.sigmoid(model(bx)).numpy()
    batch_seconds = time.perf_counter() - t_inf

    metrics = compute_binary_metrics(
        y_true=y_va,
        y_prob=probs,
        va_attacks=va_attacks,
        train_seconds=train_seconds,
        batch_seconds=batch_seconds,
        single_row_ms=single_row_ms,
    )
    metrics["best_epoch"] = best_epoch
    metrics["best_es_loss"] = round(best_loss, 6)
    metrics["pos_weight"] = round(float(pos_weight.item()), 4)
    return metrics


def train_and_eval_sklearn(
    model_name: str,
    clf: Any,
    X_tr: np.ndarray,
    y_tr: np.ndarray,
    X_va: np.ndarray,
    y_va: np.ndarray,
    va_attacks: np.ndarray,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    clf.fit(X_tr, y_tr)
    train_seconds = time.perf_counter() - t0

    single_row = X_va[:1]
    _ = clf.predict_proba(single_row)
    t_single = time.perf_counter()
    for _ in range(20):
        _ = clf.predict_proba(single_row)
    single_row_ms = ((time.perf_counter() - t_single) / 20.0) * 1000.0

    probs = np.empty(len(X_va), dtype=np.float32)
    t_inf = time.perf_counter()
    for start in range(0, len(X_va), 50_000):
        end = min(start + 50_000, len(X_va))
        probs[start:end] = clf.predict_proba(X_va[start:end])[:, 1]
    batch_seconds = time.perf_counter() - t_inf

    return compute_binary_metrics(
        y_true=y_va,
        y_prob=probs,
        va_attacks=va_attacks,
        train_seconds=train_seconds,
        batch_seconds=batch_seconds,
        single_row_ms=single_row_ms,
    )


def compute_binary_metrics(
    y_true: np.ndarray,
    y_prob: np.ndarray,
    va_attacks: np.ndarray,
    train_seconds: float,
    batch_seconds: float,
    single_row_ms: float,
) -> dict[str, Any]:
    y_pred = (y_prob >= 0.5).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp) / float(fp + tn) if (fp + tn) > 0 else 0.0

    per_attack_recall = {}
    for atk in sorted(np.unique(va_attacks)):
        if atk == "Benign":
            continue
        mask = va_attacks == atk
        support = int(mask.sum())
        detected = int((y_pred[mask] == 1).sum())
        per_attack_recall[str(atk)] = {
            "support": support,
            "detected": detected,
            "recall": round(detected / support if support > 0 else 0.0, 6),
        }

    return {
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 6),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 6),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 6),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(y_true, y_prob)), 6),
        "pr_auc": round(float(average_precision_score(y_true, y_prob)), 6),
        "fpr": round(fpr, 6),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "train_seconds": round(train_seconds, 2),
        "inference_batch_seconds": round(batch_seconds, 3),
        "inference_batch_per_row_ms": round((batch_seconds / len(y_true)) * 1000.0, 5),
        "inference_single_row_ms": round(single_row_ms, 4),
        "per_attack_recall": per_attack_recall,
    }


def generate_plots(results: dict[str, Any]) -> None:
    configs = ["config_a_all_non_ip", "config_b_no_ip_no_ttl", "config_c_ttl_only"]
    config_labels = ["Config A\n(All 41 non-IP)", "Config B\n(39, No IP/TTL)", "Config C\n(2, TTL Only)"]
    models = ["random_forest", "extra_trees", "pytorch_mlp"]
    model_labels = ["Random Forest", "ExtraTrees", "PyTorch MLP"]
    colors = ["#2563eb", "#059669", "#d97706"]

    # Plot 1: Recall, FPR, and PR-AUC across feature configs and models
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.8))
    x = np.arange(len(configs))
    width = 0.25

    metric_specs = [
        ("recall", "Attack Recall (Sensitivity)", (0.0, 1.05)),
        ("fpr", "False Positive Rate (Lower is Better)", (0.0, None)),
        ("pr_auc", "Precision-Recall AUC", (0.0, 1.05)),
    ]

    for ax, (metric_key, title, ylim) in zip(axes, metric_specs):
        for i, (m_key, m_lbl, color) in enumerate(zip(models, model_labels, colors)):
            vals = [results["experiments"][c][m_key][metric_key] for c in configs]
            bars = ax.bar(x + (i - 1) * width, vals, width, label=m_lbl, color=color, alpha=0.9)
            for bar, v in zip(bars, vals):
                ax.text(
                    bar.get_x() + bar.get_width() / 2.0,
                    bar.get_height(),
                    f"{v:.3f}",
                    ha="center",
                    va="bottom",
                    fontsize=7.5,
                )
        ax.set_xticks(x)
        ax.set_xticklabels(config_labels, fontsize=8.5)
        ax.set_title(title, fontsize=10, fontweight="bold")
        ax.grid(axis="y", linestyle="--", alpha=0.35)
        if ylim[1] is not None:
            ax.set_ylim(*ylim)
        else:
            ymax = max(
                results["experiments"][c][m][metric_key] for c in configs for m in models
            )
            ax.set_ylim(0.0, max(ymax * 1.25, 0.02))

    axes[0].legend(loc="lower left", fontsize=8)
    fig.suptitle("NF-UNSW-NB15-v2: Feature Configuration & Model Comparison", fontsize=12, fontweight="bold")
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS_DIR, "unsw_feature_model_comparison.png"), dpi=160)
    plt.close(fig)

    # Plot 2: Per-attack subtype recall on Config A vs Config B for Random Forest & MLP
    attacks = [
        a
        for a in results["experiments"]["config_a_all_non_ip"]["random_forest"][
            "per_attack_recall"
        ].keys()
    ]
    fig, ax = plt.subplots(figsize=(12, 5))
    x2 = np.arange(len(attacks))
    series = [
        ("config_a_all_non_ip", "random_forest", "Config A — Random Forest", "#1d4ed8"),
        ("config_b_no_ip_no_ttl", "random_forest", "Config B (No TTL) — Random Forest", "#60a5fa"),
        ("config_a_all_non_ip", "pytorch_mlp", "Config A — PyTorch MLP", "#d97706"),
        ("config_b_no_ip_no_ttl", "pytorch_mlp", "Config B (No TTL) — PyTorch MLP", "#fbbf24"),
    ]
    w2 = 0.2
    for i, (ckey, mkey, label, col) in enumerate(series):
        vals = [
            results["experiments"][ckey][mkey]["per_attack_recall"][a]["recall"]
            for a in attacks
        ]
        ax.bar(x2 + (i - 1.5) * w2, vals, w2, label=label, color=col)

    ax.set_xticks(x2)
    ax.set_xticklabels(attacks, rotation=20, ha="right", fontsize=9)
    ax.set_ylim(0.0, 1.08)
    ax.set_ylabel("Attack Detection Recall")
    ax.set_title("Per-Category Attack Recall: Effect of Removing TTL Features (Config A vs Config B)", fontweight="bold")
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    ax.legend(fontsize=8.5)
    fig.tight_layout()
    fig.savefig(os.path.join(RESULTS_DIR, "unsw_per_attack_recall.png"), dpi=160)
    plt.close(fig)


def main() -> None:
    set_seeds(RANDOM_STATE)
    os.makedirs(RESULTS_DIR, exist_ok=True)

    print("1. Streaming CSV and building leakage-free splits...")
    df_train, df_val, split_meta = load_deduplicated_splits()
    print(
        f"Loaded train={len(df_train):,} (attack={split_meta['train_attack']:,}), "
        f"val={len(df_val):,} (attack={split_meta['val_attack']:,}) "
        f"in {split_meta['load_seconds']}s"
    )

    y_tr = df_train["Label"].to_numpy(dtype=np.int8)
    y_va = df_val["Label"].to_numpy(dtype=np.int8)
    va_attacks = df_val["Attack"].astype(str).to_numpy()

    usable_cols = split_meta["usable_features"]
    configs = {
        "config_a_all_non_ip": usable_cols,
        "config_b_no_ip_no_ttl": [c for c in usable_cols if c not in TTL_COLS],
        "config_c_ttl_only": list(TTL_COLS),
    }

    all_results: dict[str, Any] = {
        "dataset": "NF-UNSW-NB15-v2",
        "random_state": RANDOM_STATE,
        "preprocessing": {
            "excluded_from_all": list(EXCLUDED_ID_COLS) + list(TARGET_COLS),
            "categorical_ohe_min_frequency": 0.001,
            "categorical_columns": CATEGORICAL_COLS,
            "log1p_skewed_columns": SKEWED_NUMERIC_COLS,
            "scaler": "StandardScaler",
        },
        "split": split_meta,
        "experiments": {},
    }

    for cfg_name, feat_cols in configs.items():
        print(f"\n=== Running {cfg_name} ({len(feat_cols)} raw features) ===")
        tr_clean = sanitize_features(df_train, feat_cols)
        va_clean = sanitize_features(df_val, feat_cols)

        pre = build_preprocessor(feat_cols)
        X_tr = pre.fit_transform(tr_clean).astype(np.float32)
        X_va = pre.transform(va_clean).astype(np.float32)
        del tr_clean, va_clean
        gc.collect()
        print(f"  Transformed feature matrix shape: train={X_tr.shape}, val={X_va.shape}")

        cfg_res: dict[str, Any] = {
            "raw_feature_count": len(feat_cols),
            "encoded_feature_dim": int(X_tr.shape[1]),
        }

        print("  -> RandomForestClassifier...")
        rf = RandomForestClassifier(
            n_estimators=100,
            max_depth=24,
            min_samples_leaf=4,
            class_weight="balanced",
            n_jobs=2,
            random_state=RANDOM_STATE,
        )
        cfg_res["random_forest"] = train_and_eval_sklearn(
            "random_forest", rf, X_tr, y_tr, X_va, y_va, va_attacks
        )
        del rf
        gc.collect()

        print("  -> ExtraTreesClassifier...")
        et = ExtraTreesClassifier(
            n_estimators=100,
            max_depth=24,
            min_samples_leaf=4,
            class_weight="balanced",
            n_jobs=2,
            random_state=RANDOM_STATE,
        )
        cfg_res["extra_trees"] = train_and_eval_sklearn(
            "extra_trees", et, X_tr, y_tr, X_va, y_va, va_attacks
        )
        del et
        gc.collect()

        print("  -> PyTorch MLP (CPU)...")
        cfg_res["pytorch_mlp"] = train_and_eval_dnn(
            X_tr, y_tr, X_va, y_va, va_attacks
        )
        del X_tr, X_va
        gc.collect()

        for m in ("random_forest", "extra_trees", "pytorch_mlp"):
            r = cfg_res[m]
            print(
                f"     {m:15s} | Prec={r['precision']:.4f} Rec={r['recall']:.4f} "
                f"F1={r['f1']:.4f} FPR={r['fpr']:.5f} ROC={r['roc_auc']:.4f} "
                f"PR-AUC={r['pr_auc']:.4f} ({r['train_seconds']}s)"
            )

        all_results["experiments"][cfg_name] = cfg_res

    out_json = os.path.join(RESULTS_DIR, "unsw_experiment_metrics.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(all_results, f, indent=2)

    generate_plots(all_results)
    print(f"\nSaved metrics to {out_json}")


if __name__ == "__main__":
    main()
