"""Train and evaluate a Zeek-native binary Random Forest classifier (Benign vs. Malicious)."""

from dataclasses import asdict, dataclass
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score

from ml.zeek.preprocessing import (
    ZEEK_FLOW_FEATURE_COLUMNS,
    ZEEK_ML_SCHEMA_VERSION,
    build_zeek_preprocessor,
)


@dataclass(frozen=True)
class ZeekRFConfig:
    """Reproducible Random Forest training hyperparameters."""

    n_estimators: int = 150
    max_depth: int | None = 24
    min_samples_leaf: int = 3
    class_weight: str = "balanced_subsample"
    random_state: int = 42
    n_jobs: int = -1


def compute_binary_metrics(
    y_true: np.ndarray,
    y_score: np.ndarray,
    *,
    threshold: float = 0.5,
) -> dict[str, Any]:
    """Compute binary classification metrics cleanly, handling single-class subsets without NaN/div0."""
    y_true_arr = np.asarray(y_true, dtype=int)
    y_score_arr = np.asarray(y_score, dtype=float)
    y_pred = (y_score_arr >= threshold).astype(int)

    tn, fp, fn, tp = (int(x) for x in confusion_matrix(y_true_arr, y_pred, labels=[0, 1]).ravel())
    total = tn + fp + fn + tp
    benign_total = tn + fp
    malicious_total = tp + fn

    accuracy = (tp + tn) / total if total > 0 else None
    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / malicious_total if malicious_total > 0 else None
    f1 = (
        (2.0 * precision * recall / (precision + recall))
        if (precision is not None and recall is not None and (precision + recall) > 0)
        else (0.0 if (precision is not None and recall is not None) else None)
    )
    fpr = fp / benign_total if benign_total > 0 else None
    fnr = fn / malicious_total if malicious_total > 0 else None

    if len(np.unique(y_true_arr)) >= 2:
        roc_auc: float | None = float(roc_auc_score(y_true_arr, y_score_arr))
        pr_auc: float | None = float(average_precision_score(y_true_arr, y_score_arr))
    else:
        roc_auc = None
        pr_auc = None

    return {
        "support": {"total": total, "benign": benign_total, "malicious": malicious_total},
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "accuracy": round(accuracy, 6) if accuracy is not None else None,
        "precision": round(precision, 6) if precision is not None else None,
        "recall": round(recall, 6) if recall is not None else None,
        "f1": round(f1, 6) if f1 is not None else None,
        "fpr": round(fpr, 6) if fpr is not None else None,
        "fnr": round(fnr, 6) if fnr is not None else None,
        "roc_auc": round(roc_auc, 6) if roc_auc is not None else None,
        "pr_auc": round(pr_auc, 6) if pr_auc is not None else None,
    }


def _evaluate_by_scenario(
    df: pd.DataFrame, scores: np.ndarray, *, threshold: float = 0.5
) -> dict[str, dict[str, Any]]:
    out: dict[str, dict[str, Any]] = {}
    for scenario_id, group_idx in df.groupby("scenario_id", sort=True).groups.items():
        idx = list(group_idx)
        pos_mask = df.index.get_indexer(idx)
        out[str(scenario_id)] = compute_binary_metrics(
            df.loc[idx, "binary_label"].to_numpy(dtype=int),
            scores[pos_mask],
            threshold=threshold,
        )
    return out


def train_zeek_random_forest(
    df: pd.DataFrame,
    *,
    artifacts_dir: Path,
    config: ZeekRFConfig | None = None,
) -> dict[str, Any]:
    """Fit train-only preprocessor and Zeek Random Forest, evaluate Val/Test, and save artifacts."""
    cfg = config or ZeekRFConfig()
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    train_df = df[df["split"] == "train"].reset_index(drop=True)
    val_df = df[df["split"] == "val"].reset_index(drop=True)
    test_df = df[df["split"] == "test"].reset_index(drop=True)

    if train_df.empty or test_df.empty:
        raise ValueError("Train and test splits must both be non-empty.")

    feat_cols = list(ZEEK_FLOW_FEATURE_COLUMNS)
    preprocessor = build_zeek_preprocessor(scale_numerics=False)
    X_train = np.asarray(preprocessor.fit_transform(train_df[feat_cols]), dtype=np.float32)
    y_train = train_df["binary_label"].to_numpy(dtype=int)

    model = RandomForestClassifier(
        n_estimators=cfg.n_estimators,
        max_depth=cfg.max_depth,
        min_samples_leaf=cfg.min_samples_leaf,
        class_weight=cfg.class_weight,
        random_state=cfg.random_state,
        n_jobs=cfg.n_jobs,
    )
    model.fit(X_train, y_train)

    X_val = np.asarray(preprocessor.transform(val_df[feat_cols]), dtype=np.float32) if not val_df.empty else np.empty((0, X_train.shape[1]), dtype=np.float32)
    X_test = np.asarray(preprocessor.transform(test_df[feat_cols]), dtype=np.float32)

    train_scores = model.predict_proba(X_train)[:, 1]
    val_scores = model.predict_proba(X_val)[:, 1] if len(val_df) else np.array([], dtype=float)
    test_scores = model.predict_proba(X_test)[:, 1]

    # Sensitivity view: test rows whose exact raw feature vector does NOT appear in train_df
    train_tuples = set(train_df[feat_cols].itertuples(index=False, name=None))
    non_overlap_mask = np.array(
        [row not in train_tuples for row in test_df[feat_cols].itertuples(index=False, name=None)],
        dtype=bool,
    )

    feature_names = [str(n) for n in preprocessor.get_feature_names_out()]
    importances = sorted(
        (
            {"feature": name, "importance": round(float(imp), 6)}
            for name, imp in zip(feature_names, model.feature_importances_)
        ),
        key=lambda item: item["importance"],
        reverse=True,
    )

    model_path = artifacts_dir / "zeek_rf_model.joblib"
    prep_path = artifacts_dir / "zeek_rf_preprocessor.joblib"
    meta_path = artifacts_dir / "zeek_rf_meta.json"
    joblib.dump(model, model_path)
    joblib.dump(preprocessor, prep_path)

    metrics = {
        "model_type": "RandomForestClassifier",
        "schema_version": ZEEK_ML_SCHEMA_VERSION,
        "config": asdict(cfg),
        "raw_feature_count": len(feat_cols),
        "transformed_feature_count": len(feature_names),
        "transformed_feature_names": feature_names,
        "train_metrics": compute_binary_metrics(y_train, train_scores),
        "val_metrics": compute_binary_metrics(val_df["binary_label"].to_numpy(dtype=int), val_scores) if len(val_df) else None,
        "test_metrics": compute_binary_metrics(test_df["binary_label"].to_numpy(dtype=int), test_scores),
        "test_non_overlapping_sensitivity": (
            compute_binary_metrics(
                test_df.loc[non_overlap_mask, "binary_label"].to_numpy(dtype=int),
                test_scores[non_overlap_mask],
            )
            if non_overlap_mask.any()
            else None
        ),
        "val_per_scenario": _evaluate_by_scenario(val_df, val_scores) if len(val_df) else {},
        "test_per_scenario": _evaluate_by_scenario(test_df, test_scores),
        "top_feature_importances": importances[:25],
        "artifacts": {
            "model_path": str(model_path),
            "preprocessor_path": str(prep_path),
            "meta_path": str(meta_path),
        },
    }
    meta_path.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    return metrics
