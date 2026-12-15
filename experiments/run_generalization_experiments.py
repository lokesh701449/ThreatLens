"""Isolated Phase 2.1 ML generalization experiments using KDDTrain+ only.

Compares four models across three KDDTrain+ validation tracks:
  1. iid_stratified: 90/10 stratified split matching ml/train.py.
  2. subtype_option_a: Subtype-aware split holding out back, teardrop, pod, nmap,
     guess_passwd, warezmaster, imap, multihop, rootkit, perl (plus 10% normal).
  3. subtype_option_b: Severe R2L shift holding out warezclient (890 rows) instead
     of the smaller R2L subtypes, leaving 105 R2L rows in training.

KDDTest+ is never loaded, evaluated, or tuned against in this script.
"""

from dataclasses import dataclass
import json
import platform
import time
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import sklearn
from sklearn.calibration import CalibratedClassifierCV
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import ExtraTreesClassifier, RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    classification_report,
    confusion_matrix,
    log_loss,
    precision_recall_fscore_support,
)
from sklearn.model_selection import StratifiedKFold, train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder

from ml.schema import (
    ALL_COLUMNS,
    CATEGORICAL,
    CLASSES,
    FEATURES,
    NUMERIC,
    map_labels,
)

RANDOM_STATE = 42
BLOCK_THRESHOLD = 0.95
FLAG_THRESHOLD = 0.70

TRAIN_FILE = Path("data/KDDTrain+.txt")
RESULTS_DIR = Path("experiments/results")


@dataclass(frozen=True)
class TrackSpec:
    """Definition of a KDDTrain+-only validation split."""

    name: str
    description: str
    held_out_subtypes: dict[str, list[str]]


OPTION_A_SUBTYPES: dict[str, list[str]] = {
    "DoS": ["back", "teardrop", "pod"],
    "Probe": ["nmap"],
    "R2L": ["guess_passwd", "warezmaster", "imap", "multihop"],
    "U2R": ["rootkit", "perl"],
}

OPTION_B_SUBTYPES: dict[str, list[str]] = {
    "DoS": ["back", "teardrop", "pod"],
    "Probe": ["nmap"],
    "R2L": ["warezclient"],
    "U2R": ["rootkit", "perl"],
}


def load_train_only() -> tuple[pd.DataFrame, pd.Series, pd.Series]:
    """Load KDDTrain+.txt only, preserving raw attack subtype labels."""
    df = pd.read_csv(TRAIN_FILE, header=None, names=ALL_COLUMNS)
    df = df.drop(columns=["difficulty"])
    X = df[FEATURES].copy()
    raw_subtypes = df["label"].astype(str).str.strip()
    y = map_labels(raw_subtypes)
    return X, y, raw_subtypes


def make_preprocessor() -> ColumnTransformer:
    """Create the contracted ColumnTransformer (OHE categorical + numeric passthrough)."""
    return ColumnTransformer(
        transformers=[
            ("cat", OneHotEncoder(handle_unknown="ignore"), CATEGORICAL),
            ("num", "passthrough", NUMERIC),
        ]
    )


def build_models() -> list[tuple[str, str, Pipeline]]:
    """Return the four approved model pipelines using fixed random seeds."""
    baseline_rf = RandomForestClassifier(
        n_estimators=150,
        class_weight="balanced",
        n_jobs=-1,
        random_state=RANDOM_STATE,
    )
    regularized_rf = RandomForestClassifier(
        n_estimators=150,
        max_depth=20,
        min_samples_leaf=5,
        class_weight="balanced",
        n_jobs=-1,
        random_state=RANDOM_STATE,
    )
    extra_trees = ExtraTreesClassifier(
        n_estimators=150,
        class_weight="balanced",
        n_jobs=-1,
        random_state=RANDOM_STATE,
    )
    calibrated_rf = CalibratedClassifierCV(
        estimator=RandomForestClassifier(
            n_estimators=150,
            class_weight="balanced",
            n_jobs=-1,
            random_state=RANDOM_STATE,
        ),
        method="sigmoid",
        cv=StratifiedKFold(n_splits=3, shuffle=True, random_state=RANDOM_STATE),
        n_jobs=-1,
    )

    return [
        ("baseline_rf", "Baseline Random Forest", Pipeline([("preprocessor", make_preprocessor()), ("classifier", baseline_rf)])),
        ("regularized_rf", "Regularized Random Forest (max_depth=20, min_samples_leaf=5)", Pipeline([("preprocessor", make_preprocessor()), ("classifier", regularized_rf)])),
        ("extra_trees", "ExtraTreesClassifier", Pipeline([("preprocessor", make_preprocessor()), ("classifier", extra_trees)])),
        ("calibrated_rf", "Sigmoid-Calibrated Random Forest (cv=3)", Pipeline([("preprocessor", make_preprocessor()), ("classifier", calibrated_rf)])),
    ]


def build_splits(
    X: pd.DataFrame, y: pd.Series, raw_subtypes: pd.Series
) -> list[tuple[TrackSpec, pd.DataFrame, pd.DataFrame, pd.Series, pd.Series, pd.Series, pd.Series]]:
    """Build identical train/validation splits for all three tracks."""
    # Track 1: 90/10 IID stratified split matching ml/train.py.
    X_tr_iid, X_va_iid, y_tr_iid, y_va_iid, s_tr_iid, s_va_iid = train_test_split(
        X, y, raw_subtypes, test_size=0.10, stratify=y, random_state=RANDOM_STATE
    )
    iid_spec = TrackSpec(
        name="iid_stratified",
        description="90/10 stratified random split on KDDTrain+ (IID baseline)",
        held_out_subtypes={},
    )

    # Normal split shared across Option A and Option B (90% train / 10% val).
    normal_idx = raw_subtypes[raw_subtypes == "normal"].index
    norm_train_idx, norm_val_idx = train_test_split(
        normal_idx, test_size=0.10, random_state=RANDOM_STATE
    )
    norm_val_set = set(norm_val_idx.tolist())

    tracks = [
        (iid_spec, X_tr_iid, X_va_iid, y_tr_iid, y_va_iid, s_tr_iid, s_va_iid),
    ]

    for spec in (
        TrackSpec(
            name="subtype_option_a",
            description="Primary subtype-generalization track (holds out unseen DoS/Probe/R2L/U2R subtypes; keeps warezclient in training)",
            held_out_subtypes=OPTION_A_SUBTYPES,
        ),
        TrackSpec(
            name="subtype_option_b",
            description="Severe R2L distribution-shift stress test (holds out warezclient=890 from R2L training)",
            held_out_subtypes=OPTION_B_SUBTYPES,
        ),
    ):
        held_out_names = {
            name for names in spec.held_out_subtypes.values() for name in names
        }
        is_val = raw_subtypes.isin(held_out_names) | raw_subtypes.index.isin(norm_val_set)
        is_train = ~is_val
        tracks.append(
            (
                spec,
                X.loc[is_train],
                X.loc[is_val],
                y.loc[is_train],
                y.loc[is_val],
                raw_subtypes.loc[is_train],
                raw_subtypes.loc[is_val],
            )
        )

    return tracks


def verify_split_coverage(
    spec: TrackSpec, y_train: pd.Series, y_val: pd.Series
) -> dict[str, Any]:
    """Verify all five classes are present in both train and validation splits."""
    train_counts = {c: int((y_train == c).sum()) for c in CLASSES}
    val_counts = {c: int((y_val == c).sum()) for c in CLASSES}
    missing_train = [c for c, n in train_counts.items() if n == 0]
    missing_val = [c for c, n in val_counts.items() if n == 0]

    print(f"\n--- Split Verification: {spec.name} ---")
    print(f"Description: {spec.description}")
    print(f"Train rows: {len(y_train):,} | Class counts: {train_counts}")
    print(f"Val rows:   {len(y_val):,} | Class counts: {val_counts}")
    if missing_train or missing_val:
        print(f"WARNING - Absent classes: train={missing_train}, val={missing_val}")
    else:
        print("Coverage check: All 5 classes present in both train and validation splits.")

    return {
        "train_total": int(len(y_train)),
        "val_total": int(len(y_val)),
        "train_counts": train_counts,
        "val_counts": val_counts,
        "missing_in_train": missing_train,
        "missing_in_val": missing_val,
    }


def summarize_confidences(values: np.ndarray) -> dict[str, float | int | None]:
    """Compute descriptive statistics for an array of confidence scores."""
    if len(values) == 0:
        return {"count": 0, "mean": None, "median": None, "p10": None, "p25": None, "p75": None, "p90": None, "min": None, "max": None}
    return {
        "count": int(len(values)),
        "mean": round(float(np.mean(values)), 6),
        "median": round(float(np.median(values)), 6),
        "p10": round(float(np.percentile(values, 10)), 6),
        "p25": round(float(np.percentile(values, 25)), 6),
        "p75": round(float(np.percentile(values, 75)), 6),
        "p90": round(float(np.percentile(values, 90)), 6),
        "min": round(float(np.min(values)), 6),
        "max": round(float(np.max(values)), 6),
    }


def evaluate_model(
    pipeline: Pipeline,
    X_val: pd.DataFrame,
    y_val: pd.Series,
    fit_seconds: float,
) -> dict[str, Any]:
    """Evaluate a fitted pipeline on a validation split."""
    t0 = time.perf_counter()
    probs = pipeline.predict_proba(X_val)
    predict_seconds = round(time.perf_counter() - t0, 4)

    pipe_classes = list(pipeline.classes_)
    best_idx = np.argmax(probs, axis=1)
    y_pred = np.array([pipe_classes[i] for i in best_idx])
    confs = probs[np.arange(len(X_val)), best_idx]

    # 5-class metrics
    acc_5 = round(float(accuracy_score(y_val, y_pred)), 6)
    cm = confusion_matrix(y_val, y_pred, labels=CLASSES)
    report = classification_report(
        y_val, y_pred, labels=CLASSES, output_dict=True, zero_division=0
    )
    per_class = {
        cls: {
            "precision": round(float(report[cls]["precision"]), 6),
            "recall": round(float(report[cls]["recall"]), 6),
            "f1": round(float(report[cls]["f1-score"]), 6),
            "support": int(report[cls]["support"]),
        }
        for cls in CLASSES
    }

    # Binary metrics (positive = any attack)
    y_true_bin = (y_val.values != "Normal").astype(int)
    y_pred_bin = (y_pred != "Normal").astype(int)
    bin_acc = round(float(accuracy_score(y_true_bin, y_pred_bin)), 6)
    bin_p, bin_r, bin_f1, _ = precision_recall_fscore_support(
        y_true_bin, y_pred_bin, average="binary", pos_label=1, zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[0, 1]).ravel()
    fpr = round(float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0, 6)

    # Probability quality: log loss & Brier score (multiclass + binary attack-vs-normal)
    normal_idx = pipe_classes.index("Normal")
    p_attack = np.clip(1.0 - probs[:, normal_idx], 0.0, 1.0)
    y_onehot = np.zeros_like(probs)
    class_to_idx = {c: i for i, c in enumerate(pipe_classes)}
    for row_i, true_lbl in enumerate(y_val.values):
        y_onehot[row_i, class_to_idx[true_lbl]] = 1.0

    multiclass_brier = round(
        float(np.mean(np.sum((probs - y_onehot) ** 2, axis=1))), 6
    )
    binary_brier = round(float(brier_score_loss(y_true_bin, p_attack)), 6)
    multiclass_logloss = round(
        float(log_loss(y_val, probs, labels=pipe_classes)), 6
    )
    binary_logloss = round(
        float(log_loss(y_true_bin, p_attack, labels=[0, 1])), 6
    )

    # Confidence distribution & policy action breakdown
    norm_mask = y_val.values == "Normal"
    atk_mask = ~norm_mask
    fp_mask = norm_mask & (y_pred != "Normal")
    err_mask = y_pred != y_val.values

    normal_fp_blocked_095 = int((fp_mask & (confs >= BLOCK_THRESHOLD)).sum())
    normal_fp_flagged_070 = int(
        (fp_mask & (confs >= FLAG_THRESHOLD) & (confs < BLOCK_THRESHOLD)).sum()
    )
    normal_fp_logged = int((fp_mask & (confs < FLAG_THRESHOLD)).sum())

    atk_tp_mask = atk_mask & (y_pred != "Normal")
    atk_blocked_095 = int((atk_tp_mask & (confs >= BLOCK_THRESHOLD)).sum())
    atk_flagged_070 = int(
        (atk_tp_mask & (confs >= FLAG_THRESHOLD) & (confs < BLOCK_THRESHOLD)).sum()
    )
    atk_logged = int((atk_tp_mask & (confs < FLAG_THRESHOLD)).sum())
    atk_missed_allowed = int((atk_mask & (y_pred == "Normal")).sum())

    return {
        "fit_seconds": fit_seconds,
        "predict_seconds": predict_seconds,
        "accuracy_5class": acc_5,
        "binary": {
            "accuracy": bin_acc,
            "precision": round(float(bin_p), 6),
            "recall": round(float(bin_r), 6),
            "f1": round(float(bin_f1), 6),
            "false_positive_rate": fpr,
            "tn": int(tn),
            "fp": int(fp),
            "fn": int(fn),
            "tp": int(tp),
        },
        "per_class": per_class,
        "confusion_matrix": {"labels": CLASSES, "matrix": cm.tolist()},
        "probability_quality": {
            "multiclass_brier": multiclass_brier,
            "binary_brier": binary_brier,
            "multiclass_log_loss": multiclass_logloss,
            "binary_log_loss": binary_logloss,
        },
        "confidence_distribution": {
            "all_predictions": summarize_confidences(confs),
            "misclassified": summarize_confidences(confs[err_mask]),
            "normal_false_positives": summarize_confidences(confs[fp_mask]),
            "true_attack_detections": summarize_confidences(confs[atk_tp_mask]),
        },
        "policy_impact": {
            "normal_total": int(norm_mask.sum()),
            "normal_allowed": int((norm_mask & (y_pred == "Normal")).sum()),
            "normal_fp_logged": normal_fp_logged,
            "normal_fp_flagged_070_095": normal_fp_flagged_070,
            "normal_fp_blocked_095_plus": normal_fp_blocked_095,
            "normal_fp_block_rate": round(
                normal_fp_blocked_095 / max(1, int(norm_mask.sum())), 6
            ),
            "attack_total": int(atk_mask.sum()),
            "attack_missed_allowed": atk_missed_allowed,
            "attack_logged": atk_logged,
            "attack_flagged_070_095": atk_flagged_070,
            "attack_blocked_095_plus": atk_blocked_095,
        },
    }


def main() -> None:
    """Run all three validation tracks across all four models and save outputs."""
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)

    print("Loading KDDTrain+.txt only (KDDTest+ untouched)...")
    X, y, raw_subtypes = load_train_only()
    tracks = build_splits(X, y, raw_subtypes)

    results: dict[str, Any] = {
        "random_state": RANDOM_STATE,
        "thresholds": {"block": BLOCK_THRESHOLD, "flag": FLAG_THRESHOLD},
        "library_versions": {
            "python": platform.python_version(),
            "scikit-learn": sklearn.__version__,
            "pandas": pd.__version__,
            "numpy": np.__version__,
        },
        "tracks": {},
    }

    for spec, X_tr, X_va, y_tr, y_va, _, s_va in tracks:
        coverage = verify_split_coverage(spec, y_tr, y_va)
        if coverage["missing_in_train"] or coverage["missing_in_val"]:
            raise RuntimeError(
                f"Track {spec.name} is missing classes: {coverage}"
            )

        track_data: dict[str, Any] = {
            "description": spec.description,
            "held_out_subtypes": spec.held_out_subtypes,
            "val_subtype_counts": {
                k: int(v) for k, v in s_va.value_counts().to_dict().items()
            },
            "coverage": coverage,
            "models": {},
        }

        print(f"\n=== Running Track: {spec.name} ===")
        print(
            f"{'Model':<20} {'5-Acc':>7} {'BinP':>7} {'BinR':>7} {'BinF1':>7} "
            f"{'FPR':>7} {'FP>=.95':>7} {'BrierMC':>8} {'LogLossMC':>10}"
        )

        for model_key, model_label, pipeline in build_models():
            t0 = time.perf_counter()
            pipeline.fit(X_tr, y_tr)
            fit_seconds = round(time.perf_counter() - t0, 2)

            metrics = evaluate_model(pipeline, X_va, y_va, fit_seconds)
            metrics["label"] = model_label
            track_data["models"][model_key] = metrics

            b = metrics["binary"]
            pq = metrics["probability_quality"]
            pi = metrics["policy_impact"]
            print(
                f"{model_key:<20} {metrics['accuracy_5class']:>7.4f} "
                f"{b['precision']:>7.4f} {b['recall']:>7.4f} {b['f1']:>7.4f} "
                f"{b['false_positive_rate']:>7.4f} {pi['normal_fp_blocked_095_plus']:>7d} "
                f"{pq['multiclass_brier']:>8.5f} {pq['multiclass_log_loss']:>10.5f}"
            )

        results["tracks"][spec.name] = track_data

    out_json = RESULTS_DIR / "experiment_metrics.json"
    out_json.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(f"\nSaved full metrics JSON to {out_json}")


if __name__ == "__main__":
    main()
