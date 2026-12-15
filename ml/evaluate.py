"""Offline, read-only evaluation of ThreatLens RF, Autoencoder, and Hybrid engine on KDDTest+.

Strictly loads existing frozen production artifacts without retraining, without
modifying model artifacts or thresholds, and without writing to SQLite.
Saves JSON and Markdown outputs separately under experiments/results/.
"""

from __future__ import annotations

import json
from pathlib import Path
import time
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
import torch

from backend.hybrid import evaluate_hybrid
from backend.policy import BLOCK_THRESHOLD, FLAG_THRESHOLD, decide
from ml.autoencoder import (
    AutoencoderBundle,
    RANDOM_STATE,
    load_autoencoder_bundle,
    score_autoencoder,
)
from ml.schema import ALL_COLUMNS, ATTACK_TO_CLASS, CLASSES, FEATURES, map_labels

TRAIN_FILE = Path("data/KDDTrain+.txt")
TEST_FILE = Path("data/KDDTest+.txt")
RF_MODEL_PATH = Path("ml/artifacts/model.joblib")
RESULTS_DIR = Path("experiments/results")
JSON_OUTPUT_PATH = RESULTS_DIR / "kddtest_production_evaluation.json"
REPORT_OUTPUT_PATH = RESULTS_DIR / "kddtest_production_evaluation_report.md"

AE_THRESHOLDS: dict[str, float] = {
    "p90": 0.064866,
    "p95": 0.119902,
    "p97_5": 0.210598,
    "p99": 0.422883,
}


def load_raw_dataset(filepath: Path) -> tuple[pd.DataFrame, pd.Series, pd.Series]:
    """Load NSL-KDD .txt returning (X_features, mapped_classes, raw_subtypes)."""
    df = pd.read_csv(filepath, header=None, names=ALL_COLUMNS)
    df = df.drop(columns=["difficulty"])
    X = df[FEATURES].copy()
    raw_subtypes = df["label"].astype(str).str.strip()
    y = map_labels(raw_subtypes)
    return X, y, raw_subtypes


def compute_binary_metrics(
    y_true_bin: np.ndarray, y_pred_bin: np.ndarray
) -> dict[str, Any]:
    """Compute Accuracy, Precision, Recall, F1, FPR, FNR, and confusion matrix."""
    acc = float(accuracy_score(y_true_bin, y_pred_bin))
    precision, recall, f1, _ = precision_recall_fscore_support(
        y_true_bin, y_pred_bin, average="binary", pos_label=1, zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(
        y_true_bin, y_pred_bin, labels=[0, 1]
    ).ravel()
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0
    fnr = float(fn / (fn + tp)) if (fn + tp) > 0 else 0.0
    return {
        "accuracy": round(acc, 6),
        "precision": round(float(precision), 6),
        "recall": round(float(recall), 6),
        "f1": round(float(f1), 6),
        "fpr": round(fpr, 6),
        "fnr": round(fnr, 6),
        "tn": int(tn),
        "fp": int(fp),
        "fn": int(fn),
        "tp": int(tp),
        "confusion_matrix_labels": ["Normal (0)", "Attack (1)"],
        "confusion_matrix": [[int(tn), int(fp)], [int(fn), int(tp)]],
    }


def score_autoencoder_batch(
    bundle: AutoencoderBundle, df: pd.DataFrame, batch_size: int = 1024
) -> np.ndarray:
    """Compute per-row MSE reconstruction errors cleanly in vectorized CPU batches."""
    aligned = df[FEATURES]
    transformed = bundle.preprocessor.transform(aligned)
    tensor = torch.tensor(transformed, dtype=torch.float32)
    bundle.model.eval()
    errors: list[np.ndarray] = []
    with torch.no_grad():
        for start in range(0, len(tensor), batch_size):
            batch = tensor[start : start + batch_size]
            recon = bundle.model(batch)
            mse = torch.mean((recon - batch) ** 2, dim=1)
            errors.append(mse.cpu().numpy())
    return np.concatenate(errors, axis=0)


def verify_ae_batch_parity(
    bundle: AutoencoderBundle, X_test: pd.DataFrame, batch_mse: np.ndarray
) -> dict[str, Any]:
    """Verify vectorized AE batch scores match single-row score_autoencoder()."""
    sample_indices = list(range(min(25, len(X_test))))
    if len(X_test) > 1000:
        sample_indices.extend([500, 1000, 5000, 10000, 15000, 20000, len(X_test) - 1])
    sample_indices = sorted(set(i for i in sample_indices if 0 <= i < len(X_test)))

    max_abs_diff = 0.0
    for idx in sample_indices:
        single_mse, _ = score_autoencoder(bundle, X_test.iloc[idx : idx + 1])
        batch_val = round(float(batch_mse[idx]), 6)
        diff = abs(single_mse - batch_val)
        if diff > max_abs_diff:
            max_abs_diff = diff

    passed = max_abs_diff <= 1e-6
    if not passed:
        raise RuntimeError(
            f"Autoencoder batch parity mismatch: max_abs_diff={max_abs_diff}"
        )
    return {
        "passed": passed,
        "samples_checked": len(sample_indices),
        "max_abs_diff": round(max_abs_diff, 8),
    }


def verify_calibration_percentiles(
    bundle: AutoencoderBundle, X_train: pd.DataFrame, y_train: pd.Series
) -> dict[str, float]:
    """Read-only check confirming p90/p95/p97_5/p99 on held-out Normal calibration rows."""
    X_tr, _, y_tr, _ = train_test_split(
        X_train,
        y_train,
        test_size=0.10,
        stratify=y_train,
        random_state=RANDOM_STATE,
    )
    X_tr_normal = X_tr.loc[y_tr == "Normal"]
    _, X_hold = train_test_split(
        X_tr_normal, test_size=0.20, random_state=RANDOM_STATE
    )
    _, X_thresh = train_test_split(X_hold, test_size=0.50, random_state=RANDOM_STATE)
    cal_mse = score_autoencoder_batch(bundle, X_thresh)
    return {
        "calibration_normal_rows": int(len(X_thresh)),
        "p90": round(float(np.percentile(cal_mse, 90.0)), 6),
        "p95": round(float(np.percentile(cal_mse, 95.0)), 6),
        "p97_5": round(float(np.percentile(cal_mse, 97.5)), 6),
        "p99": round(float(np.percentile(cal_mse, 99.0)), 6),
    }


def analyze_train_test_overlap(
    X_train: pd.DataFrame,
    y_train: pd.Series,
    X_test: pd.DataFrame,
    y_test: pd.Series,
) -> tuple[dict[str, Any], np.ndarray]:
    """Identify test rows matching any exact 41-feature tuple in KDDTrain+."""
    train_labels_by_tuple: dict[tuple[Any, ...], set[str]] = {}
    for row_tuple, lbl in zip(X_train.itertuples(index=False, name=None), y_train):
        train_labels_by_tuple.setdefault(row_tuple, set()).add(str(lbl))

    overlap_mask = np.zeros(len(X_test), dtype=bool)
    matching_label_count = 0
    conflicting_label_count = 0

    for idx, (row_tuple, test_lbl) in enumerate(
        zip(X_test.itertuples(index=False, name=None), y_test)
    ):
        train_lbls = train_labels_by_tuple.get(row_tuple)
        if train_lbls is None:
            continue
        overlap_mask[idx] = True
        if str(test_lbl) in train_lbls:
            matching_label_count += 1
        else:
            conflicting_label_count += 1

    summary = {
        "total_test_rows": int(len(X_test)),
        "overlapping_rows": int(overlap_mask.sum()),
        "overlap_fraction": round(float(overlap_mask.mean()), 6),
        "matching_labels": int(matching_label_count),
        "conflicting_labels": int(conflicting_label_count),
        "deduplicated_test_rows": int((~overlap_mask).sum()),
    }
    return summary, overlap_mask


def _group_recall_breakdown(
    y_true: np.ndarray,
    raw_subtypes: np.ndarray,
    known_subtypes: set[str],
    detected_mask: np.ndarray,
) -> dict[str, Any]:
    """Compute per-class, known-vs-unseen subtype, and individual unseen subtype recall."""
    per_class: dict[str, Any] = {}
    for cls in ("DoS", "Probe", "R2L", "U2R"):
        cls_mask = y_true == cls
        support = int(cls_mask.sum())
        detected = int((detected_mask & cls_mask).sum())
        per_class[cls] = {
            "support": support,
            "detected": detected,
            "recall": round(detected / support, 6) if support > 0 else None,
        }

    is_attack = y_true != "Normal"
    is_known_attack = np.array(
        [bool(atk and (sub in known_subtypes)) for atk, sub in zip(is_attack, raw_subtypes)],
        dtype=bool,
    )
    is_unseen_attack = is_attack & (~is_known_attack)

    known_support = int(is_known_attack.sum())
    known_det = int((detected_mask & is_known_attack).sum())
    unseen_support = int(is_unseen_attack.sum())
    unseen_det = int((detected_mask & is_unseen_attack).sum())

    unseen_breakdown: dict[str, Any] = {}
    for subtype in sorted(set(raw_subtypes[is_unseen_attack])):
        sub_mask = raw_subtypes == subtype
        sup = int(sub_mask.sum())
        det = int((detected_mask & sub_mask).sum())
        unseen_breakdown[str(subtype)] = {
            "class": ATTACK_TO_CLASS.get(str(subtype), "Unknown"),
            "support": sup,
            "detected": det,
            "recall": round(det / sup, 6) if sup > 0 else 0.0,
        }

    return {
        "per_attack_class_recall": per_class,
        "known_attack_subtypes": {
            "support": known_support,
            "detected": known_det,
            "recall": round(known_det / known_support, 6) if known_support > 0 else None,
        },
        "unseen_attack_subtypes": {
            "support": unseen_support,
            "detected": unseen_det,
            "recall": round(unseen_det / unseen_support, 6)
            if unseen_support > 0
            else None,
            "by_subtype": unseen_breakdown,
        },
    }


def evaluate_view(
    *,
    view_name: str,
    y_true: np.ndarray,
    raw_subtypes: np.ndarray,
    known_subtypes: set[str],
    rf_labels: np.ndarray,
    rf_confidences: np.ndarray,
    ae_mse: np.ndarray,
) -> dict[str, Any]:
    """Evaluate RF, Autoencoder across 4 thresholds, and Hybrid on one slice."""
    y_true_bin = (y_true != "Normal").astype(int)
    n_rows = int(len(y_true))
    class_counts = {
        cls: int((y_true == cls).sum()) for cls in CLASSES
    }

    # --- 1. Random Forest evaluation ---
    rf_5class_acc = round(float(accuracy_score(y_true, rf_labels)), 6)
    rf_cm = confusion_matrix(y_true, rf_labels, labels=CLASSES)
    rf_report = classification_report(
        y_true, rf_labels, labels=CLASSES, output_dict=True, zero_division=0
    )
    rf_per_class = {}
    for cls in CLASSES:
        rec = float(rf_report[cls]["recall"])
        rf_per_class[cls] = {
            "precision": round(float(rf_report[cls]["precision"]), 6),
            "recall": round(rec, 6),
            "fnr": round(1.0 - rec, 6),
            "f1": round(float(rf_report[cls]["f1-score"]), 6),
            "support": int(rf_report[cls]["support"]),
        }

    rf_pred_bin = (rf_labels != "Normal").astype(int)
    rf_binary = compute_binary_metrics(y_true_bin, rf_pred_bin)

    # Policy tier decisions (pure policy.decide)
    rf_actions = np.array(
        [decide(str(lbl), float(conf))[0] for lbl, conf in zip(rf_labels, rf_confidences)],
        dtype=object,
    )
    rf_tier_counts = {
        act: int((rf_actions == act).sum())
        for act in ("allowed", "logged", "flagged", "blocked")
    }
    rf_alertable_mask = np.isin(rf_actions, ["flagged", "blocked"])
    rf_blocked_mask = rf_actions == "blocked"
    rf_alertable_metrics = compute_binary_metrics(
        y_true_bin, rf_alertable_mask.astype(int)
    )
    rf_block_metrics = compute_binary_metrics(
        y_true_bin, rf_blocked_mask.astype(int)
    )
    rf_subtype_breakdown = _group_recall_breakdown(
        y_true, raw_subtypes, known_subtypes, rf_pred_bin == 1
    )
    rf_alert_subtype_breakdown = _group_recall_breakdown(
        y_true, raw_subtypes, known_subtypes, rf_alertable_mask
    )

    rf_section = {
        "accuracy_5class": rf_5class_acc,
        "confusion_matrix_5class": {"labels": CLASSES, "matrix": rf_cm.tolist()},
        "per_class": rf_per_class,
        "binary_classifier": rf_binary,
        "policy_tiers": rf_tier_counts,
        "policy_alertable_metrics": rf_alertable_metrics,
        "policy_auto_block_metrics": rf_block_metrics,
        "subtype_recall_classifier": rf_subtype_breakdown,
        "subtype_recall_alertable": rf_alert_subtype_breakdown,
    }

    # --- 2. Autoencoder evaluation (threshold-independent + 4 thresholds) ---
    ae_roc_auc = round(float(roc_auc_score(y_true_bin, ae_mse)), 6)
    ae_pr_auc = round(float(average_precision_score(y_true_bin, ae_mse)), 6)

    ae_thresholds_out: dict[str, Any] = {}
    hybrid_thresholds_out: dict[str, Any] = {}

    for key, thresh in AE_THRESHOLDS.items():
        ae_pred_mask = ae_mse > thresh
        ae_bin = compute_binary_metrics(y_true_bin, ae_pred_mask.astype(int))
        ae_subtypes = _group_recall_breakdown(
            y_true, raw_subtypes, known_subtypes, ae_pred_mask
        )
        ae_thresholds_out[key] = {
            "threshold": thresh,
            **ae_bin,
            **ae_subtypes,
        }

        # --- 3. Hybrid evaluation at this threshold ---
        hyb_decisions = [
            evaluate_hybrid(
                rf_label=str(lbl),
                rf_confidence=float(conf),
                anomaly_score=float(mse),
                is_anomalous=bool(mse > thresh),
                ae_threshold=thresh,
                ae_available=True,
                ae_error=None,
                policy_state=None,
            )
            for lbl, conf, mse in zip(rf_labels, rf_confidences, ae_mse)
        ]

        hyb_actions = np.array([d.action for d in hyb_decisions], dtype=object)
        hyb_sources = np.array([d.detection_source for d in hyb_decisions], dtype=object)
        hyb_alert_mask = np.array([d.create_alert for d in hyb_decisions], dtype=bool)
        hyb_block_mask = hyb_actions == "blocked"

        # Critical invariant: AE anomalies NEVER increase automatic blocks.
        if not np.array_equal(hyb_block_mask, rf_blocked_mask):
            raise AssertionError(
                f"Hybrid invariant violated at {key}: automatic blocks differed from RF policy!"
            )

        hyb_alert_metrics = compute_binary_metrics(
            y_true_bin, hyb_alert_mask.astype(int)
        )
        hyb_block_metrics = compute_binary_metrics(
            y_true_bin, hyb_block_mask.astype(int)
        )
        hyb_signal_union_mask = (rf_labels != "Normal") | ae_pred_mask
        hyb_union_metrics = compute_binary_metrics(
            y_true_bin, hyb_signal_union_mask.astype(int)
        )

        # Compare hybrid alerts vs RF-only alerts directly
        incremental_tp = int(
            ((hyb_alert_mask & (~rf_alertable_mask)) & (y_true_bin == 1)).sum()
        )
        incremental_fp = int(
            ((hyb_alert_mask & (~rf_alertable_mask)) & (y_true_bin == 0)).sum()
        )

        hybrid_thresholds_out[key] = {
            "threshold": thresh,
            "auto_block_invariant_verified": True,
            "outcome_by_source": {
                src: int((hyb_sources == src).sum())
                for src in ("none", "Autoencoder", "Random Forest", "Both")
            },
            "outcome_by_action": {
                act: int((hyb_actions == act).sum())
                for act in ("allowed", "logged", "flagged", "blocked")
            },
            "actionable_alert_metrics": hyb_alert_metrics,
            "automatic_block_metrics": hyb_block_metrics,
            "raw_signal_union_metrics": hyb_union_metrics,
            "delta_vs_rf_only_alerts": {
                "rf_only_tp": rf_alertable_metrics["tp"],
                "hybrid_tp": hyb_alert_metrics["tp"],
                "incremental_attack_alerts_tp": incremental_tp,
                "rf_only_fp": rf_alertable_metrics["fp"],
                "hybrid_fp": hyb_alert_metrics["fp"],
                "incremental_false_alerts_fp": incremental_fp,
                "rf_only_alert_recall": rf_alertable_metrics["recall"],
                "hybrid_alert_recall": hyb_alert_metrics["recall"],
                "rf_only_alert_fpr": rf_alertable_metrics["fpr"],
                "hybrid_alert_fpr": hyb_alert_metrics["fpr"],
            },
            "subtype_recall_actionable_alerts": _group_recall_breakdown(
                y_true, raw_subtypes, known_subtypes, hyb_alert_mask
            ),
        }

    return {
        "view": view_name,
        "row_count": n_rows,
        "class_distribution": class_counts,
        "random_forest": rf_section,
        "autoencoder": {
            "roc_auc": ae_roc_auc,
            "pr_auc": ae_pr_auc,
            "thresholds": ae_thresholds_out,
        },
        "hybrid": {
            "thresholds": hybrid_thresholds_out,
        },
    }


def _fmt_pct(val: float | None) -> str:
    return f"{val * 100:.2f}%" if val is not None else "N/A"


def render_markdown_report(payload: dict[str, Any]) -> str:
    """Render concise Markdown evaluation report from verified metrics dict."""
    full = payload["views"]["full_kddtest"]
    dedup = payload["views"]["deduplicated_kddtest"]
    ov = payload["overlap_analysis"]
    cal = payload["calibration_verification"]
    parity = payload["ae_parity_verification"]

    rf = full["random_forest"]
    ae = full["autoencoder"]
    hyb = full["hybrid"]

    lines: list[str] = [
        "# ThreatLens Phase 1 Task 2 — Offline KDDTest+ Model Evaluation",
        "",
        "> **Read-Only Evaluation:** Evaluated strictly on frozen production artifacts (`ml/artifacts/model.joblib`, `autoencoder.pt`, `autoencoder_preprocessor.pkl`, `autoencoder_meta.json`) without retraining, changing thresholds (`0.210598`), splitting/refitting on `KDDTest+`, or modifying SQLite.",
        "",
        "## 1. Dataset Integrity, Calibration Verification & Parity",
        f"- **Complete `KDDTest+` rows:** `{full['row_count']:,}` (`Normal={full['class_distribution']['Normal']:,}`, `DoS={full['class_distribution']['DoS']:,}`, `Probe={full['class_distribution']['Probe']:,}`, `R2L={full['class_distribution']['R2L']:,}`, `U2R={full['class_distribution']['U2R']:,}`)",
        f"- **Exact 41-feature overlap with `KDDTrain+`:** `{ov['overlapping_rows']:,}` rows (`{_fmt_pct(ov['overlap_fraction'])}`): `{ov['matching_labels']:,}` matching labels, `{ov['conflicting_labels']:,}` conflicting labels; non-overlapping deduplicated view = `{ov['deduplicated_test_rows']:,}` rows.",
        f"- **AE calibration check (`{cal['calibration_normal_rows']:,}` held-out Normal rows from `KDDTrain+`):** `p90={cal['p90']}`, `p95={cal['p95']}`, `p97_5={cal['p97_5']}`, `p99={cal['p99']}`.",
        f"- **AE batch-vs-single parity:** `{parity['passed']}` across `{parity['samples_checked']}` samples (`max_abs_diff={parity['max_abs_diff']}`).",
        "",
        "## 2. Random Forest Evaluation (`KDDTest+` Full View)",
        f"- **5-Class Accuracy:** `{rf['accuracy_5class']:.4f}` ({_fmt_pct(rf['accuracy_5class'])})",
        f"- **Binary Classifier (Attack vs Normal):** Accuracy `{rf['binary_classifier']['accuracy']:.4f}`, Precision `{rf['binary_classifier']['precision']:.4f}`, Recall `{rf['binary_classifier']['recall']:.4f}`, F1 `{rf['binary_classifier']['f1']:.4f}`, FPR `{rf['binary_classifier']['fpr']:.4f}`, FNR `{rf['binary_classifier']['fnr']:.4f}`",
        f"- **Policy Tiers:** `allowed={rf['policy_tiers']['allowed']:,}`, `logged={rf['policy_tiers']['logged']:,}` (<0.70 conf, no alert), `flagged={rf['policy_tiers']['flagged']:,}` (0.70–<0.95), `blocked={rf['policy_tiers']['blocked']:,}` (>=0.95)",
        f"- **Policy Operating Points:** Alertable Recall = `{_fmt_pct(rf['policy_alertable_metrics']['recall'])}` (FPR `{_fmt_pct(rf['policy_alertable_metrics']['fpr'])}`), Auto-Block Recall = `{_fmt_pct(rf['policy_auto_block_metrics']['recall'])}` (FPR `{_fmt_pct(rf['policy_auto_block_metrics']['fpr'])}`)",
        f"- **Known vs. Unseen Subtypes (Classifier):** Known (`{rf['subtype_recall_classifier']['known_attack_subtypes']['support']:,}` rows) recall = `{_fmt_pct(rf['subtype_recall_classifier']['known_attack_subtypes']['recall'])}`; Unseen 17 subtypes (`{rf['subtype_recall_classifier']['unseen_attack_subtypes']['support']:,}` rows) recall = `{_fmt_pct(rf['subtype_recall_classifier']['unseen_attack_subtypes']['recall'])}`.",
        "",
        "### Per-Class Random Forest Metrics",
        "| Class | Precision | Recall | FNR | F1 | Support |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for cls in CLASSES:
        m = rf["per_class"][cls]
        lines.append(
            f"| {cls} | {m['precision']:.4f} | {m['recall']:.4f} | {m['fnr']:.4f} | {m['f1']:.4f} | {m['support']:,} |"
        )

    lines.extend(
        [
            "",
            "### 5-Class Confusion Matrix (`Rows=True`, `Cols=Predicted`)",
            "| True \\ Pred | Normal | DoS | Probe | R2L | U2R |",
            "|---|---:|---:|---:|---:|---:|",
        ]
    )
    for cls, row_vals in zip(CLASSES, rf["confusion_matrix_5class"]["matrix"]):
        lines.append(
            f"| **{cls}** | {row_vals[0]:,} | {row_vals[1]:,} | {row_vals[2]:,} | {row_vals[3]:,} | {row_vals[4]:,} |"
        )

    lines.extend(
        [
            "",
            f"## 3. Autoencoder Threshold Comparison (`ROC-AUC={ae['roc_auc']:.4f}`, `PR-AUC={ae['pr_auc']:.4f}`)",
            "",
            "| Percentile | Threshold | Acc | Prec | Recall | F1 | FPR | FNR | DoS Rec | Probe Rec | R2L Rec | U2R Rec | Unseen Subtype Rec |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for key in ("p90", "p95", "p97_5", "p99"):
        t = ae["thresholds"][key]
        pc = t["per_attack_class_recall"]
        unseen_rec = t["unseen_attack_subtypes"]["recall"]
        lines.append(
            f"| {key} | {t['threshold']:.6f} | {t['accuracy']:.4f} | {t['precision']:.4f} | {t['recall']:.4f} | {t['f1']:.4f} | {t['fpr']:.4f} | {t['fnr']:.4f} | "
            f"{_fmt_pct(pc['DoS']['recall'])} | {_fmt_pct(pc['Probe']['recall'])} | {_fmt_pct(pc['R2L']['recall'])} | {_fmt_pct(pc['U2R']['recall'])} | {_fmt_pct(unseen_rec)} |"
        )

    lines.extend(
        [
            "",
            "## 4. Hybrid Engine Evaluation (`backend.hybrid.evaluate_hybrid`)",
            "*Random Forest owns automatic blocking (`>= 0.95`); Autoencoder anomalies flag suspicious Normal flows without ever creating automatic blocks (`invariant verified = True` across all thresholds).*",
            "",
            "| AE Threshold | Alert Prec | Alert Rec | Alert F1 | Alert FPR | Alert FNR | +TP vs RF Alerts | +FP vs RF Alerts | Auto-Block Rec | Auto-Block FPR | Sources (`none` / `AE` / `RF` / `Both`) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|",
        ]
    )
    for key in ("p90", "p95", "p97_5", "p99"):
        h = hyb["thresholds"][key]
        al = h["actionable_alert_metrics"]
        bl = h["automatic_block_metrics"]
        dl = h["delta_vs_rf_only_alerts"]
        src = h["outcome_by_source"]
        lines.append(
            f"| {key} ({h['threshold']:.6f}) | {al['precision']:.4f} | {al['recall']:.4f} | {al['f1']:.4f} | {al['fpr']:.4f} | {al['fnr']:.4f} | "
            f"+{dl['incremental_attack_alerts_tp']:,} | +{dl['incremental_false_alerts_fp']:,} | {bl['recall']:.4f} | {bl['fpr']:.4f} | "
            f"{src['none']:,} / {src['Autoencoder']:,} / {src['Random Forest']:,} / {src['Both']:,} |"
        )

    lines.extend(
        [
            "",
            "## 5. Full vs. Deduplicated (`21,880` Rows) Sensitivity Comparison",
            "",
            "| View | Rows | RF 5-Class Acc | RF Binary Rec / FPR | AE `p97.5` Rec / FPR | Hybrid `p97.5` Alert Rec / FPR |",
            "|---|---:|---|---|---|---|",
            f"| **Full `KDDTest+`** | {full['row_count']:,} | {rf['accuracy_5class']:.4f} | {rf['binary_classifier']['recall']:.4f} / {rf['binary_classifier']['fpr']:.4f} | "
            f"{ae['thresholds']['p97_5']['recall']:.4f} / {ae['thresholds']['p97_5']['fpr']:.4f} | "
            f"{hyb['thresholds']['p97_5']['actionable_alert_metrics']['recall']:.4f} / {hyb['thresholds']['p97_5']['actionable_alert_metrics']['fpr']:.4f} |",
            f"| **Deduplicated `KDDTest+`** | {dedup['row_count']:,} | {dedup['random_forest']['accuracy_5class']:.4f} | {dedup['random_forest']['binary_classifier']['recall']:.4f} / {dedup['random_forest']['binary_classifier']['fpr']:.4f} | "
            f"{dedup['autoencoder']['thresholds']['p97_5']['recall']:.4f} / {dedup['autoencoder']['thresholds']['p97_5']['fpr']:.4f} | "
            f"{dedup['hybrid']['thresholds']['p97_5']['actionable_alert_metrics']['recall']:.4f} / {dedup['hybrid']['thresholds']['p97_5']['actionable_alert_metrics']['fpr']:.4f} |",
            "",
            "## 6. Definitions & Limitations",
            "- **RF Classifier vs. Policy Alerts:** Attacks classified by Random Forest with confidence `< 0.70` are recorded as `logged` (`create_alert=False`), explaining the gap between RF classifier recall and RF alertable recall.",
            "- **Incommensurable Scales:** RF `predict_proba` (tree vote fraction) and AE MSE reconstruction error (`>= 0`) are never summed or compared numerically; `evaluate_hybrid()` combines discrete decisions.",
            "- **Auto-Block Safety Invariant:** Verified `hybrid_block_mask == rf_only_blocked_mask` on every row across all four thresholds (`p90`–`p99`).",
        ]
    )
    return "\n".join(lines) + "\n"


def main() -> None:
    if not RF_MODEL_PATH.exists():
        raise FileNotFoundError(f"Random Forest artifact missing at {RF_MODEL_PATH}")
    ae_bundle = load_autoencoder_bundle()
    if ae_bundle is None:
        raise FileNotFoundError("Autoencoder artifacts missing under ml/artifacts/")

    rf_model = joblib.load(RF_MODEL_PATH)

    X_train, y_train, raw_train_subtypes = load_raw_dataset(TRAIN_FILE)
    X_test, y_test, raw_test_subtypes = load_raw_dataset(TEST_FILE)
    known_subtypes = set(raw_train_subtypes.unique())

    cal_check = verify_calibration_percentiles(ae_bundle, X_train, y_train)
    overlap_summary, overlap_mask = analyze_train_test_overlap(
        X_train, y_train, X_test, y_test
    )

    t0 = time.perf_counter()
    rf_probs = rf_model.predict_proba(X_test)
    rf_best_idx = np.argmax(rf_probs, axis=1)
    rf_labels = np.array([str(rf_model.classes_[i]) for i in rf_best_idx], dtype=object)
    rf_confidences = np.array(
        [round(float(rf_probs[r, c]), 6) for r, c in enumerate(rf_best_idx)],
        dtype=float,
    )
    rf_seconds = round(time.perf_counter() - t0, 3)

    t1 = time.perf_counter()
    ae_mse = score_autoencoder_batch(ae_bundle, X_test)
    ae_seconds = round(time.perf_counter() - t1, 3)

    parity_check = verify_ae_batch_parity(ae_bundle, X_test, ae_mse)

    y_test_arr = y_test.to_numpy(dtype=object)
    raw_test_arr = raw_test_subtypes.to_numpy(dtype=object)

    full_view = evaluate_view(
        view_name="full_kddtest",
        y_true=y_test_arr,
        raw_subtypes=raw_test_arr,
        known_subtypes=known_subtypes,
        rf_labels=rf_labels,
        rf_confidences=rf_confidences,
        ae_mse=ae_mse,
    )

    keep_mask = ~overlap_mask
    dedup_view = evaluate_view(
        view_name="deduplicated_kddtest",
        y_true=y_test_arr[keep_mask],
        raw_subtypes=raw_test_arr[keep_mask],
        known_subtypes=known_subtypes,
        rf_labels=rf_labels[keep_mask],
        rf_confidences=rf_confidences[keep_mask],
        ae_mse=ae_mse[keep_mask],
    )

    output = {
        "metadata": {
            "train_dataset": str(TRAIN_FILE),
            "test_dataset": str(TEST_FILE),
            "rf_artifact": str(RF_MODEL_PATH),
            "active_ae_threshold_key": ae_bundle.threshold_key,
            "active_ae_threshold": round(float(ae_bundle.threshold), 6),
            "rf_block_threshold": BLOCK_THRESHOLD,
            "rf_flag_threshold": FLAG_THRESHOLD,
            "rf_batch_seconds": rf_seconds,
            "ae_batch_seconds": ae_seconds,
        },
        "calibration_verification": cal_check,
        "ae_parity_verification": parity_check,
        "overlap_analysis": overlap_summary,
        "views": {
            "full_kddtest": full_view,
            "deduplicated_kddtest": dedup_view,
        },
    }

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    JSON_OUTPUT_PATH.write_text(json.dumps(output, indent=2), encoding="utf-8")
    REPORT_OUTPUT_PATH.write_text(render_markdown_report(output), encoding="utf-8")

    print(f"Saved JSON metrics:   {JSON_OUTPUT_PATH}")
    print(f"Saved Markdown report:{REPORT_OUTPUT_PATH}")
    print(
        f"Full KDDTest+ ({full_view['row_count']} rows) | "
        f"RF 5-class={full_view['random_forest']['accuracy_5class']:.4f} | "
        f"AE ROC-AUC={full_view['autoencoder']['roc_auc']:.4f} | "
        f"AE p97.5 Recall={full_view['autoencoder']['thresholds']['p97_5']['recall']:.4f} FPR={full_view['autoencoder']['thresholds']['p97_5']['fpr']:.4f} | "
        f"Hybrid p97.5 Alert Recall={full_view['hybrid']['thresholds']['p97_5']['actionable_alert_metrics']['recall']:.4f} "
        f"FPR={full_view['hybrid']['thresholds']['p97_5']['actionable_alert_metrics']['fpr']:.4f}"
    )


if __name__ == "__main__":
    main()
