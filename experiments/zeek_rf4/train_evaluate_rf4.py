"""Train and evaluate experimental RF_4 on the scenario-separated RF_4 dataset.

Strict isolation & validation discipline:
- Excludes the 11 constant/unsupported features identified in rf4_dataset_manifest.json.
- Verifies zero metadata, identifier, port, or label leakage.
- Fits preprocessing and Random Forest strictly on train split with scenario-balanced weights.
- Performs model selection and threshold tuning strictly on validation split
  (worst-scenario benign FPR <= 2%, maximizing macro recall across SYN & non-SYN attacks).
- Evaluates the frozen winner once on untouched test split and compares against RF_3 / RF_7.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.compose import ColumnTransformer
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import FunctionTransformer, OneHotEncoder

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from experiments.zeek_generalization.historical_windows import build_iot23_with_historical_windows  # noqa: E402
from experiments.zeek_generalization.preprocessing_v2 import build_ablation_preprocessor  # noqa: E402
from experiments.zeek_rf4.schema import (  # noqa: E402
    RF4_FEATURE_COLUMNS,
    RF4_FLOW_BOOL_COLS,
    RF4_FLOW_BOUNDED_NUMERIC_COLS,
    RF4_FLOW_CATEGORICAL_COLS,
    RF4_FLOW_FEATURE_COLUMNS,
    RF4_FLOW_NULLABLE_BOOL_COLS,
    RF4_FLOW_SKEWED_NUMERIC_COLS,
    RF4_FORBIDDEN_COLUMNS,
    RF4_METADATA_COLUMNS,
    RF4_SCHEMA_VERSION,
    RF4_WIN_BOOL_COLS,
    RF4_WIN_BOUNDED_NUMERIC_COLS,
    RF4_WIN_SKEWED_NUMERIC_COLS,
    validate_rf4_schema_integrity,
)
from ml.zeek.preprocessing import (  # noqa: E402
    _bool_to_float,
    _nullable_bool_to_ternary_str,
    _safe_log1p_preserve_nan,
    _to_float_array,
)


@dataclass(frozen=True)
class RF4CandidateSpec:
    name: str
    include_host_windows: bool
    n_estimators: int
    max_depth: int | None
    min_samples_leaf: int
    max_features: str | float = "sqrt"
    random_state: int = 42


RF4_CANDIDATES: tuple[RF4CandidateSpec, ...] = (
    RF4CandidateSpec("RF4_depth16_leaf8", True, 200, 16, 8),
    RF4CandidateSpec("RF4_depth20_leaf4", True, 200, 20, 4),
    RF4CandidateSpec("RF4_depth24_leaf3", True, 200, 24, 3),
    RF4CandidateSpec("RF4_flow_only_ablation", False, 200, 20, 4),
)


def load_active_rf4_features(
    manifest_path: Path,
    *,
    include_host_windows: bool = True,
) -> tuple[list[str], list[str]]:
    """Return (active_columns, excluded_unsupported_columns) verified free of forbidden keys."""
    validate_rf4_schema_integrity()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    unsupported = set(manifest.get("unsupported_or_constant_features", []))

    base_pool = list(RF4_FEATURE_COLUMNS if include_host_windows else RF4_FLOW_FEATURE_COLUMNS)
    active = [c for c in base_pool if c not in unsupported]

    forbidden_overlap = set(active) & (RF4_FORBIDDEN_COLUMNS | set(RF4_METADATA_COLUMNS))
    assert not forbidden_overlap, f"Forbidden columns in active RF_4 inputs: {sorted(forbidden_overlap)}"
    return active, sorted(unsupported & set(base_pool))


def build_rf4_preprocessor(
    *,
    active_columns: list[str],
) -> ColumnTransformer:
    """Build train-only preprocessor over active RF_4 features (missingness explicitly preserved)."""
    active_set = set(active_columns)
    cat_cols = [c for c in RF4_FLOW_CATEGORICAL_COLS if c in active_set]
    null_bool_cols = [c for c in RF4_FLOW_NULLABLE_BOOL_COLS if c in active_set]
    bool_cols = [c for c in (RF4_FLOW_BOOL_COLS + RF4_WIN_BOOL_COLS) if c in active_set]
    skewed_cols = [c for c in (RF4_FLOW_SKEWED_NUMERIC_COLS + RF4_WIN_SKEWED_NUMERIC_COLS) if c in active_set]
    bounded_cols = [c for c in (RF4_FLOW_BOUNDED_NUMERIC_COLS + RF4_WIN_BOUNDED_NUMERIC_COLS) if c in active_set]

    covered = set(cat_cols) | set(null_bool_cols) | set(bool_cols) | set(skewed_cols) | set(bounded_cols)
    assert covered == active_set, f"Preprocessor column mismatch: {active_set ^ covered}"

    cat_pipe = Pipeline(
        steps=[
            ("impute", SimpleImputer(strategy="constant", fill_value="unknown")),
            ("ohe", OneHotEncoder(handle_unknown="ignore", sparse_output=False)),
        ]
    )
    nullable_bool_pipe = Pipeline(
        steps=[
            (
                "ternary",
                FunctionTransformer(
                    _nullable_bool_to_ternary_str,
                    validate=False,
                    feature_names_out="one-to-one",
                ),
            ),
            (
                "ohe",
                OneHotEncoder(
                    categories=[["true", "false", "missing"]] * len(null_bool_cols),
                    handle_unknown="ignore",
                    sparse_output=False,
                ),
            ),
        ]
    )
    bool_pipe = FunctionTransformer(_bool_to_float, validate=False, feature_names_out="one-to-one")
    skewed_pipe = Pipeline(
        steps=[
            (
                "log1p",
                FunctionTransformer(
                    _safe_log1p_preserve_nan,
                    validate=False,
                    feature_names_out="one-to-one",
                ),
            ),
            ("impute", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
        ]
    )
    bounded_pipe = Pipeline(
        steps=[
            (
                "to_float",
                FunctionTransformer(_to_float_array, validate=False, feature_names_out="one-to-one"),
            ),
            ("impute", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
        ]
    )

    return ColumnTransformer(
        transformers=[
            ("categoricals", cat_pipe, cat_cols),
            ("nullable_booleans", nullable_bool_pipe, null_bool_cols),
            ("booleans", bool_pipe, bool_cols),
            ("skewed_numerics", skewed_pipe, skewed_cols),
            ("bounded_numerics", bounded_pipe, bounded_cols),
        ],
        remainder="drop",
        sparse_threshold=0.0,
    )


def compute_scenario_balanced_weights(
    train_df: pd.DataFrame,
    *,
    max_multiplier: float = 50.0,
) -> tuple[np.ndarray, dict[str, Any]]:
    """Balance benign and malicious scenario representation (plus SYN vs non-SYN within attacks) on train only.

    Assigns 0.5 total weight equally across benign scenarios and 0.5 across malicious scenarios,
    splitting each malicious scenario evenly across present SYN vs non-SYN attack slices when both exist,
    and capping extreme tiny-slice row multipliers at `max_multiplier`.
    """
    n = len(train_df)
    y_arr = train_df["binary_label"].to_numpy(dtype=int)
    scen_arr = train_df["scenario_id"].to_numpy()
    slice_arr = train_df["flow_slice_kind"].to_numpy()

    ben_scenarios = sorted({str(s) for s, y in zip(scen_arr, y_arr) if y == 0})
    mal_scenarios = sorted({str(s) for s, y in zip(scen_arr, y_arr) if y == 1})

    weights = np.zeros(n, dtype=np.float64)
    # Benign scenarios: equal share per scenario, further balanced across benign_s0_tcp vs benign_other if both exist
    ben_scen_target = (0.5 * n) / max(len(ben_scenarios), 1)
    for scen in ben_scenarios:
        mask_s = (scen_arr == scen) & (y_arr == 0)
        present_slices = sorted(set(slice_arr[mask_s]))
        per_slice_target = ben_scen_target / len(present_slices)
        for sk in present_slices:
            mask = mask_s & (slice_arr == sk)
            cnt = int(mask.sum())
            w = min(per_slice_target / max(cnt, 1), max_multiplier)
            weights[mask] = w

    # Malicious scenarios: equal share per scenario, further split equally between SYN and non-SYN when both exist
    mal_scen_target = (0.5 * n) / max(len(mal_scenarios), 1)
    for scen in mal_scenarios:
        mask_s = (scen_arr == scen) & (y_arr == 1)
        present_slices = sorted(set(slice_arr[mask_s]))
        per_slice_target = mal_scen_target / len(present_slices)
        for sk in present_slices:
            mask = mask_s & (slice_arr == sk)
            cnt = int(mask.sum())
            w = min(per_slice_target / max(cnt, 1), max_multiplier)
            weights[mask] = w

    weights = weights / weights.mean()

    eff_shares: dict[str, float] = {}
    for scen in sorted(set(scen_arr.tolist())):
        eff_shares[scen] = round(float(weights[scen_arr == scen].sum() / weights.sum()), 6)
    slice_shares = {
        str(sk): round(float(weights[slice_arr == sk].sum() / weights.sum()), 6)
        for sk in sorted(set(slice_arr.tolist()))
    }
    return weights, {"scenario_weight_shares": eff_shares, "slice_weight_shares": slice_shares}


def compute_binary_metrics(y_true: np.ndarray, y_score: np.ndarray, *, threshold: float) -> dict[str, Any]:
    y_t = np.asarray(y_true, dtype=int)
    y_s = np.asarray(y_score, dtype=float)
    y_p = (y_s >= threshold).astype(int)
    tn, fp, fn, tp = (int(x) for x in confusion_matrix(y_t, y_p, labels=[0, 1]).ravel())
    total = tn + fp + fn + tp
    ben = tn + fp
    mal = tp + fn
    acc = (tp + tn) / total if total else None
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / mal if mal else None
    f1 = (
        (2.0 * prec * rec / (prec + rec))
        if (prec is not None and rec is not None and (prec + rec) > 0)
        else (0.0 if (prec is not None and rec is not None) else None)
    )
    fpr = fp / ben if ben else None
    fnr = fn / mal if mal else None
    roc = float(roc_auc_score(y_t, y_s)) if len(np.unique(y_t)) >= 2 else None
    pr = float(average_precision_score(y_t, y_s)) if len(np.unique(y_t)) >= 2 else None
    return {
        "support": {"total": total, "benign": ben, "malicious": mal},
        "confusion_matrix": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
        "accuracy": round(acc, 6) if acc is not None else None,
        "precision": round(prec, 6) if prec is not None else None,
        "recall": round(rec, 6) if rec is not None else None,
        "f1": round(f1, 6) if f1 is not None else None,
        "fpr": round(fpr, 6) if fpr is not None else None,
        "fnr": round(fnr, 6) if fnr is not None else None,
        "roc_auc": round(roc, 6) if roc is not None else None,
        "pr_auc": round(pr, 6) if pr is not None else None,
    }


def compute_slice_breakdown(df_sub: pd.DataFrame, scores: np.ndarray, *, threshold: float) -> dict[str, Any]:
    """Compute exact recall / FPR breakdown for SYN, non-SYN, benign S0 TCP, and other benign."""
    preds = (scores >= threshold).astype(int)
    slices = df_sub["flow_slice_kind"].to_numpy()
    out: dict[str, Any] = {}
    for sk in ("malicious_s0_tcp", "malicious_non_syn", "benign_s0_tcp", "benign_other"):
        mask = slices == sk
        cnt = int(mask.sum())
        if cnt == 0:
            out[sk] = {"support": 0, "positive_pred": 0, "negative_pred": 0, "rate": None}
            continue
        pos = int(preds[mask].sum())
        neg = cnt - pos
        if sk.startswith("malicious"):
            out[sk] = {
                "support": cnt,
                "tp": pos,
                "fn": neg,
                "recall": round(pos / cnt, 6),
                "fnr": round(neg / cnt, 6),
            }
        else:
            out[sk] = {
                "support": cnt,
                "tn": neg,
                "fp": pos,
                "fpr": round(pos / cnt, 6),
            }
    return out


def compute_per_scenario_metrics(df_sub: pd.DataFrame, scores: np.ndarray, *, threshold: float) -> dict[str, Any]:
    out: dict[str, Any] = {}
    y_all = df_sub["binary_label"].to_numpy(dtype=int)
    scen_col = df_sub["scenario_id"].to_numpy()
    for scen in sorted(set(scen_col.tolist())):
        mask = scen_col == scen
        m = compute_binary_metrics(y_all[mask], scores[mask], threshold=threshold)
        m["slice_breakdown"] = compute_slice_breakdown(df_sub.loc[mask], scores[mask], threshold=threshold)
        out[scen] = m
    return out


def select_threshold_on_val(
    val_df: pd.DataFrame,
    val_scores: np.ndarray,
    *,
    max_worst_benign_fpr: float = 0.02,
) -> dict[str, Any]:
    """Select threshold strictly on validation split: worst-scenario benign FPR <= 2%, max macro SYN/non-SYN recall."""
    candidates = [round(float(x), 3) for x in np.arange(0.05, 0.96, 0.025)]
    y_val = val_df["binary_label"].to_numpy(dtype=int)
    scen_val = val_df["scenario_id"].to_numpy()
    slice_val = val_df["flow_slice_kind"].to_numpy()
    ben_scenarios = sorted({str(s) for s, y in zip(scen_val, y_val) if y == 0})

    best_feasible: tuple[tuple[float, float, float, float], float, dict[str, Any]] | None = None
    best_fallback: tuple[tuple[float, float, float], float, dict[str, Any]] | None = None

    for thr in candidates:
        preds = (val_scores >= thr).astype(int)
        per_scen_fpr: dict[str, float] = {}
        for scen in ben_scenarios:
            mask_b = (scen_val == scen) & (y_val == 0)
            per_scen_fpr[scen] = float(preds[mask_b].sum() / mask_b.sum())
        worst_fpr = max(per_scen_fpr.values())

        m_syn = slice_val == "malicious_s0_tcp"
        m_non = slice_val == "malicious_non_syn"
        rec_syn = float(preds[m_syn].mean()) if m_syn.any() else 0.0
        rec_non = float(preds[m_non].mean()) if m_non.any() else 0.0
        macro_rec = 0.5 * (rec_syn + rec_non)

        val_m = compute_binary_metrics(y_val, val_scores, threshold=thr)
        val_f1 = val_m["f1"] or 0.0

        info = {
            "threshold": thr,
            "worst_scenario_benign_fpr": round(worst_fpr, 6),
            "per_scenario_benign_fpr": {k: round(v, 6) for k, v in per_scen_fpr.items()},
            "val_syn_recall": round(rec_syn, 6),
            "val_non_syn_recall": round(rec_non, 6),
            "val_macro_syn_nonsyn_recall": round(macro_rec, 6),
            "val_f1": val_f1,
        }
        if worst_fpr <= max_worst_benign_fpr:
            score_key = (macro_rec, val_f1, -worst_fpr, -thr)
            if best_feasible is None or score_key > best_feasible[0]:
                best_feasible = (score_key, thr, info)
        fb_key = (-worst_fpr, macro_rec, val_f1)
        if best_fallback is None or fb_key > best_fallback[0]:
            best_fallback = (fb_key, thr, info)

    chosen = best_feasible[2] if best_feasible is not None else best_fallback[2]  # type: ignore[index]
    chosen["feasible_under_fpr_cap"] = best_feasible is not None
    chosen["max_worst_benign_fpr_cap"] = max_worst_benign_fpr
    return chosen


def evaluate_rf3_and_rf7_on_heldout_test(test_df: pd.DataFrame) -> dict[str, Any]:
    """Evaluate existing RF_3 & RF_7 on identical untouched test split (read-only benchmark parity)."""
    df_full = build_iot23_with_historical_windows(Path("data/raw/iot23"))
    tr = df_full[df_full["split"] == "train"].reset_index(drop=True)
    te = df_full[df_full["split"] == "test"].reset_index(drop=True)
    assert len(te) == len(test_df), f"Test row mismatch: {len(te)} != {len(test_df)}"

    # Align test slice metadata by flow_uid (same scenarios, same 166,635 flows)
    te_slices = te[["flow_uid"]].merge(
        test_df[["flow_uid", "flow_slice_kind"]], on="flow_uid", how="left"
    )
    te = te.copy()
    te["flow_slice_kind"] = te_slices["flow_slice_kind"]
    y_te = te["binary_label"].to_numpy(dtype=int)

    # RF_3 (reproduced on original train split with frozen 0.80 threshold)
    pre_3, cols_3 = build_ablation_preprocessor(
        include_host_windows=False, port_mode="no_ports", clean_ae_scaling=False, scale_numerics=False
    )
    X_tr3 = pre_3.fit_transform(tr[cols_3])
    rf3 = RandomForestClassifier(
        n_estimators=150, max_depth=24, min_samples_leaf=3,
        class_weight="balanced_subsample", random_state=42, n_jobs=-1,
    )
    rf3.fit(X_tr3, tr["binary_label"].to_numpy(dtype=np.int64))
    p_te3 = rf3.predict_proba(pre_3.transform(te[cols_3]))[:, 1]

    # RF_7 (loaded from frozen Step 4 best_artifacts, threshold 0.60)
    rf7 = joblib.load("experiments/zeek_generalization/results/best_artifacts/best_zeek_rf_model.joblib")
    pre_7 = joblib.load("experiments/zeek_generalization/results/best_artifacts/best_zeek_rf_preprocessor.joblib")
    _, cols_7 = build_ablation_preprocessor(
        include_host_windows=True, port_mode="no_raw_dst_port", clean_ae_scaling=False, scale_numerics=False
    )
    p_te7 = rf7.predict_proba(pre_7.transform(te[cols_7]))[:, 1]

    return {
        "RF_3_flow_no_any_port_thr_080": {
            "threshold": 0.80,
            "overall": compute_binary_metrics(y_te, p_te3, threshold=0.80),
            "slice_breakdown": compute_slice_breakdown(te, p_te3, threshold=0.80),
            "per_scenario": compute_per_scenario_metrics(te, p_te3, threshold=0.80),
        },
        "RF_7_flow_win_no_dst_port_scen_wt_thr_060": {
            "threshold": 0.60,
            "overall": compute_binary_metrics(y_te, p_te7, threshold=0.60),
            "slice_breakdown": compute_slice_breakdown(te, p_te7, threshold=0.60),
            "per_scenario": compute_per_scenario_metrics(te, p_te7, threshold=0.60),
        },
    }


def train_and_evaluate_rf4(
    *,
    dataset_path: Path = Path("experiments/zeek_rf4/results/rf4_dataset.parquet"),
    manifest_path: Path = Path("experiments/zeek_rf4/results/rf4_dataset_manifest.json"),
    out_dir: Path = Path("experiments/zeek_rf4/results"),
) -> dict[str, Any]:
    df = pd.read_parquet(dataset_path)
    train_df = df[df["split"] == "train"].reset_index(drop=True)
    val_df = df[df["split"] == "val"].reset_index(drop=True)
    test_df = df[df["split"] == "test"].reset_index(drop=True)

    # Confirm strict scenario separation across splits
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        sa = set(df.loc[df["split"] == a, "scenario_id"].unique())
        sb = set(df.loc[df["split"] == b, "scenario_id"].unique())
        assert not (sa & sb), f"Scenario leakage between {a} and {b}: {sa & sb}"

    sample_weights, weight_summary = compute_scenario_balanced_weights(train_df)
    y_train = train_df["binary_label"].to_numpy(dtype=np.int64)
    y_val = val_df["binary_label"].to_numpy(dtype=np.int64)
    y_test = test_df["binary_label"].to_numpy(dtype=np.int64)

    candidate_records: list[dict[str, Any]] = []
    fitted_objects: dict[str, tuple[RandomForestClassifier, ColumnTransformer, list[str], dict[str, Any]]] = {}

    for spec in RF4_CANDIDATES:
        used_cols, excluded_cols = load_active_rf4_features(
            manifest_path, include_host_windows=spec.include_host_windows
        )
        prep = build_rf4_preprocessor(active_columns=used_cols)
        X_tr = prep.fit_transform(train_df[used_cols])
        X_va = prep.transform(val_df[used_cols])

        clf = RandomForestClassifier(
            n_estimators=spec.n_estimators,
            max_depth=spec.max_depth,
            min_samples_leaf=spec.min_samples_leaf,
            max_features=spec.max_features,
            class_weight=None,  # explicit scenario+slice balanced sample weights used
            random_state=spec.random_state,
            n_jobs=-1,
        )
        clf.fit(X_tr, y_train, sample_weight=sample_weights)

        p_tr = clf.predict_proba(X_tr)[:, 1]
        p_va = clf.predict_proba(X_va)[:, 1]

        thr_info = select_threshold_on_val(val_df, p_va, max_worst_benign_fpr=0.02)
        thr = float(thr_info["threshold"])

        rec = {
            "spec": asdict(spec),
            "active_raw_feature_count": len(used_cols),
            "excluded_unsupported_count": len(excluded_cols),
            "transformed_feature_count": int(X_tr.shape[1]),
            "threshold_selection": thr_info,
            "train_metrics": compute_binary_metrics(y_train, p_tr, threshold=thr),
            "train_slice_breakdown": compute_slice_breakdown(train_df, p_tr, threshold=thr),
            "val_metrics": compute_binary_metrics(y_val, p_va, threshold=thr),
            "val_slice_breakdown": compute_slice_breakdown(val_df, p_va, threshold=thr),
            "val_per_scenario": compute_per_scenario_metrics(val_df, p_va, threshold=thr),
        }
        candidate_records.append(rec)
        fitted_objects[spec.name] = (clf, prep, used_cols, rec)
        print(
            f"[{spec.name}] val_thr={thr:.3f} feasible={thr_info['feasible_under_fpr_cap']} "
            f"worst_ben_fpr={thr_info['worst_scenario_benign_fpr']:.4f} "
            f"syn_rec={thr_info['val_syn_recall']:.4f} non_syn_rec={thr_info['val_non_syn_recall']:.4f} "
            f"macro_rec={thr_info['val_macro_syn_nonsyn_recall']:.4f}",
            flush=True,
        )

    # Select winning RF_4 strictly on validation among full flow+window candidates
    eligible = [r for r in candidate_records if r["spec"]["include_host_windows"]]
    best_rec = max(
        eligible,
        key=lambda r: (
            1.0 if r["threshold_selection"]["feasible_under_fpr_cap"] else 0.0,
            r["threshold_selection"]["val_macro_syn_nonsyn_recall"],
            r["val_metrics"]["f1"] or 0.0,
            -(r["threshold_selection"]["worst_scenario_benign_fpr"]),
        ),
    )
    best_name = best_rec["spec"]["name"]
    best_clf, best_prep, best_cols, _ = fitted_objects[best_name]
    best_thr = float(best_rec["threshold_selection"]["threshold"])

    # Freeze winner and evaluate ONCE on untouched test set!
    X_te = best_prep.transform(test_df[best_cols])
    p_te = best_clf.predict_proba(X_te)[:, 1]
    X_tr_best = best_prep.transform(train_df[best_cols])
    p_tr_best = best_clf.predict_proba(X_tr_best)[:, 1]

    feat_names = best_prep.get_feature_names_out()
    importances = sorted(
        (
            {"feature": str(fn), "importance": round(float(imp), 6)}
            for fn, imp in zip(feat_names, best_clf.feature_importances_)
        ),
        key=lambda d: -d["importance"],
    )

    test_eval = {
        "overall": compute_binary_metrics(y_test, p_te, threshold=best_thr),
        "slice_breakdown": compute_slice_breakdown(test_df, p_te, threshold=best_thr),
        "per_scenario": compute_per_scenario_metrics(test_df, p_te, threshold=best_thr),
    }
    train_per_scenario = compute_per_scenario_metrics(train_df, p_tr_best, threshold=best_thr)

    baseline_test_cmp = evaluate_rf3_and_rf7_on_heldout_test(test_df)

    # Save RF_4 isolated artifacts
    out_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(best_clf, out_dir / "rf4_model.joblib")
    joblib.dump(best_prep, out_dir / "rf4_preprocessor.joblib")

    payload = {
        "schema_version": RF4_SCHEMA_VERSION,
        "selected_rf4_model": best_name,
        "selected_threshold": best_thr,
        "excluded_unsupported_features": json.loads(manifest_path.read_text())["unsupported_or_constant_features"],
        "active_raw_feature_count": len(best_cols),
        "transformed_feature_count": int(X_te.shape[1]),
        "training_weight_balance": weight_summary,
        "validation_candidates": candidate_records,
        "selected_rf4_train_per_scenario": train_per_scenario,
        "selected_rf4_test_once": test_eval,
        "top_20_feature_importances": importances[:20],
        "heldout_test_comparison_rf3_rf7": baseline_test_cmp,
    }
    (out_dir / "rf4_metrics.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (out_dir / "rf4_evaluation_report.md").write_text(render_report(payload), encoding="utf-8")
    return payload


def _pct(val: float | None) -> str:
    return f"{val * 100:.2f}%" if val is not None else "N/A"


def render_report(payload: dict[str, Any]) -> str:
    name = payload["selected_rf4_model"]
    thr = payload["selected_threshold"]
    best_cand = next(c for c in payload["validation_candidates"] if c["spec"]["name"] == name)
    tr_m = best_cand["train_metrics"]
    va_m = best_cand["val_metrics"]
    te_m = payload["selected_rf4_test_once"]["overall"]
    te_slices = payload["selected_rf4_test_once"]["slice_breakdown"]
    cmp_m = payload["heldout_test_comparison_rf3_rf7"]

    lines = [
        "# ThreatLens — Experimental `RF_4` Evaluation Report",
        "",
        f"**Selected Model (strictly on validation):** `{name}`  ",
        f"**Frozen Threshold:** `{thr:.3f}` (`worst_scenario_benign_fpr <= 2%`, maximizing macro SYN + non-SYN recall on val)  ",
        f"**Active Features:** `{payload['active_raw_feature_count']}` raw columns (`{payload['transformed_feature_count']}` encoded; `11` constant/unsupported columns excluded)  ",
        "**Isolation:** Production models, NSL-KDD artifacts, `RF_3`, `RF_7`, backend, dashboard, and SQLite database were not modified.",
        "",
        "## 1. Validation Candidate Selection & Ablation (Before Touching Test)",
        "",
        "| Candidate | Feats | Tuned Thr | Worst Val Ben FPR | Val SYN Rec | Val Non-SYN Rec | Macro Rec | Val F1 | Val PR-AUC |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for c in payload["validation_candidates"]:
        ts = c["threshold_selection"]
        vm = c["val_metrics"]
        lines.append(
            f"| `{c['spec']['name']}` | {c['active_raw_feature_count']} | `{ts['threshold']:.3f}` | "
            f"{_pct(ts['worst_scenario_benign_fpr'])} | {_pct(ts['val_syn_recall'])} | "
            f"{_pct(ts['val_non_syn_recall'])} | {_pct(ts['val_macro_syn_nonsyn_recall'])} | "
            f"{_pct(vm['f1'])} | {vm['pr_auc']:.4f} |"
        )

    lines.extend([
        "",
        "## 2. Selected `RF_4` Overall Metrics Across Splits",
        "",
        "| Split | Total (B / M) | TN | FP | FN | TP | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for sp_lbl, m in (("Train", tr_m), ("Validation", va_m), ("Held-out Test (Once)", te_m)):
        cm = m["confusion_matrix"]
        sup = m["support"]
        lines.append(
            f"| **{sp_lbl}** | {sup['total']:,} ({sup['benign']:,} / {sup['malicious']:,}) | "
            f"{cm['tn']:,} | {cm['fp']:,} | {cm['fn']:,} | {cm['tp']:,} | "
            f"{_pct(m['precision'])} | {_pct(m['recall'])} | {_pct(m['f1'])} | {_pct(m['fpr'])} | "
            f"{m['roc_auc']:.4f} | {m['pr_auc']:.4f} |"
        )

    lines.extend([
        "",
        "## 3. Slice Breakdown: SYN vs Non-SYN vs Benign `S0 TCP` vs Other Benign",
        "",
        "| Split | Malicious SYN (`s0_tcp`) Recall | Malicious Non-SYN Recall | Benign `S0 TCP` FPR | Other Benign FPR |",
        "|---|---:|---:|---:|---:|",
    ])
    for sp_lbl, sb in (
        ("Train", best_cand["train_slice_breakdown"]),
        ("Validation", best_cand["val_slice_breakdown"]),
        ("Held-out Test", te_slices),
    ):
        lines.append(
            f"| **{sp_lbl}** | "
            f"{_pct(sb['malicious_s0_tcp'].get('recall'))} ({sb['malicious_s0_tcp']['support']:,}) | "
            f"{_pct(sb['malicious_non_syn'].get('recall'))} ({sb['malicious_non_syn']['support']:,}) | "
            f"{_pct(sb['benign_s0_tcp'].get('fpr'))} ({sb['benign_s0_tcp']['support']:,}) | "
            f"{_pct(sb['benign_other'].get('fpr'))} ({sb['benign_other']['support']:,}) |"
        )

    lines.extend([
        "",
        "## 4. Per-Scenario Confusion Matrices",
        "",
        "| Split | Scenario | TN | FP | FN | TP | Precision | Recall | F1 | FPR | Non-SYN Rec |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    for sp_lbl, sc_map in (
        ("Train", payload["selected_rf4_train_per_scenario"]),
        ("Val", best_cand["val_per_scenario"]),
        ("Test", payload["selected_rf4_test_once"]["per_scenario"]),
    ):
        for scen, sm in sc_map.items():
            cm = sm["confusion_matrix"]
            ns = sm["slice_breakdown"]["malicious_non_syn"]
            ns_str = f"{_pct(ns.get('recall'))} ({ns['support']:,})" if ns["support"] else "N/A"
            lines.append(
                f"| {sp_lbl} | `{scen}` | {cm['tn']:,} | {cm['fp']:,} | {cm['fn']:,} | {cm['tp']:,} | "
                f"{_pct(sm['precision'])} | {_pct(sm['recall'])} | {_pct(sm['f1'])} | {_pct(sm['fpr'])} | {ns_str} |"
            )

    lines.extend([
        "",
        "## 5. Held-Out Unseen Test Comparison (`RF_4` vs `RF_3` vs `RF_7` on Identical 166,635 Rows)",
        "",
        "| Model | Tuned Thr | Test Precision | Test Recall | Test F1 | Test FPR | Malicious SYN Rec | Malicious Non-SYN Rec | Muhstik `3-1` FPR | Hakai `8-1` Rec |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ])
    rows_cmp = (
        ("`RF_3_flow_no_any_port`", cmp_m["RF_3_flow_no_any_port_thr_080"]),
        ("`RF_7_flow_win_no_dst_port_scen_wt`", cmp_m["RF_7_flow_win_no_dst_port_scen_wt_thr_060"]),
        (f"`{name}` (**New `RF_4`**)", payload["selected_rf4_test_once"] | {"threshold": thr}),
    )
    for label, entry in rows_cmp:
        om = entry["overall"]
        sb = entry["slice_breakdown"]
        ps = entry["per_scenario"]
        lines.append(
            f"| {label} | `{entry['threshold']:.3f}` | {_pct(om['precision'])} | {_pct(om['recall'])} | "
            f"{_pct(om['f1'])} | {_pct(om['fpr'])} | {_pct(sb['malicious_s0_tcp'].get('recall'))} | "
            f"{_pct(sb['malicious_non_syn'].get('recall'))} | "
            f"{_pct(ps['CTU-IoT-Malware-Capture-3-1']['fpr'])} | "
            f"{_pct(ps['CTU-IoT-Malware-Capture-8-1']['recall'])} |"
        )

    lines.extend([
        "",
        "## 6. Top 15 `RF_4` Feature Importances",
        "",
        "| Rank | Encoded Feature | Importance |",
        "|---:|---|---:|",
    ])
    for i, item in enumerate(payload["top_20_feature_importances"][:15], start=1):
        lines.append(f"| {i} | `{item['feature']}` | {item['importance']:.6f} |")
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    payload = train_and_evaluate_rf4()
    print(
        json.dumps(
            {
                "selected_rf4_model": payload["selected_rf4_model"],
                "selected_threshold": payload["selected_threshold"],
                "selected_rf4_test_once_overall": payload["selected_rf4_test_once"]["overall"],
                "selected_rf4_test_once_slices": payload["selected_rf4_test_once"]["slice_breakdown"],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
