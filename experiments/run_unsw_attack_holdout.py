"""UNSW-NB15 (NF-UNSW-NB15-v2) Attack-Family Holdout Experiment (Config B only).

Evaluates whether the baseline RandomForestClassifier trained on Benign traffic
plus a subset of attack families generalizes to attack families completely
excluded from training:
  - Experiment A: hold out Backdoor, Worms, and Shellcode
  - Experiment B: hold out Exploits

Uses Config B only (39 features: excludes IPV4_SRC_ADDR, IPV4_DST_ADDR,
MIN_TTL, MAX_TTL, Label, Attack), deduplicates by Config B feature vector,
removes binary-label and attack-subtype conflicting duplicate groups so every
Config B vector has a single unambiguous Label and Attack family, fits all
preprocessing strictly on each experiment's training set, and isolates all
outputs under experiments/results/.
"""

from __future__ import annotations

import gc
import json
import os
import time
from collections import Counter, defaultdict
from typing import Any

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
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

from experiments.run_unsw_experiment import (
    CHUNK_SIZE,
    CSV_PATH,
    EXCLUDED_ID_COLS,
    RANDOM_STATE,
    RESULTS_DIR,
    TARGET_COLS,
    TRAIN_SAMPLE_SIZE,
    TTL_COLS,
    VAL_FRACTION,
    build_preprocessor,
    sanitize_features,
)

HOLDOUT_EXPERIMENTS: dict[str, list[str]] = {
    "experiment_a_holdout_backdoor_worms_shellcode": [
        "Backdoor",
        "Worms",
        "Shellcode",
    ],
    "experiment_b_holdout_exploits": ["Exploits"],
}


def index_clean_config_b_rows() -> dict[str, Any]:
    """Stream CSV in chunks, deduplicate Config B vectors, and drop conflicting groups."""
    t0 = time.perf_counter()
    header = pd.read_csv(CSV_PATH, nrows=0).columns.tolist()
    feat_b = [
        c
        for c in header
        if c not in EXCLUDED_ID_COLS and c not in TARGET_COLS and c not in TTL_COLS
    ]
    read_cols = feat_b + list(TARGET_COLS)

    hb_chunks = []
    y_chunks = []
    atk_chunks = []
    total_raw_rows = 0

    for chunk in pd.read_csv(
        CSV_PATH, chunksize=CHUNK_SIZE, usecols=read_cols, low_memory=False
    ):
        total_raw_rows += len(chunk)
        hb_chunks.append(
            pd.util.hash_pandas_object(chunk[feat_b], index=False).to_numpy(
                dtype=np.uint64
            )
        )
        y_chunks.append(chunk["Label"].to_numpy(dtype=np.int8))
        atk_chunks.append(chunk["Attack"].astype(str).to_numpy())

    hb_all = np.concatenate(hb_chunks)
    y_all = np.concatenate(y_chunks)
    atk_all = np.concatenate(atk_chunks)
    del hb_chunks, y_chunks, atk_chunks
    gc.collect()

    uniq_hashes, counts = np.unique(hb_all, return_counts=True)
    dup_hash_set = set(uniq_hashes[counts > 1].tolist())

    bin_sets: dict[int, set[int]] = defaultdict(set)
    atk_sets: dict[int, set[str]] = defaultdict(set)
    for h_val, y_val, a_val in zip(hb_all, y_all, atk_all):
        hi = int(h_val)
        if hi in dup_hash_set:
            bin_sets[hi].add(int(y_val))
            atk_sets[hi].add(str(a_val))

    binary_conflict_hashes = {h for h, s in bin_sets.items() if len(s) > 1}
    attack_conflict_hashes = {h for h, s in atk_sets.items() if len(s) > 1}
    excluded_conflict_hashes = binary_conflict_hashes | attack_conflict_hashes

    # Retain first clean occurrence for every non-conflicting unique Config B vector
    seen_clean: set[int] = set()
    clean_raw_indices: list[int] = []
    clean_labels: list[int] = []
    clean_attacks: list[str] = []

    for raw_idx, (h_val, y_val, a_val) in enumerate(zip(hb_all, y_all, atk_all)):
        hi = int(h_val)
        if hi in excluded_conflict_hashes or hi in seen_clean:
            continue
        seen_clean.add(hi)
        clean_raw_indices.append(raw_idx)
        clean_labels.append(int(y_val))
        clean_attacks.append(str(a_val))

    del hb_all, y_all, atk_all, seen_clean, bin_sets, atk_sets, dup_hash_set
    gc.collect()

    clean_raw_idx_arr = np.asarray(clean_raw_indices, dtype=np.int64)
    clean_label_arr = np.asarray(clean_labels, dtype=np.int8)
    clean_attack_arr = np.asarray(clean_attacks, dtype=object)

    # Split clean Benign traffic once (80% train pool / 20% shared test set)
    benign_pos = np.where(clean_label_arr == 0)[0]
    sss_benign = StratifiedShuffleSplit(
        n_splits=1, test_size=VAL_FRACTION, random_state=RANDOM_STATE
    )
    ben_tr_sub, ben_te_sub = next(
        sss_benign.split(
            np.zeros(len(benign_pos), dtype=np.int8),
            np.zeros(len(benign_pos), dtype=np.int8),
        )
    )
    benign_train_pool_pos = benign_pos[ben_tr_sub]
    benign_test_pos = benign_pos[ben_te_sub]

    return {
        "feat_b": feat_b,
        "read_cols": read_cols,
        "total_raw_rows": int(total_raw_rows),
        "unique_config_b_hashes": int(len(uniq_hashes)),
        "removed_binary_conflict_groups": int(len(binary_conflict_hashes)),
        "removed_attack_conflict_groups": int(len(attack_conflict_hashes)),
        "clean_deduplicated_rows": int(len(clean_raw_idx_arr)),
        "clean_family_counts": dict(Counter(clean_attack_arr.tolist())),
        "clean_raw_indices": clean_raw_idx_arr,
        "clean_labels": clean_label_arr,
        "clean_attacks": clean_attack_arr,
        "benign_train_pool_pos": benign_train_pool_pos,
        "benign_test_pos": benign_test_pos,
        "index_seconds": round(time.perf_counter() - t0, 2),
    }


def materialize_rows(
    read_cols: list[str], target_raw_indices: set[int]
) -> pd.DataFrame:
    """Stream CSV chunks and collect only rows whose raw indices are requested."""
    frames = []
    offset = 0
    for chunk in pd.read_csv(
        CSV_PATH, chunksize=CHUNK_SIZE, usecols=read_cols, low_memory=False
    ):
        n = len(chunk)
        idx_arr = np.arange(offset, offset + n)
        mask = np.fromiter(
            (int(i) in target_raw_indices for i in idx_arr), dtype=bool, count=n
        )
        if mask.any():
            frames.append(chunk.loc[mask].copy())
        offset += n
    df = pd.concat(frames, ignore_index=True)
    del frames
    gc.collect()
    return df


def run_single_holdout(
    exp_name: str,
    held_out_families: list[str],
    index_data: dict[str, Any],
) -> dict[str, Any]:
    print(f"\n=== Running {exp_name} (held out: {held_out_families}) ===")
    clean_raw_indices = index_data["clean_raw_indices"]
    clean_attacks = index_data["clean_attacks"]
    clean_labels = index_data["clean_labels"]
    feat_b = index_data["feat_b"]
    read_cols = index_data["read_cols"]
    held_out_set = set(held_out_families)

    # Identify seen-attack positions and held-out attack positions
    is_attack = clean_labels == 1
    is_held_out = np.array([a in held_out_set for a in clean_attacks], dtype=bool)
    seen_attack_pos = np.where(is_attack & ~is_held_out)[0]
    held_out_attack_pos = np.where(is_attack & is_held_out)[0]

    # Combine Benign train pool + seen attacks, then sample 250,000 stratified by Attack family
    train_pool_pos = np.concatenate(
        [index_data["benign_train_pool_pos"], seen_attack_pos]
    )
    train_pool_attacks = clean_attacks[train_pool_pos]

    sss_train = StratifiedShuffleSplit(
        n_splits=1, train_size=TRAIN_SAMPLE_SIZE, random_state=RANDOM_STATE
    )
    sub_idx, _ = next(
        sss_train.split(
            np.zeros(len(train_pool_pos), dtype=np.int8), train_pool_attacks
        )
    )
    train_pos = train_pool_pos[sub_idx]
    test_pos = np.concatenate([index_data["benign_test_pos"], held_out_attack_pos])

    train_raw_set = set(clean_raw_indices[train_pos].tolist())
    test_raw_set = set(clean_raw_indices[test_pos].tolist())
    assert len(train_raw_set & test_raw_set) == 0, "Train/test index overlap detected!"

    df_train = materialize_rows(read_cols, train_raw_set)
    df_test = materialize_rows(read_cols, test_raw_set)

    # Assert zero held-out attack records in training and zero seen-attack records in testing
    train_atk_counts = dict(Counter(df_train["Attack"].astype(str)))
    test_atk_counts = dict(Counter(df_test["Attack"].astype(str)))
    assert all(f not in train_atk_counts for f in held_out_set), "Held-out leakage in train!"

    y_tr = df_train["Label"].to_numpy(dtype=np.int8)
    y_te = df_test["Label"].to_numpy(dtype=np.int8)
    te_attacks = df_test["Attack"].astype(str).to_numpy()

    tr_clean = sanitize_features(df_train, feat_b)
    te_clean = sanitize_features(df_test, feat_b)
    del df_train, df_test
    gc.collect()

    pre = build_preprocessor(feat_b)
    X_tr = pre.fit_transform(tr_clean).astype(np.float32)
    X_te = pre.transform(te_clean).astype(np.float32)
    del tr_clean, te_clean
    gc.collect()

    clf = RandomForestClassifier(
        n_estimators=100,
        max_depth=24,
        min_samples_leaf=4,
        class_weight="balanced",
        n_jobs=2,
        random_state=RANDOM_STATE,
    )

    t0 = time.perf_counter()
    clf.fit(X_tr, y_tr)
    train_seconds = time.perf_counter() - t0
    del X_tr, y_tr
    gc.collect()

    # Batch inference on test set (n_jobs=2)
    probs = np.empty(len(X_te), dtype=np.float32)
    t_inf = time.perf_counter()
    for start in range(0, len(X_te), 50_000):
        end = min(start + 50_000, len(X_te))
        probs[start:end] = clf.predict_proba(X_te[start:end])[:, 1]
    batch_seconds = time.perf_counter() - t_inf

    # Single-row inference latency measured both with n_jobs=2 (baseline setup) and n_jobs=1 (no IPC overhead)
    single_row = X_te[:1]
    _ = clf.predict_proba(single_row)
    t_s2 = time.perf_counter()
    for _ in range(20):
        _ = clf.predict_proba(single_row)
    single_row_njobs2_ms = ((time.perf_counter() - t_s2) / 20.0) * 1000.0

    clf.set_params(n_jobs=1)
    _ = clf.predict_proba(single_row)
    t_s1 = time.perf_counter()
    for _ in range(50):
        _ = clf.predict_proba(single_row)
    single_row_njobs1_ms = ((time.perf_counter() - t_s1) / 50.0) * 1000.0

    del clf, X_te
    gc.collect()

    y_pred = (probs >= 0.5).astype(np.int8)
    tn, fp, fn, tp = confusion_matrix(y_te, y_pred, labels=[0, 1]).ravel()
    fpr = float(fp) / float(fp + tn) if (fp + tn) > 0 else 0.0

    held_out_recall = {}
    for fam in held_out_families:
        mask = te_attacks == fam
        sup = int(mask.sum())
        det = int((y_pred[mask] == 1).sum())
        fam_probs = probs[mask]
        held_out_recall[fam] = {
            "support": sup,
            "detected": det,
            "recall": round(det / sup if sup > 0 else 0.0, 6),
            "mean_attack_prob": round(float(fam_probs.mean()), 6) if sup > 0 else None,
            "median_attack_prob": round(float(np.median(fam_probs)), 6) if sup > 0 else None,
        }

    result = {
        "held_out_families": held_out_families,
        "encoded_feature_dim": int(len(probs) > 0 and pre.transform(
            sanitize_features(pd.DataFrame([{c: 0 for c in feat_b}]), feat_b)
        ).shape[1]),
        "split_counts": {
            "train_pool_total": int(len(train_pool_pos)),
            "train_sample_total": int(sum(train_atk_counts.values())),
            "train_benign": int(train_atk_counts.get("Benign", 0)),
            "train_attack": int(
                sum(v for k, v in train_atk_counts.items() if k != "Benign")
            ),
            "train_by_attack": train_atk_counts,
            "test_total": int(len(y_te)),
            "test_benign": int((y_te == 0).sum()),
            "test_attack": int((y_te == 1).sum()),
            "test_by_attack": test_atk_counts,
        },
        "metrics": {
            "accuracy": round(float(accuracy_score(y_te, y_pred)), 6),
            "precision": round(float(precision_score(y_te, y_pred, zero_division=0)), 6),
            "recall": round(float(recall_score(y_te, y_pred, zero_division=0)), 6),
            "f1": round(float(f1_score(y_te, y_pred, zero_division=0)), 6),
            "roc_auc": round(float(roc_auc_score(y_te, probs)), 6),
            "pr_auc": round(float(average_precision_score(y_te, probs)), 6),
            "fpr": round(fpr, 6),
            "confusion_matrix": {
                "tn": int(tn),
                "fp": int(fp),
                "fn": int(fn),
                "tp": int(tp),
            },
        },
        "held_out_family_recall": held_out_recall,
        "timings": {
            "train_seconds": round(train_seconds, 2),
            "inference_batch_seconds": round(batch_seconds, 3),
            "inference_batch_per_row_ms": round(
                (batch_seconds / len(y_te)) * 1000.0, 5
            ),
            "inference_single_row_njobs2_ms": round(single_row_njobs2_ms, 4),
            "inference_single_row_njobs1_ms": round(single_row_njobs1_ms, 4),
        },
    }

    m = result["metrics"]
    print(
        f"  Train: benign={result['split_counts']['train_benign']:,}, "
        f"attack={result['split_counts']['train_attack']:,} | "
        f"Test: benign={result['split_counts']['test_benign']:,}, "
        f"attack={result['split_counts']['test_attack']:,}"
    )
    print(
        f"  Acc={m['accuracy']:.4f} Prec={m['precision']:.4f} Rec={m['recall']:.4f} "
        f"F1={m['f1']:.4f} FPR={m['fpr']:.5f} ROC={m['roc_auc']:.4f} "
        f"PR-AUC={m['pr_auc']:.4f} ({train_seconds:.2f}s)"
    )
    for fam, fstat in held_out_recall.items():
        print(
            f"    Held-out {fam:10s}: {fstat['detected']}/{fstat['support']} "
            f"({fstat['recall'] * 100:.2f}%), mean_p={fstat['mean_attack_prob']:.4f}"
        )
    return result


def main() -> None:
    np.random.seed(RANDOM_STATE)
    os.makedirs(RESULTS_DIR, exist_ok=True)

    print("Indexing and deduplicating Config B rows...")
    index_data = index_clean_config_b_rows()
    print(
        f"Raw={index_data['total_raw_rows']:,}, UniqueConfigB={index_data['unique_config_b_hashes']:,}, "
        f"RemovedBinaryConflicts={index_data['removed_binary_conflict_groups']}, "
        f"RemovedAttackConflicts={index_data['removed_attack_conflict_groups']}, "
        f"CleanRows={index_data['clean_deduplicated_rows']:,} ({index_data['index_seconds']}s)"
    )

    exp_results = {}
    for exp_name, families in HOLDOUT_EXPERIMENTS.items():
        exp_results[exp_name] = run_single_holdout(exp_name, families, index_data)

    payload = {
        "dataset": "NF-UNSW-NB15-v2",
        "feature_config": "config_b_no_ip_no_ttl",
        "raw_feature_count": len(index_data["feat_b"]),
        "features": index_data["feat_b"],
        "model": {
            "type": "RandomForestClassifier",
            "params": {
                "n_estimators": 100,
                "max_depth": 24,
                "min_samples_leaf": 4,
                "class_weight": "balanced",
                "n_jobs": 2,
                "random_state": RANDOM_STATE,
            },
        },
        "deduplication": {
            "total_raw_rows": index_data["total_raw_rows"],
            "unique_config_b_hashes": index_data["unique_config_b_hashes"],
            "removed_binary_conflict_groups": index_data[
                "removed_binary_conflict_groups"
            ],
            "removed_attack_conflict_groups": index_data[
                "removed_attack_conflict_groups"
            ],
            "clean_deduplicated_rows": index_data["clean_deduplicated_rows"],
            "clean_family_counts": index_data["clean_family_counts"],
            "shared_benign_train_pool": int(len(index_data["benign_train_pool_pos"])),
            "shared_benign_test": int(len(index_data["benign_test_pos"])),
            "index_seconds": index_data["index_seconds"],
        },
        "experiments": exp_results,
    }

    out_path = os.path.join(RESULTS_DIR, "unsw_attack_holdout_metrics.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2)
    print(f"\nSaved holdout metrics to {out_path}")


if __name__ == "__main__":
    main()
