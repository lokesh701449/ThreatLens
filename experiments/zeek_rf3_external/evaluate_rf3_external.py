"""Independent external generalization evaluation of frozen RF_3 (RF_3_flow_no_any_port).

Evaluates RF_3 trained strictly on original data/raw/iot23 train split at frozen threshold 0.80
against independent unseen IoT-23 captures containing non-SYN attack traffic and benign S0 TCP.
Uses bounded streaming chunks to fit comfortably in 8 GB RAM.
"""

from __future__ import annotations

import argparse
from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
import gc
import json
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import average_precision_score, confusion_matrix, roc_auc_score

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from experiments.zeek_generalization.preprocessing_v2 import build_ablation_preprocessor  # noqa: E402
from ml.zeek.preprocessing import flows_to_feature_dataframe  # noqa: E402
from zeek.normalizer import ZeekNormalizer, ZeekNormalizerConfig  # noqa: E402
from zeek.parser import parse_zeek_lines  # noqa: E402
from zeek.schemas import (  # noqa: E402
    CollectorCheckpoint,
    CollectorDiagnostics,
    ParsedConnRecord,
    ParsedZeekRecord,
    ZeekPollBatch,
)

FROZEN_THRESHOLD = 0.80


@dataclass(frozen=True)
class ExternalScenarioMeta:
    scenario_id: str
    family: str
    local_dir_name: str


DEFAULT_SCENARIOS: tuple[ExternalScenarioMeta, ...] = (
    ExternalScenarioMeta("CTU-IoT-Malware-Capture-1-1", "Hide and Seek", "1-1"),
    ExternalScenarioMeta("CTU-IoT-Malware-Capture-48-1", "Mirai (Attack + C&C + PortScan)", "48-1"),
)


def _compute_metrics(y_true: np.ndarray, y_score: np.ndarray, *, threshold: float) -> dict[str, Any]:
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


def fit_frozen_rf3() -> tuple[RandomForestClassifier, Any, list[str], dict[str, Any]]:
    """Reproduce exact RF_3_flow_no_any_port fit strictly on original train split and verify val/test parity."""
    from ml.zeek.dataset import build_iot23_dataset

    bundle = build_iot23_dataset(Path("data/raw/iot23"))
    df = bundle.df
    train_df = df[df["split"] == "train"].reset_index(drop=True)
    val_df = df[df["split"] == "val"].reset_index(drop=True)
    test_df = df[df["split"] == "test"].reset_index(drop=True)

    pre, cols = build_ablation_preprocessor(
        include_host_windows=False,
        port_mode="no_ports",
        clean_ae_scaling=False,
        scale_numerics=False,
    )
    X_train = pre.fit_transform(train_df[cols])
    y_train = train_df["binary_label"].to_numpy(dtype=np.int64)

    clf = RandomForestClassifier(
        n_estimators=150,
        max_depth=24,
        min_samples_leaf=3,
        class_weight="balanced_subsample",
        random_state=42,
        n_jobs=-1,
    )
    clf.fit(X_train, y_train)

    # Bit-for-bit verification against saved Phase C Step 4 metrics (read-only check)
    saved = json.loads(Path("experiments/zeek_generalization/results/generalization_metrics.json").read_text())
    saved_rf3 = next(r for r in saved["rf_experiments"] if r["spec"]["name"] == "RF_3_flow_no_any_port")

    val_scores = clf.predict_proba(pre.transform(val_df[cols]))[:, 1]
    test_scores = clf.predict_proba(pre.transform(test_df[cols]))[:, 1]
    val_m = _compute_metrics(val_df["binary_label"].to_numpy(dtype=int), val_scores, threshold=FROZEN_THRESHOLD)
    test_m = _compute_metrics(test_df["binary_label"].to_numpy(dtype=int), test_scores, threshold=FROZEN_THRESHOLD)

    assert val_m["confusion_matrix"] == saved_rf3["val_metrics_tuned"]["confusion_matrix"], (
        f"RF_3 val CM mismatch: {val_m} != {saved_rf3['val_metrics_tuned']}"
    )
    assert test_m["confusion_matrix"] == saved_rf3["test_metrics_at_val_threshold"]["confusion_matrix"], (
        f"RF_3 test CM mismatch: {test_m} != {saved_rf3['test_metrics_at_val_threshold']}"
    )
    return clf, pre, cols, {"val_080": val_m, "test_080": test_m}


def _load_enrichment_indexes(zeek_dir: Path) -> tuple[
    dict[str, list[ParsedZeekRecord]],
    dict[str, list[ParsedZeekRecord]],
]:
    """Load non-conn Zeek enrichment logs (dns, ssl, quic, x509) keyed by UID or fingerprint."""
    by_uid: dict[str, list[ParsedZeekRecord]] = defaultdict(list)
    x509_by_fp: dict[str, list[ParsedZeekRecord]] = defaultdict(list)

    for log_type in ("dns", "ssl", "quic", "x509"):
        path = zeek_dir / f"{log_type}.log"
        if not path.exists() or path.stat().st_size == 0:
            continue
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        recs = parse_zeek_lines(log_type, lines, source_file=str(path))
        for rec in recs:
            if log_type == "x509":
                x509_by_fp[rec.fingerprint].append(rec)  # type: ignore[attr-defined]
            else:
                by_uid[rec.uid].append(rec)  # type: ignore[attr-defined]
    return by_uid, x509_by_fp


def _load_compact_labeled_index(
    labeled_path: Path,
) -> tuple[
    dict[tuple[str, int, str, int, str], tuple[list[float], list[int], list[int], list[str], list[int]]],
    int,
]:
    """Stream conn.log.labeled into compact sorted per-5-tuple bisect buckets (low RAM on 8GB Mac).

    Returns (buckets, total_rows) where each bucket maps 5-tuple to:
      ([ts...], [orig_idx...], [binary_label...], [interned_detailed_label...], [start_ptr])
    """
    buckets_raw: dict[tuple[str, int, str, int, str], list[tuple[float, int, int, str]]] = defaultdict(list)
    fields: list[str] | None = None
    total = 0
    with labeled_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#fields"):
                fields = line.split()[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if fields is None:
                raise ValueError(f"Missing #fields in {labeled_path}")
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) < len(fields):
                parts = parts[:-1] + parts[-1].split()
            if len(parts) != len(fields):
                raise ValueError(f"Malformed column count in {labeled_path}")
            rec = dict(zip(fields, parts))
            raw_lbl = rec["label"].strip().lower()
            binary = 0 if raw_lbl == "benign" else 1
            dl = sys.intern((rec.get("detailed-label") or rec.get("det_label") or "-").strip())
            key = (
                sys.intern(rec["id.orig_h"]),
                int(rec["id.orig_p"]),
                sys.intern(rec["id.resp_h"]),
                int(rec["id.resp_p"]),
                sys.intern(rec["proto"].strip().lower()),
            )
            buckets_raw[key].append((float(rec["ts"]), total, binary, dl))
            total += 1

    buckets: dict[tuple[str, int, str, int, str], tuple[list[float], list[int], list[int], list[str], list[int]]] = {}
    for key, entries in buckets_raw.items():
        if len(entries) > 1:
            entries.sort(key=lambda e: (e[0], e[1]))
        buckets[key] = (
            [e[0] for e in entries],
            [e[1] for e in entries],
            [e[2] for e in entries],
            [e[3] for e in entries],
            [0],
        )
    del buckets_raw
    gc.collect()
    return buckets, total


def evaluate_external_scenario(
    meta: ExternalScenarioMeta,
    *,
    external_root: Path,
    clf: RandomForestClassifier,
    pre: Any,
    cols: list[str],
    chunk_size: int = 50_000,
    ts_tolerance_sec: float = 0.05,
) -> dict[str, Any]:
    """Stream Zeek JSON conn.log + enrichment logs in bounded chunks and score with frozen RF_3."""
    t0 = time.perf_counter()
    scen_dir = external_root / meta.local_dir_name
    zeek_dir = scen_dir / "zeek_json"
    labeled_path = scen_dir / "conn.log.labeled"
    conn_log = zeek_dir / "conn.log"

    if not conn_log.exists() or not labeled_path.exists():
        raise FileNotFoundError(f"Missing Zeek JSON or conn.log.labeled in {scen_dir}")

    print(f"[{meta.local_dir_name}] Indexing labeled rows from {labeled_path}...", flush=True)
    buckets, total_labeled_rows = _load_compact_labeled_index(labeled_path)
    used = bytearray(total_labeled_rows)
    by_uid, x509_by_fp = _load_enrichment_indexes(zeek_dir)
    print(
        f"[{meta.local_dir_name}] Indexed {total_labeled_rows:,} labeled rows in {time.perf_counter()-t0:.1f}s. Streaming conn.log...",
        flush=True,
    )

    align_stats = {
        "total_zeek_flows": 0,
        "total_labeled_rows": total_labeled_rows,
        "matched_exact_ts": 0,
        "matched_within_tolerance": 0,
        "unmatched_flows": 0,
        "ambiguous_label_conflicts": 0,
    }

    y_true_chunks: list[np.ndarray] = []
    scores_chunks: list[np.ndarray] = []
    overall_cm = [0, 0, 0, 0]
    per_detailed_cm: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    per_syn_split: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    per_detail_proto_state: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    benign_s0_tcp = [0, 0]
    benign_other = [0, 0]

    seq_cursor = 0
    chunk_idx = 0
    with conn_log.open("r", encoding="utf-8", errors="replace") as fh:
        while True:
            raw_lines: list[str] = []
            for _ in range(chunk_size):
                line = fh.readline()
                if not line:
                    break
                if line.strip():
                    raw_lines.append(line)
            if not raw_lines:
                break
            chunk_idx += 1

            conn_recs = parse_zeek_lines(
                "conn", raw_lines, source_file=str(conn_log), start_seq=seq_cursor
            )
            seq_cursor += len(conn_recs)

            chunk_recs: list[ParsedZeekRecord] = []
            seen_fps: set[str] = set()
            for r in conn_recs:
                if not isinstance(r, ParsedConnRecord):
                    continue
                for er in by_uid.get(r.uid, ()):
                    chunk_recs.append(er)
                    fps = getattr(er, "cert_chain_fps", None)
                    if fps:
                        for fp in fps:
                            if fp not in seen_fps:
                                seen_fps.add(fp)
                                chunk_recs.extend(x509_by_fp.get(fp, ()))
                chunk_recs.append(r)

            normalizer = ZeekNormalizer(
                ZeekNormalizerConfig(
                    max_dns_uids=max(len(conn_recs) + 1000, 60_000),
                    max_ssl_uids=max(len(conn_recs) + 1000, 60_000),
                    max_quic_uids=max(len(conn_recs) + 1000, 60_000),
                    max_x509_fingerprints=max(len(seen_fps) + 1000, 5_000),
                    max_seen_enrichment_keys=max(len(chunk_recs) + 1000, 80_000),
                    max_emitted_uids=max(len(conn_recs) + 1000, 60_000),
                    max_emitted_flows=max(len(conn_recs) + 1000, 60_000),
                    max_emitted_leaf_fp_associations=max(len(conn_recs) + 1000, 60_000),
                )
            )
            batch = ZeekPollBatch(
                records=chunk_recs,
                diagnostics=CollectorDiagnostics(),
                pending_checkpoint=CollectorCheckpoint(),
            )
            flows = normalizer.normalize_batch(
                batch, capture_session_id=meta.scenario_id, telemetry_origin="zeek_historical"
            )
            conn_by_uid = {r.uid: r for r in conn_recs if isinstance(r, ParsedConnRecord)}
            align_stats["total_zeek_flows"] += len(flows)

            matched_flows = []
            matched_labels: list[tuple[int, str, str, str, str]] = []
            for flow in flows:
                c = conn_by_uid[flow.event_metadata.flow_uid]
                key = (c.src_ip, c.orig_port or -1, c.dst_ip, c.resp_port or -1, (c.proto or "").strip().lower())
                bucket = buckets.get(key)
                if bucket is None:
                    align_stats["unmatched_flows"] += 1
                    continue
                ts_list, idx_list, bin_list, dl_list, ptr_box = bucket
                start_ptr = ptr_box[0]
                n_b = len(ts_list)
                while start_ptr < n_b and used[idx_list[start_ptr]]:
                    start_ptr += 1
                ptr_box[0] = start_ptr
                if start_ptr >= n_b:
                    align_stats["unmatched_flows"] += 1
                    continue

                z_ts = flow.event_metadata.ts_utc.timestamp()
                lo = bisect_left(ts_list, z_ts - ts_tolerance_sec, start_ptr)
                hi = bisect_right(ts_list, z_ts + ts_tolerance_sec, lo)

                best_pos = -1
                best_dt = float("inf")
                best_orig_idx = 0
                cands_unused: list[tuple[float, int, int]] = []
                for pos in range(lo, hi):
                    oi = idx_list[pos]
                    if used[oi]:
                        continue
                    dt = abs(ts_list[pos] - z_ts)
                    cands_unused.append((dt, oi, bin_list[pos]))
                    if dt < best_dt or (dt == best_dt and oi < best_orig_idx):
                        best_dt = dt
                        best_orig_idx = oi
                        best_pos = pos

                if best_pos < 0:
                    align_stats["unmatched_flows"] += 1
                    continue

                tied_bins = {b for dt_c, _, b in cands_unused if abs(dt_c - best_dt) <= 1e-6}
                if len(tied_bins) > 1:
                    align_stats["ambiguous_label_conflicts"] += 1
                    continue

                used[best_orig_idx] = 1
                if best_dt < 1e-3:
                    align_stats["matched_exact_ts"] += 1
                else:
                    align_stats["matched_within_tolerance"] += 1

                matched_flows.append(flow)
                matched_labels.append((
                    bin_list[best_pos],
                    dl_list[best_pos],
                    flow.flow_features.proto,
                    flow.flow_features.conn_state,
                    flow.flow_features.service,
                ))

            if not matched_flows:
                continue

            feat_df = flows_to_feature_dataframe(matched_flows)[cols]
            X_chunk = pre.transform(feat_df)
            scores = clf.predict_proba(X_chunk)[:, 1]
            preds = (scores >= FROZEN_THRESHOLD).astype(int)
            y_arr = np.array([m[0] for m in matched_labels], dtype=np.uint8)

            y_true_chunks.append(y_arr)
            scores_chunks.append(scores.astype(np.float32))

            for y_val, pred_val, (_, dl, proto, state, srv) in zip(y_arr.tolist(), preds.tolist(), matched_labels):
                if y_val == 0:
                    overall_cm[0 if pred_val == 0 else 1] += 1
                    per_detailed_cm["Benign"][pred_val] += 1
                    if proto == "tcp" and state == "S0":
                        benign_s0_tcp[pred_val] += 1
                    else:
                        benign_other[pred_val] += 1
                    per_syn_split[f"Benign ({'S0_tcp' if (proto == 'tcp' and state == 'S0') else 'non_S0_tcp'})"][pred_val] += 1
                else:
                    overall_cm[2 if pred_val == 0 else 3] += 1
                    per_detailed_cm[dl][pred_val] += 1
                    is_syn = (proto == "tcp" and state == "S0")
                    syn_bucket = "Malicious SYN-scan (tcp+S0)" if is_syn else "Malicious Non-SYN"
                    per_syn_split[syn_bucket][pred_val] += 1
                    per_detail_proto_state[f"{dl} | {proto} | {state} | {srv}"][pred_val] += 1

            if chunk_idx % 10 == 0:
                print(
                    f"[{meta.local_dir_name}] Processed {align_stats['total_zeek_flows']:,} flows "
                    f"({time.perf_counter()-t0:.1f}s)...",
                    flush=True,
                )

    del buckets, used, by_uid, x509_by_fp
    gc.collect()

    y_all = np.concatenate(y_true_chunks)
    s_all = np.concatenate(scores_chunks)
    overall_metrics = _compute_metrics(y_all, s_all, threshold=FROZEN_THRESHOLD)

    ben_tn, ben_fp = per_detailed_cm["Benign"]
    ben_total = ben_tn + ben_fp
    ben_fpr = round(ben_fp / ben_total, 6) if ben_total else None

    per_attack_summary: dict[str, Any] = {}
    for dl, (neg_p, pos_p) in sorted(per_detailed_cm.items()):
        if dl == "Benign":
            per_attack_summary[dl] = {
                "support": neg_p + pos_p,
                "tn": neg_p,
                "fp": pos_p,
                "fpr": ben_fpr,
            }
            continue
        fn, tp = neg_p, pos_p
        sup = fn + tp
        rec = tp / sup if sup else None
        # Precision when contrasted against this scenario's benign background
        prec_vs_benign = tp / (tp + ben_fp) if (tp + ben_fp) > 0 else None
        per_attack_summary[dl] = {
            "support_malicious": sup,
            "tp": tp,
            "fn": fn,
            "recall": round(rec, 6) if rec is not None else None,
            "fnr": round(fn / sup, 6) if sup else None,
            "precision_vs_scenario_benign": round(prec_vs_benign, 6) if prec_vs_benign is not None else None,
            "scenario_benign_tn": ben_tn,
            "scenario_benign_fp": ben_fp,
            "scenario_benign_fpr": ben_fpr,
        }

    syn_summary: dict[str, Any] = {}
    for bucket, (neg_p, pos_p) in sorted(per_syn_split.items()):
        total_b = neg_p + pos_p
        if bucket.startswith("Benign"):
            syn_summary[bucket] = {
                "support": total_b,
                "tn": neg_p,
                "fp": pos_p,
                "fpr": round(pos_p / total_b, 6) if total_b else None,
            }
        else:
            prec_b = pos_p / (pos_p + ben_fp) if (pos_p + ben_fp) > 0 else None
            syn_summary[bucket] = {
                "support": total_b,
                "tp": pos_p,
                "fn": neg_p,
                "recall": round(pos_p / total_b, 6) if total_b else None,
                "fnr": round(neg_p / total_b, 6) if total_b else None,
                "precision_vs_scenario_benign": round(prec_b, 6) if prec_b is not None else None,
                "scenario_benign_tn": ben_tn,
                "scenario_benign_fp": ben_fp,
                "scenario_benign_fpr": ben_fpr,
            }

    detail_breakdown = [
        {
            "signature": sig,
            "support": counts[0] + counts[1],
            "fn": counts[0],
            "tp": counts[1],
            "recall": round(counts[1] / (counts[0] + counts[1]), 6),
        }
        for sig, counts in sorted(
            per_detail_proto_state.items(), key=lambda kv: -(kv[1][0] + kv[1][1])
        )
    ]

    return {
        "scenario_id": meta.scenario_id,
        "family": meta.family,
        "threshold": FROZEN_THRESHOLD,
        "alignment_stats": align_stats,
        "overall_metrics": overall_metrics,
        "benign_subtypes": {
            "benign_s0_tcp": {
                "support": benign_s0_tcp[0] + benign_s0_tcp[1],
                "tn": benign_s0_tcp[0],
                "fp": benign_s0_tcp[1],
                "fpr": round(benign_s0_tcp[1] / (benign_s0_tcp[0] + benign_s0_tcp[1]), 6)
                if (benign_s0_tcp[0] + benign_s0_tcp[1])
                else None,
            },
            "benign_other": {
                "support": benign_other[0] + benign_other[1],
                "tn": benign_other[0],
                "fp": benign_other[1],
                "fpr": round(benign_other[1] / (benign_other[0] + benign_other[1]), 6)
                if (benign_other[0] + benign_other[1])
                else None,
            },
        },
        "syn_vs_non_syn": syn_summary,
        "per_attack_summary": per_attack_summary,
        "top_malicious_signatures": detail_breakdown[:30],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--external-root", type=Path, default=Path("/tmp/threatlens-rf3-external"))
    parser.add_argument("--only", nargs="*", default=[])
    parser.add_argument("--out-json", type=Path, default=Path("experiments/zeek_rf3_external/results/rf3_external_eval.json"))
    args = parser.parse_args()

    clf, pre, cols, parity = fit_frozen_rf3()
    print("RF_3 parity verified:", json.dumps(parity))

    targets = [m for m in DEFAULT_SCENARIOS if not args.only or m.local_dir_name in args.only or m.scenario_id in args.only]
    results = []
    for meta in targets:
        if not (args.external_root / meta.local_dir_name / "zeek_json" / "conn.log").exists():
            print(f"Skipping {meta.scenario_id}: zeek_json/conn.log not present")
            continue
        res = evaluate_external_scenario(meta, external_root=args.external_root, clf=clf, pre=pre, cols=cols)
        results.append(res)
        print(f"\n=== {meta.scenario_id} ({meta.family}) ===")
        print(json.dumps(res, indent=2))

    args.out_json.parent.mkdir(parents=True, exist_ok=True)
    args.out_json.write_text(json.dumps({"parity_check": parity, "scenarios": results}, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
