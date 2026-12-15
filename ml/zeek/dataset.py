"""Reproducible Zeek dataset builder, label joiner, and validation reporter."""

from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
from typing import Any

import pandas as pd

from ml.zeek.download_iot23 import IOT23_SCENARIOS, IoT23ScenarioSpec
from ml.zeek.preprocessing import (
    BOOL_COLS,
    BOUNDED_NUMERIC_COLS,
    CATEGORICAL_COLS,
    NULLABLE_BOOL_COLS,
    SKEWED_NUMERIC_COLS,
    ZEEK_DIAGNOSTIC_EXCLUDED,
    ZEEK_FLOW_FEATURE_COLUMNS,
    ZEEK_FORBIDDEN_IDENTIFIER_COLUMNS,
    ZEEK_ML_SCHEMA_VERSION,
    flows_to_feature_dataframe,
)
from zeek import (
    ZeekCollectorConfig,
    ZeekHostWindowAggregator,
    ZeekLogCollector,
    ZeekNormalizer,
    ZeekNormalizerConfig,
)
from zeek.schemas import NormalizedZeekFlow, NormalizedZeekHostWindow, ParsedConnRecord


@dataclass(frozen=True)
class LabeledConnRow:
    """One labeled connection entry parsed from IoT-23 `conn.log.labeled`."""

    ts: float
    orig_h: str
    orig_p: int
    resp_h: str
    resp_p: int
    proto: str
    binary_label: int  # 0 = Benign, 1 = Malicious
    detailed_label: str


@dataclass
class ZeekDatasetBundle:
    """In-memory split dataset with metadata kept isolated from feature columns."""

    df: pd.DataFrame  # Features + metadata/labels (split clearly by ZEEK_FLOW_FEATURE_COLUMNS)
    manifest: dict[str, Any]
    feature_schema_manifest: dict[str, Any]


def parse_iot23_labeled_conn(path: Path) -> list[LabeledConnRow]:
    """Parse Stratosphere IoT-23 `conn.log.labeled` TSV files deterministically."""
    fields: list[str] | None = None
    rows: list[LabeledConnRow] = []
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if line.startswith("#fields"):
                fields = line.split()[1:]
                continue
            if line.startswith("#") or not line.strip():
                continue
            if fields is None:
                raise ValueError(f"Missing #fields header before data in {path}")
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) < len(fields):
                parts = parts[:-1] + parts[-1].split()
            if len(parts) != len(fields):
                raise ValueError(f"Malformed column count in {path}: expected {len(fields)}, got {len(parts)}")
            rec = dict(zip(fields, parts))
            raw_lbl = rec["label"].strip().lower()
            if raw_lbl == "benign":
                binary = 0
            elif raw_lbl == "malicious":
                binary = 1
            else:
                raise ValueError(f"Unexpected label {rec['label']!r} in {path}")

            rows.append(
                LabeledConnRow(
                    ts=float(rec["ts"]),
                    orig_h=rec["id.orig_h"],
                    orig_p=int(rec["id.orig_p"]),
                    resp_h=rec["id.resp_h"],
                    resp_p=int(rec["id.resp_p"]),
                    proto=rec["proto"].strip().lower(),
                    binary_label=binary,
                    detailed_label=(
                        rec.get("detailed-label") or rec.get("det_label") or "-"
                    ).strip(),
                )
            )
    return rows


def convert_zeek_dir_to_records(
    zeek_dir: Path,
    *,
    capture_session_id: str,
    capture_ingest_time: bool = False,
) -> tuple[list[NormalizedZeekFlow], list[NormalizedZeekHostWindow], list[ParsedConnRecord]]:
    """Convert Zeek JSON logs into zeek_v1 flows and (when causal t_ingest exists) host windows."""
    collector = ZeekLogCollector(
        ZeekCollectorConfig(
            log_dir=zeek_dir,
            checkpoint_path=None,
            capture_ingest_time=capture_ingest_time,
        )
    )
    batch = collector.poll()

    normalizer = ZeekNormalizer(
        ZeekNormalizerConfig(
            max_dns_uids=200_000,
            max_ssl_uids=200_000,
            max_quic_uids=200_000,
            max_x509_fingerprints=50_000,
            max_seen_enrichment_keys=300_000,
            max_emitted_uids=300_000,
            max_emitted_flows=300_000,
            max_emitted_leaf_fp_associations=200_000,
        )
    )
    conn_records = [r for r in batch.records if isinstance(r, ParsedConnRecord)]
    flows = normalizer.normalize_batch(
        batch,
        capture_session_id=capture_session_id,
        telemetry_origin="zeek_live" if capture_ingest_time else "zeek_historical",
    )

    host_windows: list[NormalizedZeekHostWindow] = []
    if capture_ingest_time:
        aggregator = ZeekHostWindowAggregator()
        aggregator.ingest_batch(batch, capture_session_id=capture_session_id)
        for conn in conn_records:
            host_windows.append(
                aggregator.evaluate_for_conn(
                    conn,
                    capture_session_id=capture_session_id,
                    auto_ingest=False,
                )
            )

    return flows, host_windows, conn_records


def _match_flow_labels(
    flows: list[NormalizedZeekFlow],
    conn_records: list[ParsedConnRecord],
    labeled_rows: list[LabeledConnRow],
    *,
    ts_tolerance_sec: float = 0.05,
) -> tuple[list[tuple[NormalizedZeekFlow, int, str]], dict[str, int]]:
    """Deterministically join conn.log.labeled ground-truth onto Zeek JSON flows by 5-tuple + ts."""
    conn_by_uid = {c.uid: c for c in conn_records}
    labeled_by_5tuple: dict[tuple[str, int | None, str, int | None, str], list[tuple[int, LabeledConnRow]]] = defaultdict(list)
    for idx, row in enumerate(labeled_rows):
        key = (row.orig_h, row.orig_p, row.resp_h, row.resp_p, row.proto)
        labeled_by_5tuple[key].append((idx, row))

    used_indices: set[int] = set()
    matched: list[tuple[NormalizedZeekFlow, int, str]] = []
    stats = {
        "total_zeek_flows": len(flows),
        "total_labeled_rows": len(labeled_rows),
        "matched_exact_ts": 0,
        "matched_within_tolerance": 0,
        "unmatched_flows": 0,
        "ambiguous_label_conflicts": 0,
    }

    for flow in flows:
        conn = conn_by_uid[flow.event_metadata.flow_uid]
        key = (
            conn.src_ip,
            conn.orig_port,
            conn.dst_ip,
            conn.resp_port,
            (conn.proto or "").strip().lower(),
        )
        cands = [
            (idx, r)
            for idx, r in labeled_by_5tuple.get(key, [])
            if idx not in used_indices
        ]
        if not cands:
            stats["unmatched_flows"] += 1
            continue

        z_ts = flow.event_metadata.ts_utc.timestamp()
        cands.sort(key=lambda item: (abs(item[1].ts - z_ts), item[0]))
        best_idx, best_row = cands[0]
        dt = abs(best_row.ts - z_ts)
        if dt > ts_tolerance_sec:
            stats["unmatched_flows"] += 1
            continue

        # Reject ambiguous matches if multiple unused labeled records sit at the same min dt with conflicting binary labels
        tied = [
            r
            for _, r in cands
            if abs(abs(r.ts - z_ts) - dt) <= 1e-6
        ]
        if len({r.binary_label for r in tied}) > 1:
            stats["ambiguous_label_conflicts"] += 1
            continue

        used_indices.add(best_idx)
        if dt < 1e-3:
            stats["matched_exact_ts"] += 1
        else:
            stats["matched_within_tolerance"] += 1
        matched.append((flow, best_row.binary_label, best_row.detailed_label))

    return matched, stats


def _hash_feature_row(row_vals: tuple[Any, ...]) -> str:
    serialized = json.dumps(row_vals, default=str)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def build_iot23_dataset(
    raw_root: Path,
    *,
    scenarios: tuple[IoT23ScenarioSpec, ...] = IOT23_SCENARIOS,
    ts_tolerance_sec: float = 0.05,
) -> ZeekDatasetBundle:
    """Load extracted IoT-23 Zeek JSON logs, attach scenario labels, and compute dataset validation stats."""
    scenario_dfs: list[pd.DataFrame] = []
    scenario_summaries: list[dict[str, Any]] = []
    total_unmatched = 0
    total_conflicts = 0
    unavailable_telemetry_counts: Counter[str] = Counter()

    for spec in scenarios:
        safe_name = spec.scenario_id.replace("/", "__")
        scen_dir = raw_root / safe_name
        zeek_dir = scen_dir / "zeek_json"
        labeled_path = scen_dir / "conn.log.labeled"
        if not zeek_dir.exists() or not labeled_path.exists():
            raise FileNotFoundError(
                f"Missing extracted scenario files under {scen_dir}. Run download_iot23 first."
            )

        flows, host_windows, conn_records = convert_zeek_dir_to_records(
            zeek_dir,
            capture_session_id=spec.scenario_id,
            capture_ingest_time=False,
        )
        assert host_windows == [], "Offline historical IoT-23 captures must not produce causal host windows"

        labeled_rows = parse_iot23_labeled_conn(labeled_path)
        matched, align_stats = _match_flow_labels(
            flows, conn_records, labeled_rows, ts_tolerance_sec=ts_tolerance_sec
        )
        total_unmatched += align_stats["unmatched_flows"]
        total_conflicts += align_stats["ambiguous_label_conflicts"]

        matched_flows = [m[0] for m in matched]
        feat_df = flows_to_feature_dataframe(matched_flows)
        meta_df = pd.DataFrame(
            {
                "scenario_id": [spec.scenario_id] * len(matched),
                "capture_session_id": [spec.scenario_id] * len(matched),
                "split": [spec.split] * len(matched),
                "device_or_family": [spec.device_or_family] * len(matched),
                "flow_uid": [f.event_metadata.flow_uid for f in matched_flows],
                "ts_utc": [f.event_metadata.ts_utc.isoformat() for f in matched_flows],
                "emission_time_quality": [f.event_metadata.emission_time_quality for f in matched_flows],
                "binary_label": [m[1] for m in matched],
                "detailed_label": [m[2] for m in matched],
                "host_window_available": [False] * len(matched),
            }
        )
        combined = pd.concat([meta_df, feat_df], axis=1)
        scenario_dfs.append(combined)

        detailed_dist = Counter(m[2] for m in matched)
        benign_cnt = sum(1 for _, lbl, _ in matched if lbl == 0)
        malicious_cnt = sum(1 for _, lbl, _ in matched if lbl == 1)

        quic_cnt = int(feat_df["has_quic_enrichment"].sum()) if len(feat_df) else 0
        dns_cnt = int(feat_df["has_dns_enrichment"].sum()) if len(feat_df) else 0
        ssl_cnt = int(feat_df["has_ssl_enrichment"].sum()) if len(feat_df) else 0
        x509_cnt = int(feat_df["x509_enriched"].sum()) if len(feat_df) else 0
        dur_miss_cnt = int(feat_df["duration_missing"].sum()) if len(feat_df) else 0
        pay_miss_cnt = int(feat_df["conn_payload_telemetry_missing"].sum()) if len(feat_df) else 0

        unavailable_telemetry_counts["host_window_rows_unavailable"] += len(matched)
        unavailable_telemetry_counts["quic_rows_zero"] += len(matched) - quic_cnt

        scenario_summaries.append(
            {
                "scenario_id": spec.scenario_id,
                "split": spec.split,
                "device_or_family": spec.device_or_family,
                "scenario_kind": spec.scenario_kind,
                "alignment": align_stats,
                "matched_rows": len(matched),
                "benign_count": benign_cnt,
                "malicious_count": malicious_cnt,
                "detailed_label_counts": dict(sorted(detailed_dist.items())),
                "telemetry_coverage": {
                    "dns_enriched_flows": dns_cnt,
                    "ssl_enriched_flows": ssl_cnt,
                    "x509_enriched_flows": x509_cnt,
                    "quic_enriched_flows": quic_cnt,
                    "duration_missing_flows": dur_miss_cnt,
                    "payload_telemetry_missing_flows": pay_miss_cnt,
                },
            }
        )

    full_df = pd.concat(scenario_dfs, ignore_index=True)

    # Verify zero scenario overlap across splits
    split_scenarios = {
        sp: set(full_df.loc[full_df["split"] == sp, "scenario_id"].unique())
        for sp in ("train", "val", "test")
    }
    assert not (split_scenarios["train"] & split_scenarios["val"]), "Train/Val scenario leakage!"
    assert not (split_scenarios["train"] & split_scenarios["test"]), "Train/Test scenario leakage!"
    assert not (split_scenarios["val"] & split_scenarios["test"]), "Val/Test scenario leakage!"

    # Missingness summary over the 63 ML feature columns
    missingness_summary: dict[str, dict[str, Any]] = {}
    for col in ZEEK_FLOW_FEATURE_COLUMNS:
        n_miss = int(full_df[col].isna().sum())
        if n_miss > 0:
            missingness_summary[col] = {
                "missing_count": n_miss,
                "missing_rate": round(n_miss / len(full_df), 6),
            }

    # Exact feature-vector duplicate audit (excluding metadata/labels/identifiers)
    feat_hashes = [
        _hash_feature_row(tuple(row))
        for row in full_df[list(ZEEK_FLOW_FEATURE_COLUMNS)].itertuples(index=False, name=None)
    ]
    full_df = full_df.copy()
    full_df["_feature_hash"] = feat_hashes

    dup_stats: dict[str, Any] = {}
    split_hash_sets: dict[str, set[str]] = {}
    for sp in ("train", "val", "test"):
        sub = full_df[full_df["split"] == sp]
        total_sp = len(sub)
        uniq_sp = sub["_feature_hash"].nunique()
        split_hash_sets[sp] = set(sub["_feature_hash"].unique())
        dup_stats[sp] = {
            "total_rows": total_sp,
            "unique_feature_vectors": int(uniq_sp),
            "within_split_duplicates": int(total_sp - uniq_sp),
            "within_split_duplicate_rate": round((total_sp - uniq_sp) / max(total_sp, 1), 6),
            "benign_count": int((sub["binary_label"] == 0).sum()),
            "malicious_count": int((sub["binary_label"] == 1).sum()),
        }

    train_test_overlap_hashes = split_hash_sets["train"] & split_hash_sets["test"]
    train_val_overlap_hashes = split_hash_sets["train"] & split_hash_sets["val"]
    test_overlap_rows = int(full_df.loc[full_df["split"] == "test", "_feature_hash"].isin(train_test_overlap_hashes).sum())
    full_df = full_df.drop(columns=["_feature_hash"])

    manifest = {
        "schema_version": ZEEK_ML_SCHEMA_VERSION,
        "dataset": "IoT-23 (9 selected compact Stratosphere scenarios)",
        "zeek_extractor": "Zeek 9.0.2 JSON (`zeek -C -r capture.pcap LogAscii::use_json=T`)",
        "label_join_method": "Deterministic 5-tuple (orig_h, orig_p, resp_h, resp_p, proto) + timestamp <= 50ms against Stratosphere conn.log.labeled; ambiguous conflicts excluded",
        "split_strategy": "Strict capture/scenario-level split (zero shared scenarios across train/val/test)",
        "total_matched_rows": int(len(full_df)),
        "total_unmatched_flows_excluded": total_unmatched,
        "total_ambiguous_conflicts_excluded": total_conflicts,
        "split_summary": dup_stats,
        "cross_split_feature_overlap": {
            "train_val_shared_unique_vectors": len(train_val_overlap_hashes),
            "train_test_shared_unique_vectors": len(train_test_overlap_hashes),
            "test_rows_matching_train_feature_vector": test_overlap_rows,
        },
        "scenarios": scenario_summaries,
        "missingness_summary": missingness_summary,
        "unavailable_telemetry": {
            "zeek_v1_host_window": {
                "available_rows": 0,
                "unavailable_rows": int(len(full_df)),
                "reason": (
                    "Offline IoT-23 captures have ingestion_mode='historical_unrecorded' and "
                    "lack collector t_ingest_utc timestamps; ZeekHostWindowAggregator strictly "
                    "refuses historical timestamp fabrication."
                ),
            },
            "quic_log_enrichment": {
                "enriched_flows": int(full_df["has_quic_enrichment"].sum()),
                "note": "No QUIC/HTTP3 traffic present in these 2018-2019 IoT captures.",
            },
        },
    }

    feature_schema_manifest = {
        "schema_version": ZEEK_ML_SCHEMA_VERSION,
        "total_zeek_flow_fields": len(ZEEK_FLOW_FEATURE_COLUMNS) + len(ZEEK_DIAGNOSTIC_EXCLUDED),
        "ml_feature_count": len(ZEEK_FLOW_FEATURE_COLUMNS),
        "diagnostic_excluded": list(ZEEK_DIAGNOSTIC_EXCLUDED),
        "forbidden_identifiers_excluded": sorted(ZEEK_FORBIDDEN_IDENTIFIER_COLUMNS),
        "feature_groups": {
            "categorical": list(CATEGORICAL_COLS),
            "nullable_boolean_ternary": list(NULLABLE_BOOL_COLS),
            "boolean": list(BOOL_COLS),
            "skewed_numeric_log1p": list(SKEWED_NUMERIC_COLS),
            "bounded_numeric": list(BOUNDED_NUMERIC_COLS),
        },
        "host_window_schema_status": "reserved_unavailable_on_historical_captures",
    }

    return ZeekDatasetBundle(
        df=full_df,
        manifest=manifest,
        feature_schema_manifest=feature_schema_manifest,
    )


def render_dataset_validation_report(manifest: dict[str, Any]) -> str:
    """Format a human-readable Markdown validation report from dataset_manifest."""
    lines = [
        "# ThreatLens Phase C Step 3 — Zeek IoT-23 Dataset Validation Report",
        "",
        f"- **Schema Version:** `{manifest['schema_version']}`",
        f"- **Extractor:** {manifest['zeek_extractor']}",
        f"- **Label Join:** {manifest['label_join_method']}",
        f"- **Split Strategy:** {manifest['split_strategy']}",
        f"- **Total Matched Labeled Flows:** `{manifest['total_matched_rows']:,}`",
        f"- **Unmatched Flows Excluded:** `{manifest['total_unmatched_flows_excluded']}`",
        f"- **Ambiguous Label Conflicts Excluded:** `{manifest['total_ambiguous_conflicts_excluded']}`",
        "",
        "## 1. Split Distribution & Feature Deduplication",
        "",
        "| Split | Total Rows | Benign | Malicious | Unique Feature Vectors | Within-Split Duplicates |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for sp in ("train", "val", "test"):
        s = manifest["split_summary"][sp]
        lines.append(
            f"| `{sp}` | {s['total_rows']:,} | {s['benign_count']:,} | {s['malicious_count']:,} | "
            f"{s['unique_feature_vectors']:,} | {s['within_split_duplicates']:,} ({s['within_split_duplicate_rate']*100:.1f}%) |"
        )

    overlap = manifest["cross_split_feature_overlap"]
    lines.extend(
        [
            "",
            f"- **Cross-split exact feature-vector overlap (`train` vs `val`):** `{overlap['train_val_shared_unique_vectors']:,}` unique feature vectors",
            f"- **Cross-split exact feature-vector overlap (`train` vs `test`):** `{overlap['train_test_shared_unique_vectors']:,}` unique vectors (`{overlap['test_rows_matching_train_feature_vector']:,}` test rows — note identical `S0` scan signatures across scenarios are evaluated both with and without train-overlapping vectors in the evaluation report).",
            "",
            "## 2. Per-Scenario Breakdown",
            "",
            "| Scenario | Split | Device / Malware | Total | Benign | Malicious | Detailed Labels | Exact Match Rate |",
            "|---|---|---|---:|---:|---:|---|---:|",
        ]
    )
    for sc in manifest["scenarios"]:
        al = sc["alignment"]
        tot_z = max(al["total_zeek_flows"], 1)
        exact_rate = (al["matched_exact_ts"] + al["matched_within_tolerance"]) / tot_z
        det = ", ".join(f"{k}:{v}" for k, v in sc["detailed_label_counts"].items())
        lines.append(
            f"| `{sc['scenario_id']}` | `{sc['split']}` | {sc['device_or_family']} | "
            f"{sc['matched_rows']:,} | {sc['benign_count']:,} | {sc['malicious_count']:,} | {det} | {exact_rate*100:.2f}% |"
        )

    lines.extend(
        [
            "",
            "## 3. Missing Telemetry & Unavailable Features",
            "",
            f"- **`zeek_v1_host_window` (`60s` sliding window):** Unavailable (`0 / {manifest['total_matched_rows']:,}` rows) — {manifest['unavailable_telemetry']['zeek_v1_host_window']['reason']}",
            f"- **`quic.log` enrichment:** `{manifest['unavailable_telemetry']['quic_log_enrichment']['enriched_flows']}` rows — {manifest['unavailable_telemetry']['quic_log_enrichment']['note']}",
            "",
            "| Feature | Missing Count | Missing Rate |",
            "|---|---:|---:|",
        ]
    )
    for col, info in manifest["missingness_summary"].items():
        lines.append(f"| `{col}` | {info['missing_count']:,} | {info['missing_rate']*100:.2f}% |")

    return "\n".join(lines) + "\n"
