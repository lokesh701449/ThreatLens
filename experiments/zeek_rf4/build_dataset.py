"""Scenario-separated RF_4 dataset builder and feature/dataset manifest generator.

Reads raw IoT-23 scenarios read-only, computes flow-level and non-causal historical
60-second host-window behavioural features, verifies leakage & split integrity,
and writes artifacts solely under experiments/zeek_rf4/results/.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import sys
from typing import Any

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from experiments.zeek_rf4.extractor import extract_rf4_scenario_dataframe  # noqa: E402
from experiments.zeek_rf4.schema import (  # noqa: E402
    RF4_EXCLUDED_V1_FLOW_COLS,
    RF4_FEATURE_COLUMNS,
    RF4_FLOW_BOOL_COLS,
    RF4_FLOW_BOUNDED_NUMERIC_COLS,
    RF4_FLOW_CATEGORICAL_COLS,
    RF4_FLOW_FEATURE_COLUMNS,
    RF4_FLOW_NULLABLE_BOOL_COLS,
    RF4_FLOW_SKEWED_NUMERIC_COLS,
    RF4_FORBIDDEN_COLUMNS,
    RF4_HISTORICAL_TIME_BASIS,
    RF4_METADATA_COLUMNS,
    RF4_SCHEMA_VERSION,
    RF4_WIN_BOOL_COLS,
    RF4_WIN_BOUNDED_NUMERIC_COLS,
    RF4_WIN_SKEWED_NUMERIC_COLS,
    RF4_WINDOW_FEATURE_COLUMNS,
    validate_rf4_schema_integrity,
)


@dataclass(frozen=True)
class RF4ScenarioSource:
    scenario_id: str
    split: str  # "train" | "val" | "test"
    device_or_family: str
    root_kind: str  # "iot23" | "external"
    rel_dir: str
    max_flood_benign_other: int | None = None
    max_flood_malicious_s0: int | None = None


DEFAULT_RF4_SCENARIOS: tuple[RF4ScenarioSource, ...] = (
    # Train (5 scenarios)
    RF4ScenarioSource("CTU-Honeypot-Capture-4-1", "train", "Philips Hue Bridge (Benign)", "iot23", "CTU-Honeypot-Capture-4-1"),
    RF4ScenarioSource("CTU-IoT-Malware-Capture-20-1", "train", "Torii (RPi-01)", "iot23", "CTU-IoT-Malware-Capture-20-1"),
    RF4ScenarioSource("CTU-IoT-Malware-Capture-34-1", "train", "Mirai (RPi-02)", "iot23", "CTU-IoT-Malware-Capture-34-1"),
    RF4ScenarioSource("CTU-IoT-Malware-Capture-42-1", "train", "Trojan (RPi-04)", "iot23", "CTU-IoT-Malware-Capture-42-1"),
    RF4ScenarioSource(
        "CTU-IoT-Malware-Capture-1-1",
        "train",
        "Hide and Seek",
        "external",
        "1-1",
        max_flood_benign_other=25_000,
        max_flood_malicious_s0=25_000,
    ),
    # Val (3 scenarios)
    RF4ScenarioSource("CTU-Honeypot-Capture-5-1", "val", "Amazon Echo Dot (Benign)", "iot23", "CTU-Honeypot-Capture-5-1"),
    RF4ScenarioSource("CTU-IoT-Malware-Capture-21-1", "val", "Torii (RPi-05)", "iot23", "CTU-IoT-Malware-Capture-21-1"),
    RF4ScenarioSource(
        "CTU-IoT-Malware-Capture-48-1",
        "val",
        "Mirai (Attack + C&C + PortScan)",
        "external",
        "48-1",
        max_flood_benign_other=25_000,
        max_flood_malicious_s0=25_000,
    ),
    # Test (3 scenarios — strictly held-out, zero downsampling)
    RF4ScenarioSource("CTU-Honeypot-Capture-7-1/Somfy-01", "test", "Somfy Gateway (Benign)", "iot23", "CTU-Honeypot-Capture-7-1__Somfy-01"),
    RF4ScenarioSource("CTU-IoT-Malware-Capture-8-1", "test", "Hakai", "iot23", "CTU-IoT-Malware-Capture-8-1"),
    RF4ScenarioSource("CTU-IoT-Malware-Capture-3-1", "test", "Muhstik", "iot23", "CTU-IoT-Malware-Capture-3-1"),
)


def validate_scenario_split_separation(scenarios: tuple[RF4ScenarioSource, ...]) -> None:
    """Assert zero scenario_id overlap across train, val, and test splits."""
    by_split: dict[str, set[str]] = {"train": set(), "val": set(), "test": set()}
    seen_all: set[str] = set()
    for spec in scenarios:
        if spec.split not in by_split:
            raise ValueError(f"Unsupported split {spec.split!r}")
        if spec.scenario_id in seen_all:
            raise ValueError(f"Duplicate scenario_id across splits: {spec.scenario_id}")
        seen_all.add(spec.scenario_id)
        by_split[spec.split].add(spec.scenario_id)

    assert not (by_split["train"] & by_split["val"])
    assert not (by_split["train"] & by_split["test"])
    assert not (by_split["val"] & by_split["test"])


def build_feature_manifest() -> dict[str, Any]:
    """Build exact versioned RF_4 feature manifest documenting groups, exclusions, and time basis."""
    validate_rf4_schema_integrity()
    return {
        "schema_version": RF4_SCHEMA_VERSION,
        "historical_window_time_basis": RF4_HISTORICAL_TIME_BASIS,
        "live_window_contract": "zeek.windowing.ZeekHostWindowAggregator (causal t_ingest_utc)",
        "total_ml_feature_count": len(RF4_FEATURE_COLUMNS),
        "flow_feature_count": len(RF4_FLOW_FEATURE_COLUMNS),
        "window_feature_count": len(RF4_WINDOW_FEATURE_COLUMNS),
        "metadata_column_count": len(RF4_METADATA_COLUMNS),
        "feature_groups": {
            "flow_categoricals": list(RF4_FLOW_CATEGORICAL_COLS),
            "flow_nullable_booleans": list(RF4_FLOW_NULLABLE_BOOL_COLS),
            "flow_booleans": list(RF4_FLOW_BOOL_COLS),
            "flow_skewed_numerics": list(RF4_FLOW_SKEWED_NUMERIC_COLS),
            "flow_bounded_numerics": list(RF4_FLOW_BOUNDED_NUMERIC_COLS),
            "window_booleans": list(RF4_WIN_BOOL_COLS),
            "window_skewed_numerics": list(RF4_WIN_SKEWED_NUMERIC_COLS),
            "window_bounded_numerics": list(RF4_WIN_BOUNDED_NUMERIC_COLS),
        },
        "metadata_columns": list(RF4_METADATA_COLUMNS),
        "explicitly_excluded_columns": sorted(RF4_FORBIDDEN_COLUMNS),
        "excluded_v1_flow_columns": sorted(RF4_EXCLUDED_V1_FLOW_COLS),
    }


def generate_rf4_dataset(
    *,
    raw_iot23_root: Path = Path("data/raw/iot23"),
    external_root: Path = Path("/tmp/threatlens-rf3-external"),
    scenarios: tuple[RF4ScenarioSource, ...] = DEFAULT_RF4_SCENARIOS,
    out_dir: Path = Path("experiments/zeek_rf4/results"),
    window_seconds: float = 60.0,
    ts_tolerance_sec: float = 0.05,
    sample_seed: int = 42,
) -> tuple[pd.DataFrame, dict[str, Any], dict[str, Any]]:
    """Build full scenario-separated RF_4 dataset and save Parquet + JSON manifests."""
    validate_rf4_schema_integrity()
    validate_scenario_split_separation(scenarios)

    scenario_dfs: list[pd.DataFrame] = []
    scenario_summaries: list[dict[str, Any]] = []

    for spec in scenarios:
        base_root = raw_iot23_root if spec.root_kind == "iot23" else external_root
        scen_dir = base_root / spec.rel_dir
        zeek_dir = scen_dir / "zeek_json"
        labeled_path = scen_dir / "conn.log.labeled"
        if not zeek_dir.exists() or not labeled_path.exists():
            raise FileNotFoundError(
                f"Missing scenario files for {spec.scenario_id} under {scen_dir}"
            )

        print(f"Extracting RF_4 features for {spec.scenario_id} ({spec.split})...", flush=True)
        df_s, summ = extract_rf4_scenario_dataframe(
            zeek_dir,
            scenario_id=spec.scenario_id,
            split=spec.split,
            device_or_family=spec.device_or_family,
            labeled_path=labeled_path,
            window_seconds=window_seconds,
            ts_tolerance_sec=ts_tolerance_sec,
            max_flood_benign_other=spec.max_flood_benign_other,
            max_flood_malicious_s0=spec.max_flood_malicious_s0,
            sample_seed=sample_seed,
        )
        summ["source_root_kind"] = spec.root_kind
        scenario_dfs.append(df_s)
        scenario_summaries.append(summ)

    combined = pd.concat(scenario_dfs, ignore_index=True)

    # Verify zero forbidden leakage in combined feature frame
    assert set(RF4_FEATURE_COLUMNS).issubset(set(combined.columns))
    assert (combined["window_time_basis"] == RF4_HISTORICAL_TIME_BASIS).all()

    # Check train/val/test scenario disjointness inside materialized dataset
    for a, b in (("train", "val"), ("train", "test"), ("val", "test")):
        sa = set(combined.loc[combined["split"] == a, "scenario_id"].unique())
        sb = set(combined.loc[combined["split"] == b, "scenario_id"].unique())
        assert not (sa & sb), f"Scenario overlap detected between {a} and {b}: {sa & sb}"

    # Compute missingness and unsupported telemetry diagnostics across RF4_FEATURE_COLUMNS
    total_rows = len(combined)
    missing_counts = {col: int(combined[col].isna().sum()) for col in RF4_FEATURE_COLUMNS}
    missing_rates = {
        col: round(missing_counts[col] / total_rows, 6) if total_rows > 0 else 0.0
        for col in RF4_FEATURE_COLUMNS
    }
    unsupported_features = [
        col
        for col in RF4_FEATURE_COLUMNS
        if missing_counts[col] == total_rows or combined[col].nunique(dropna=True) <= 1
    ]

    split_summary: dict[str, Any] = {}
    for sp in ("train", "val", "test"):
        sub = combined[combined["split"] == sp]
        slice_counts = sub["flow_slice_kind"].value_counts().to_dict()
        split_summary[sp] = {
            "scenarios": sorted(sub["scenario_id"].unique().tolist()),
            "total_rows": int(len(sub)),
            "benign_rows": int((sub["binary_label"] == 0).sum()),
            "malicious_rows": int((sub["binary_label"] == 1).sum()),
            "slice_counts": {str(k): int(v) for k, v in slice_counts.items()},
        }

    out_dir.mkdir(parents=True, exist_ok=True)
    parquet_path = out_dir / "rf4_dataset.parquet"
    combined.to_parquet(parquet_path, index=False, compression="snappy")

    feat_manifest = build_feature_manifest()
    dataset_manifest = {
        "schema_version": RF4_SCHEMA_VERSION,
        "window_time_basis": RF4_HISTORICAL_TIME_BASIS,
        "dataset_path": str(parquet_path),
        "total_rows": total_rows,
        "total_benign": int((combined["binary_label"] == 0).sum()),
        "total_malicious": int((combined["binary_label"] == 1).sum()),
        "splits": split_summary,
        "scenarios": scenario_summaries,
        "missing_counts": missing_counts,
        "missing_rates": missing_rates,
        "unsupported_or_constant_features": unsupported_features,
        "sampling_policy": {
            "sample_seed": sample_seed,
            "flood_caps": {
                s.scenario_id: {
                    "max_flood_benign_other": s.max_flood_benign_other,
                    "max_flood_malicious_s0": s.max_flood_malicious_s0,
                }
                for s in scenarios
                if s.max_flood_benign_other is not None or s.max_flood_malicious_s0 is not None
            },
            "note": "Chronological 60s host windows were computed over 100% of full-stream flows BEFORE flood downsampling; 100% of benign_s0_tcp and malicious_non_syn flows were retained.",
        },
    }

    (out_dir / "rf4_feature_manifest.json").write_text(
        json.dumps(feat_manifest, indent=2) + "\n", encoding="utf-8"
    )
    (out_dir / "rf4_dataset_manifest.json").write_text(
        json.dumps(dataset_manifest, indent=2) + "\n", encoding="utf-8"
    )
    return combined, feat_manifest, dataset_manifest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--raw-iot23-root", type=Path, default=Path("data/raw/iot23"))
    parser.add_argument("--external-root", type=Path, default=Path("/tmp/threatlens-rf3-external"))
    parser.add_argument("--out-dir", type=Path, default=Path("experiments/zeek_rf4/results"))
    args = parser.parse_args()

    _, feat_m, data_m = generate_rf4_dataset(
        raw_iot23_root=args.raw_iot23_root,
        external_root=args.external_root,
        out_dir=args.out_dir,
    )
    print(json.dumps({"feature_manifest_counts": {
        "total_ml_features": feat_m["total_ml_feature_count"],
        "flow_features": feat_m["flow_feature_count"],
        "window_features": feat_m["window_feature_count"],
    }, "dataset_summary": {
        "total_rows": data_m["total_rows"],
        "splits": data_m["splits"],
        "unsupported_or_constant_features": data_m["unsupported_or_constant_features"],
    }}, indent=2))


if __name__ == "__main__":
    main()
