"""End-to-end Phase C Step 3 pipeline driver for Zeek IoT-23 models."""

from dataclasses import asdict
import json
from pathlib import Path
import sys

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.zeek.dataset import (  # noqa: E402
    build_iot23_dataset,
    render_dataset_validation_report,
)
from ml.zeek.download_iot23 import IOT23_SCENARIOS, prepare_iot23_scenarios  # noqa: E402
from ml.zeek.train_autoencoder import ZeekAEConfig, train_zeek_autoencoder  # noqa: E402
from ml.zeek.train_rf import ZeekRFConfig, train_zeek_random_forest  # noqa: E402


def _fmt(val: float | None, *, pct: bool = False) -> str:
    if val is None:
        return "N/A"
    return f"{val * 100:.2f}%" if pct else f"{val:.4f}"


def render_evaluation_report(
    manifest: dict,
    rf_metrics: dict,
    ae_metrics: dict,
) -> str:
    """Render concise, factual Phase C Step 3 evaluation Markdown report."""
    rf_test = rf_metrics["test_metrics"]
    rf_val = rf_metrics["val_metrics"]
    rf_sens = rf_metrics["test_non_overlapping_sensitivity"]
    ae_test = ae_metrics["test_metrics_at_primary"]
    ae_sens = ae_metrics["test_non_overlapping_sensitivity"]

    lines = [
        "# ThreatLens Phase C Step 3 — Zeek-Native RF & Autoencoder Evaluation Report",
        "",
        "## 1. Experimental Setup & Isolation",
        "",
        f"- **Dataset:** {manifest['dataset']} ({manifest['total_matched_rows']:,} matched flows across 9 isolated captures)",
        f"- **Schema Version:** `{manifest['schema_version']}` (`{rf_metrics['raw_feature_count']}` raw flow ML features -> `{rf_metrics['transformed_feature_count']}` transformed RF features / `{ae_metrics['transformed_feature_count']}` scaled AE features)",
        "- **Split Strategy:** Scenario-level (`train`: 4 scenarios, `val`: 2 scenarios, `test`: 3 completely unseen scenarios including unseen malware families `Hakai` and `Muhstik` plus unseen benign `Somfy-01`).",
        "- **NSL-KDD Isolation:** Zero modifications to NSL-KDD models, thresholds (`0.210598`), `ml/artifacts/`, FastAPI backend, dashboard, or `data/netguard.db`.",
        f"- **Host Window Availability Note:** {manifest['unavailable_telemetry']['zeek_v1_host_window']['reason']}",
        "",
        "## 2. Random Forest Results (`ml/zeek/artifacts/zeek_rf_model.joblib`)",
        "",
        "| Split | Total | Benign | Malicious | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name, m in [
        ("Train", rf_metrics["train_metrics"]),
        ("Validation", rf_val),
        ("Unseen Test (All)", rf_test),
        ("Unseen Test (Non-Overlapping Vectors)", rf_sens),
    ]:
        if not m:
            continue
        sup = m["support"]
        lines.append(
            f"| {name} | {sup['total']:,} | {sup['benign']:,} | {sup['malicious']:,} | "
            f"{_fmt(m['precision'], pct=True)} | {_fmt(m['recall'], pct=True)} | {_fmt(m['f1'], pct=True)} | "
            f"{_fmt(m['fpr'], pct=True)} | {_fmt(m['fnr'], pct=True)} | {_fmt(m['roc_auc'])} | {_fmt(m['pr_auc'])} |"
        )

    cm_rf = rf_test["confusion_matrix"]
    lines.extend(
        [
            "",
            f"- **RF Test Confusion Matrix:** `TN={cm_rf['tn']:,}`, `FP={cm_rf['fp']:,}`, `FN={cm_rf['fn']:,}`, `TP={cm_rf['tp']:,}`",
            "",
            "### RF Per-Scenario Breakdown (Validation & Unseen Test)",
            "",
            "| Scenario | Split | Benign | Malicious | Precision | Recall | F1 | FPR | FNR |",
            "|---|---|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for sp, d in [("val", rf_metrics["val_per_scenario"]), ("test", rf_metrics["test_per_scenario"])]:
        for scen_id, m in d.items():
            sup = m["support"]
            lines.append(
                f"| `{scen_id}` | `{sp}` | {sup['benign']:,} | {sup['malicious']:,} | "
                f"{_fmt(m['precision'], pct=True)} | {_fmt(m['recall'], pct=True)} | {_fmt(m['f1'], pct=True)} | "
                f"{_fmt(m['fpr'], pct=True)} | {_fmt(m['fnr'], pct=True)} |"
            )

    lines.extend(
        [
            "",
            "### Top 10 Zeek RF Feature Importances",
            "",
            "| Rank | Feature | Importance |",
            "|---:|---|---:|",
        ]
    )
    for idx, item in enumerate(rf_metrics["top_feature_importances"][:10], start=1):
        lines.append(f"| {idx} | `{item['feature']}` | {item['importance']:.6f} |")

    cm_ae = ae_test["confusion_matrix"]
    lines.extend(
        [
            "",
            "## 3. Zeek Autoencoder Results (`ml/zeek/artifacts/zeek_autoencoder.pt`)",
            "",
            f"- **Training Data:** Exclusively `{ae_metrics['training_summary']['benign_train_fit_rows']:,}` benign train rows (`{ae_metrics['training_summary']['benign_train_early_stop_rows']:,}` internal benign early-stop rows; `epochs_ran={ae_metrics['training_summary']['epochs_ran']}`).",
            f"- **Threshold Calibration:** Calibrated exclusively on `{ae_metrics['training_summary']['benign_val_calibration_rows']:,}` benign validation rows; selected `{ae_metrics['primary_threshold_name']} = {ae_metrics['primary_threshold']:.6f}` (does NOT reuse NSL-KDD threshold).",
            f"- **Primary Unseen Test Confusion Matrix (`{ae_metrics['primary_threshold_name']}`):** `TN={cm_ae['tn']:,}`, `FP={cm_ae['fp']:,}`, `FN={cm_ae['fn']:,}`, `TP={cm_ae['tp']:,}`",
            "",
            "| Quantile | Threshold (MSE) | Test Precision | Test Recall | Test F1 | Test FPR | Test FNR | ROC-AUC | PR-AUC |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for q_name, entry in ae_metrics["threshold_sweep"].items():
        tm = entry["test_metrics"]
        lines.append(
            f"| `{q_name}` | `{entry['threshold']:.6f}` | {_fmt(tm['precision'], pct=True)} | "
            f"{_fmt(tm['recall'], pct=True)} | {_fmt(tm['f1'], pct=True)} | "
            f"{_fmt(tm['fpr'], pct=True)} | {_fmt(tm['fnr'], pct=True)} | "
            f"{_fmt(tm['roc_auc'])} | {_fmt(tm['pr_auc'])} |"
        )

    if ae_sens:
        lines.extend(
            [
                "",
                f"- **AE Unseen Test Non-Overlapping Sensitivity (`{ae_metrics['primary_threshold_name']}`):** "
                f"Precision={_fmt(ae_sens['precision'], pct=True)}, Recall={_fmt(ae_sens['recall'], pct=True)}, "
                f"F1={_fmt(ae_sens['f1'], pct=True)}, FPR={_fmt(ae_sens['fpr'], pct=True)}, "
                f"ROC-AUC={_fmt(ae_sens['roc_auc'])}, PR-AUC={_fmt(ae_sens['pr_auc'])}.",
            ]
        )

    lines.extend(
        [
            "",
            "### AE Per-Scenario Breakdown at Primary Threshold",
            "",
            "| Scenario | Benign | Malicious | Precision | Recall | F1 | FPR | FNR | ROC-AUC | PR-AUC |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
    )
    for scen_id, m in ae_metrics["test_per_scenario_at_primary"].items():
        sup = m["support"]
        lines.append(
            f"| `{scen_id}` | {sup['benign']:,} | {sup['malicious']:,} | "
            f"{_fmt(m['precision'], pct=True)} | {_fmt(m['recall'], pct=True)} | {_fmt(m['f1'], pct=True)} | "
            f"{_fmt(m['fpr'], pct=True)} | {_fmt(m['fnr'], pct=True)} | {_fmt(m['roc_auc'])} | {_fmt(m['pr_auc'])} |"
        )

    lines.extend(
        [
            "",
            "## 4. Limitations & Honest Caveats",
            "",
            "1. **Historical Telemetry Constraints:** Offline IoT-23 captures lack real collector `t_ingest_utc`, so `zeek_v1_host_window` (`60s` sliding window) features could not be populated causally without timestamp fabrication and were excluded from this offline baseline.",
            "2. **Benchmark Scope & Generalization Caveat:** Evaluation uses 9 IoT-23 lab captures (2018-2019 IoT devices, zero QUIC/HTTP3 traffic, limited pure-benign device diversity). High benchmark scores do not claim production enterprise readiness without live site-specific Zeek validation.",
            "3. **Prototype Status:** Models are offline artifacts under `ml/zeek/artifacts/` only; no FastAPI endpoints, React dashboard wiring, or blocking policies have been connected.",
        ]
    )

    return "\n".join(lines) + "\n"


def run_pipeline(
    *,
    raw_root: Path = Path("data/raw/iot23"),
    artifacts_dir: Path = Path("ml/zeek/artifacts"),
    results_dir: Path = Path("experiments/zeek/results"),
) -> dict:
    """Execute download/extraction, dataset validation, RF training, AE training, and reporting."""
    results_dir.mkdir(parents=True, exist_ok=True)
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    prepare_iot23_scenarios(raw_root, scenarios=IOT23_SCENARIOS)
    bundle = build_iot23_dataset(raw_root, scenarios=IOT23_SCENARIOS)

    rf_cfg = ZeekRFConfig()
    ae_cfg = ZeekAEConfig()
    training_config = {
        "schema_version": bundle.manifest["schema_version"],
        "split_scenarios": {
            sp: [s.scenario_id for s in IOT23_SCENARIOS if s.split == sp]
            for sp in ("train", "val", "test")
        },
        "random_forest": asdict(rf_cfg),
        "autoencoder": asdict(ae_cfg),
    }

    rf_metrics = train_zeek_random_forest(bundle.df, artifacts_dir=artifacts_dir, config=rf_cfg)
    ae_metrics = train_zeek_autoencoder(bundle.df, artifacts_dir=artifacts_dir, config=ae_cfg)

    eval_payload = {
        "schema_version": bundle.manifest["schema_version"],
        "dataset_summary": bundle.manifest["split_summary"],
        "random_forest": rf_metrics,
        "autoencoder": ae_metrics,
    }

    (results_dir / "dataset_manifest.json").write_text(
        json.dumps(bundle.manifest, indent=2) + "\n", encoding="utf-8"
    )
    (results_dir / "feature_schema_manifest.json").write_text(
        json.dumps(bundle.feature_schema_manifest, indent=2) + "\n", encoding="utf-8"
    )
    (results_dir / "training_config.json").write_text(
        json.dumps(training_config, indent=2) + "\n", encoding="utf-8"
    )
    (results_dir / "dataset_validation_report.md").write_text(
        render_dataset_validation_report(bundle.manifest), encoding="utf-8"
    )
    (results_dir / "evaluation_metrics.json").write_text(
        json.dumps(eval_payload, indent=2) + "\n", encoding="utf-8"
    )
    (results_dir / "evaluation_report.md").write_text(
        render_evaluation_report(bundle.manifest, rf_metrics, ae_metrics), encoding="utf-8"
    )

    return eval_payload


if __name__ == "__main__":
    summary = run_pipeline()
    print(
        json.dumps(
            {
                "rf_test": summary["random_forest"]["test_metrics"],
                "ae_test_primary": summary["autoencoder"]["test_metrics_at_primary"],
            },
            indent=2,
        )
    )
