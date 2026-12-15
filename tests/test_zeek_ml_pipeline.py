"""Unit and synthetic integration tests for Phase C Step 3 Zeek ML pipeline."""

from datetime import datetime, timezone
import json
from pathlib import Path
import sys

import joblib
import numpy as np
import pandas as pd
import pytest
import torch

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from ml.zeek.dataset import (  # noqa: E402
    _match_flow_labels,
    build_iot23_dataset,
    convert_zeek_dir_to_records,
    parse_iot23_labeled_conn,
)
from ml.zeek.download_iot23 import IoT23ScenarioSpec  # noqa: E402
from ml.zeek.preprocessing import (  # noqa: E402
    ZEEK_DIAGNOSTIC_EXCLUDED,
    ZEEK_FLOW_FEATURE_COLUMNS,
    ZEEK_FORBIDDEN_IDENTIFIER_COLUMNS,
    validate_feature_schema_integrity,
)
from ml.zeek.train_autoencoder import (  # noqa: E402
    ZeekAEConfig,
    ZeekAutoencoder,
    train_zeek_autoencoder,
)
from ml.zeek.train_rf import ZeekRFConfig, train_zeek_random_forest  # noqa: E402
from zeek.schemas import ZeekFlowFeatures  # noqa: E402


def _write_labeled_tsv(path: Path, rows: list[dict]) -> None:
    header = "\n".join(
        [
            "#separator \\x09",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tlabel\tdetailed-label",
        ]
    )
    lines = [header]
    for r in rows:
        # Test IoT-23 style space-separated trailing columns too
        lines.append(
            f"{r['ts']}\t{r['uid']}\t{r['orig_h']}\t{r['orig_p']}\t{r['resp_h']}\t{r['resp_p']}\t"
            f"{r['proto']}\t-\t-\t-\t-\tSF\t-\t-\t0\tShADafF\t1\t60\t1\t60\t"
            f"-   {r['label']}   {r['detailed']}"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_conn_json(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


def test_zeek_ml_feature_schema_and_forbidden_columns():
    validate_feature_schema_integrity()
    assert len(ZEEK_FLOW_FEATURE_COLUMNS) == 63
    assert set(ZEEK_FLOW_FEATURE_COLUMNS) | set(ZEEK_DIAGNOSTIC_EXCLUDED) == set(
        ZeekFlowFeatures.model_fields.keys()
    )
    assert not (set(ZEEK_FLOW_FEATURE_COLUMNS) & ZEEK_FORBIDDEN_IDENTIFIER_COLUMNS)


def test_convert_zeek_dir_historical_vs_collector_ingest(tmp_path: Path):
    t0 = datetime(2026, 12, 14, 11, 0, 0, tzinfo=timezone.utc).timestamp()
    _write_conn_json(
        tmp_path / "conn.log",
        [
            {
                "ts": t0,
                "uid": "U1",
                "id.orig_h": "192.0.2.1",
                "id.orig_p": 50000,
                "id.resp_h": "198.51.100.1",
                "id.resp_p": 443,
                "proto": "tcp",
                "ip_proto": 6,
                "conn_state": "SF",
                "orig_ip_bytes": 100,
                "resp_ip_bytes": 200,
                "orig_pkts": 2,
                "resp_pkts": 3,
            }
        ],
    )

    flows_hist, win_hist, _ = convert_zeek_dir_to_records(
        tmp_path, capture_session_id="hist_s1", capture_ingest_time=False
    )
    assert len(flows_hist) == 1
    assert win_hist == []
    assert flows_hist[0].event_metadata.t_ingest_utc is None

    flows_live, win_live, _ = convert_zeek_dir_to_records(
        tmp_path, capture_session_id="live_s1", capture_ingest_time=True
    )
    assert len(flows_live) == 1
    assert len(win_live) == 1
    assert flows_live[0].event_metadata.t_ingest_utc is not None
    assert win_live[0].host_window_features.win_flow_count == 1


def test_iot23_label_parser_and_conflict_exclusion(tmp_path: Path):
    t0 = 1797234500.0
    zeek_dir = tmp_path / "zeek_json"
    _write_conn_json(
        zeek_dir / "conn.log",
        [
            {"ts": t0, "uid": "Z1", "id.orig_h": "192.0.2.1", "id.orig_p": 1111, "id.resp_h": "198.51.100.1", "id.resp_p": 80, "proto": "tcp"},
            {"ts": t0 + 1.0, "uid": "Z_CONFLICT", "id.orig_h": "192.0.2.2", "id.orig_p": 2222, "id.resp_h": "198.51.100.2", "id.resp_p": 80, "proto": "tcp"},
            {"ts": t0 + 5.0, "uid": "Z_UNMATCHED", "id.orig_h": "192.0.2.9", "id.orig_p": 3333, "id.resp_h": "198.51.100.9", "id.resp_p": 443, "proto": "tcp"},
        ],
    )
    labeled_path = tmp_path / "conn.log.labeled"
    _write_labeled_tsv(
        labeled_path,
        [
            {"ts": t0, "uid": "B1", "orig_h": "192.0.2.1", "orig_p": 1111, "resp_h": "198.51.100.1", "resp_p": 80, "proto": "tcp", "label": "Benign", "detailed": "-"},
            {"ts": t0 + 1.0, "uid": "B2", "orig_h": "192.0.2.2", "orig_p": 2222, "resp_h": "198.51.100.2", "resp_p": 80, "proto": "tcp", "label": "Benign", "detailed": "-"},
            {"ts": t0 + 1.0, "uid": "B3", "orig_h": "192.0.2.2", "orig_p": 2222, "resp_h": "198.51.100.2", "resp_p": 80, "proto": "tcp", "label": "Malicious", "detailed": "C&C"},
        ],
    )

    flows, _, conn_recs = convert_zeek_dir_to_records(zeek_dir, capture_session_id="s1", capture_ingest_time=False)
    labeled_rows = parse_iot23_labeled_conn(labeled_path)
    matched, stats = _match_flow_labels(flows, conn_recs, labeled_rows)

    assert len(matched) == 1
    assert matched[0][0].event_metadata.flow_uid == "Z1"
    assert matched[0][1] == 0
    assert stats["matched_exact_ts"] == 1
    assert stats["ambiguous_label_conflicts"] == 1
    assert stats["unmatched_flows"] == 1


def _make_synthetic_scenario(
    raw_root: Path,
    *,
    scenario_id: str,
    split: str,
    device_or_family: str,
    benign_count: int,
    malicious_count: int,
    t_offset: float,
) -> IoT23ScenarioSpec:
    safe = scenario_id.replace("/", "__")
    scen_dir = raw_root / safe
    zeek_dir = scen_dir / "zeek_json"
    t0 = 1797234500.0 + t_offset

    conn_rows = []
    dns_rows = []
    labeled_rows = []

    for i in range(benign_count):
        ts = t0 + i * 0.5
        uid = f"{safe}_B_{i}"
        conn_rows.append(
            {
                "ts": ts,
                "uid": uid,
                "id.orig_h": "192.0.2.10",
                "id.orig_p": 50000 + i,
                "id.resp_h": "198.51.100.53",
                "id.resp_p": 443,
                "proto": "tcp",
                "ip_proto": 6,
                "service": "ssl",
                "conn_state": "SF",
                "history": "ShADadFf",
                "duration": 0.4 + (i % 5) * 0.1,
                "orig_bytes": 250 + i,
                "resp_bytes": 1200 + i,
                "orig_ip_bytes": 400 + i,
                "resp_ip_bytes": 1400 + i,
                "orig_pkts": 5,
                "resp_pkts": 6,
                "missed_bytes": 0,
            }
        )
        if i % 3 == 0:
            dns_rows.append({"ts": ts, "uid": uid, "id.orig_h": "192.0.2.10", "query": "api.device.local", "qtype_name": "A", "rcode_name": "NOERROR", "answers": ["198.51.100.53"], "TTLs": [60.0]})
        labeled_rows.append(
            {"ts": ts, "uid": uid, "orig_h": "192.0.2.10", "orig_p": 50000 + i, "resp_h": "198.51.100.53", "resp_p": 443, "proto": "tcp", "label": "Benign", "detailed": "-"}
        )

    for j in range(malicious_count):
        ts = t0 + 1000.0 + j * 0.5
        uid = f"{safe}_M_{j}"
        # Keep missing duration & orig_bytes on half of malicious S0 scans
        row = {
            "ts": ts,
            "uid": uid,
            "id.orig_h": "192.0.2.10",
            "id.orig_p": 60000 + j,
            "id.resp_h": f"203.0.113.{(j % 50) + 1}",
            "id.resp_p": 23,
            "proto": "tcp",
            "ip_proto": 6,
            "conn_state": "S0",
            "history": "S",
            "orig_ip_bytes": 180,
            "resp_ip_bytes": 0,
            "orig_pkts": 3,
            "resp_pkts": 0,
            "missed_bytes": 0,
        }
        if j % 2 == 1:
            row["duration"] = 3.1
            row["orig_bytes"] = 0
            row["resp_bytes"] = 0
        conn_rows.append(row)
        labeled_rows.append(
            {"ts": ts, "uid": uid, "orig_h": "192.0.2.10", "orig_p": 60000 + j, "resp_h": f"203.0.113.{(j % 50) + 1}", "resp_p": 23, "proto": "tcp", "label": "Malicious", "detailed": "PartOfAHorizontalPortScan"}
        )

    _write_conn_json(zeek_dir / "conn.log", conn_rows)
    if dns_rows:
        _write_conn_json(zeek_dir / "dns.log", dns_rows)
    _write_labeled_tsv(scen_dir / "conn.log.labeled", labeled_rows)

    return IoT23ScenarioSpec(
        scenario_id=scenario_id,
        split=split,
        device_or_family=device_or_family,
        scenario_kind="malware_mixed" if malicious_count else "benign_honeypot",
        pcap_relpath="capture.pcap",
        labeled_conn_relpath="conn.log.labeled",
        readme_relpath="README.md",
        expected_mb=0.1,
    )


def test_scenario_split_and_rf_ae_training_invariants(tmp_path: Path):
    raw_root = tmp_path / "raw"
    specs = (
        _make_synthetic_scenario(raw_root, scenario_id="SCEN_TR_BENIGN", split="train", device_or_family="Hue", benign_count=30, malicious_count=0, t_offset=0.0),
        _make_synthetic_scenario(raw_root, scenario_id="SCEN_TR_MAL", split="train", device_or_family="Mirai", benign_count=20, malicious_count=30, t_offset=5000.0),
        _make_synthetic_scenario(raw_root, scenario_id="SCEN_VAL_BENIGN", split="val", device_or_family="Echo", benign_count=30, malicious_count=0, t_offset=10000.0),
        _make_synthetic_scenario(raw_root, scenario_id="SCEN_TEST_BENIGN", split="test", device_or_family="Somfy", benign_count=20, malicious_count=0, t_offset=15000.0),
        _make_synthetic_scenario(raw_root, scenario_id="SCEN_TEST_MAL", split="test", device_or_family="Hakai", benign_count=15, malicious_count=25, t_offset=20000.0),
    )

    bundle = build_iot23_dataset(raw_root, scenarios=specs)
    assert bundle.manifest["total_matched_rows"] == 170
    assert bundle.manifest["unavailable_telemetry"]["zeek_v1_host_window"]["available_rows"] == 0
    assert "duration_sec" in bundle.manifest["missingness_summary"]

    artifacts_dir = tmp_path / "artifacts"
    rf_metrics = train_zeek_random_forest(
        bundle.df,
        artifacts_dir=artifacts_dir,
        config=ZeekRFConfig(n_estimators=20, max_depth=8, random_state=42, n_jobs=1),
    )
    ae_metrics = train_zeek_autoencoder(
        bundle.df,
        artifacts_dir=artifacts_dir,
        config=ZeekAEConfig(batch_size=16, max_epochs=8, random_state=42),
    )

    assert rf_metrics["raw_feature_count"] == 63
    assert rf_metrics["test_metrics"]["roc_auc"] is not None
    # Single-class benign test scenario must safely report None for recall without raising
    assert rf_metrics["test_per_scenario"]["SCEN_TEST_BENIGN"]["recall"] is None
    assert rf_metrics["test_per_scenario"]["SCEN_TEST_MAL"]["recall"] is not None

    # AE calibrated threshold must be distinct from NSL-KDD and monotonic across quantiles
    thresholds = ae_metrics["calibrated_thresholds"]
    assert thresholds["p90"] <= thresholds["p95"] <= thresholds["p97.5"] <= thresholds["p99"]
    assert ae_metrics["primary_threshold"] != pytest.approx(0.210598, abs=1e-9)
    assert ae_metrics["test_metrics_at_primary"]["roc_auc"] is not None
    assert ae_metrics["test_metrics_at_primary"]["pr_auc"] is not None

    # Saved artifacts reload cleanly and produce finite output
    rf_loaded = joblib.load(artifacts_dir / "zeek_rf_model.joblib")
    rf_prep = joblib.load(artifacts_dir / "zeek_rf_preprocessor.joblib")
    test_X = rf_prep.transform(bundle.df.loc[bundle.df["split"] == "test", list(ZEEK_FLOW_FEATURE_COLUMNS)])
    assert np.isfinite(test_X).all()
    assert rf_loaded.predict_proba(test_X).shape == (60, 2)

    ae_ckpt = torch.load(artifacts_dir / "zeek_autoencoder.pt", weights_only=True)
    ae_prep = joblib.load(artifacts_dir / "zeek_autoencoder_preprocessor.joblib")
    ae_model = ZeekAutoencoder(
        input_dim=ae_ckpt["input_dim"],
        hidden_dim=ae_ckpt["hidden_dim"],
        latent_dim=ae_ckpt["latent_dim"],
        dropout=ae_ckpt["dropout"],
    )
    ae_model.load_state_dict(ae_ckpt["state_dict"])
    ae_X = np.asarray(
        ae_prep.transform(bundle.df.loc[bundle.df["split"] == "test", list(ZEEK_FLOW_FEATURE_COLUMNS)]),
        dtype=np.float32,
    )
    assert np.isfinite(ae_X).all()
    with torch.no_grad():
        recon = ae_model(torch.from_numpy(ae_X))
    assert recon.shape == ae_X.shape
