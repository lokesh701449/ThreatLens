"""Unit and synthetic integration tests for RF_4 behavioural features and dataset generation."""

from datetime import datetime, timezone
import json
from pathlib import Path
import random
import sys

import numpy as np
import pandas as pd
import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from experiments.zeek_generalization.historical_windows import (  # noqa: E402
    compute_historical_windows_for_scenario,
)
from experiments.zeek_rf4.build_dataset import (  # noqa: E402
    RF4ScenarioSource,
    build_feature_manifest,
    generate_rf4_dataset,
    validate_scenario_split_separation,
)
from experiments.zeek_rf4.extractor import (  # noqa: E402
    HistoricalWindowEngine,
    _LightConn,
    _RunningCountTracker,
    extract_rf4_scenario_dataframe,
)
from experiments.zeek_rf4.schema import (  # noqa: E402
    RF4_EXCLUDED_V1_FLOW_COLS,
    RF4_FEATURE_COLUMNS,
    RF4_FLOW_FEATURE_COLUMNS,
    RF4_FORBIDDEN_COLUMNS,
    RF4_HISTORICAL_TIME_BASIS,
    RF4_METADATA_COLUMNS,
    RF4_SCHEMA_VERSION,
    RF4_WINDOW_FEATURE_COLUMNS,
    validate_rf4_schema_integrity,
)


def _write_json_lines(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")


def _write_labeled_tsv(path: Path, rows: list[dict]) -> None:
    header = "\n".join(
        [
            "#separator \\x09",
            "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice\tduration\torig_bytes\tresp_bytes\tconn_state\tlocal_orig\tlocal_resp\tmissed_bytes\thistory\torig_pkts\torig_ip_bytes\tresp_pkts\tresp_ip_bytes\ttunnel_parents\tlabel\tdetailed-label",
        ]
    )
    lines = [header]
    for r in rows:
        lines.append(
            f"{r['ts']}\t{r['uid']}\t{r['orig_h']}\t{r['orig_p']}\t{r['resp_h']}\t{r['resp_p']}\t"
            f"{r['proto']}\t-\t-\t-\t-\t{r.get('conn_state', 'SF')}\t-\t-\t0\t{r.get('history', 'ShAdDaFf')}\t"
            f"1\t60\t1\t60\t-   {r['label']}   {r['detailed']}"
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _build_multi_log_fixture(root: Path, scenario_id: str, t0: float) -> Path:
    scen = root / scenario_id
    zeek_dir = scen / "zeek_json"

    conns = [
        # Bidirectional SSH/Telnet-like SF flow with full telemetry + DNS
        {
            "ts": t0,
            "uid": "C1",
            "id.orig_h": "192.0.2.10",
            "id.orig_p": 50001,
            "id.resp_h": "198.51.100.1",
            "id.resp_p": 22,
            "proto": "tcp",
            "ip_proto": 6,
            "service": "ssh",
            "conn_state": "SF",
            "history": "ShAdDaFf",
            "local_orig": True,
            "local_resp": False,
            "duration": 2.0,
            "orig_bytes": 120,
            "resp_bytes": 240,
            "orig_ip_bytes": 200,
            "resp_ip_bytes": 400,
            "orig_pkts": 4,
            "resp_pkts": 5,
        },
        # TLS + X509 flow
        {
            "ts": t0 + 10.0,
            "uid": "C2",
            "id.orig_h": "192.0.2.10",
            "id.orig_p": 50002,
            "id.resp_h": "198.51.100.2",
            "id.resp_p": 443,
            "proto": "tcp",
            "ip_proto": 6,
            "service": "ssl",
            "conn_state": "SF",
            "history": "ShADadFf",
            "duration": 0.5,
            "orig_bytes": 300,
            "resp_bytes": 900,
            "orig_ip_bytes": 400,
            "resp_ip_bytes": 1000,
            "orig_pkts": 5,
            "resp_pkts": 10,
        },
        # Unanswered S0 scan-like flow with NULL duration, NULL orig_bytes, NULL resp_bytes, NULL history, resp_pkts=0
        {
            "ts": t0 + 20.0,
            "uid": "C3",
            "id.orig_h": "192.0.2.10",
            "id.orig_p": 50003,
            "id.resp_h": "198.51.100.3",
            "id.resp_p": 23,
            "proto": "tcp",
            "ip_proto": 6,
            "conn_state": "S0",
            "orig_ip_bytes": 60,
            "resp_ip_bytes": 0,
            "orig_pkts": 1,
            "resp_pkts": 0,
        },
        # QUIC/UDP flow (outside 60s window relative to C1 once shifted by +65s)
        {
            "ts": t0 + 65.0,
            "uid": "C4",
            "id.orig_h": "192.0.2.10",
            "id.orig_p": 50004,
            "id.resp_h": "198.51.100.2",
            "id.resp_p": 443,
            "proto": "udp",
            "ip_proto": 17,
            "service": "quic",
            "conn_state": "SF",
            "history": "Dd",
            "duration": 1.0,
            "orig_bytes": 50,
            "resp_bytes": 50,
            "orig_ip_bytes": 100,
            "resp_ip_bytes": 100,
            "orig_pkts": 2,
            "resp_pkts": 2,
        },
    ]
    _write_json_lines(zeek_dir / "conn.log", conns)
    _write_json_lines(
        zeek_dir / "dns.log",
        [
            {
                "ts": t0 - 0.1,
                "uid": "C1",
                "id.orig_h": "192.0.2.10",
                "id.resp_h": "198.51.100.53",
                "trans_id": 101,
                "query": "example.org",
                "qtype_name": "A",
                "rcode_name": "NOERROR",
                "answers": ["198.51.100.1"],
                "TTLs": [60.0],
                "rtt": 0.01,
            }
        ],
    )
    _write_json_lines(
        zeek_dir / "ssl.log",
        [
            {
                "ts": t0 + 10.0,
                "uid": "C2",
                "id.orig_h": "192.0.2.10",
                "id.resp_h": "198.51.100.2",
                "version": "TLSv13",
                "established": True,
                "resumed": False,
                "server_name": "api.example.org",
                "cert_chain_fps": ["fp1"],
                "sni_matches_cert": True,
            }
        ],
    )
    _write_json_lines(
        zeek_dir / "x509.log",
        [
            {
                "ts": t0 + 10.0,
                "fingerprint": "fp1",
                "certificate.not_valid_before": t0 - 86400.0,
                "certificate.not_valid_after": t0 + 86400.0 * 30,
                "san.dns": ["api.example.org"],
                "certificate.key_length": 2048,
                "certificate.key_type": "rsa",
            }
        ],
    )
    _write_json_lines(
        zeek_dir / "quic.log",
        [
            {
                "ts": t0 + 65.0,
                "uid": "C4",
                "id.orig_h": "192.0.2.10",
                "id.resp_h": "198.51.100.2",
                "version": "rfc9000",
                "client_protocol": "h3",
                "server_name": "quic.example.org",
            }
        ],
    )

    labeled_rows = [
        {
            "ts": row["ts"],
            "uid": row["uid"],
            "orig_h": row["id.orig_h"],
            "orig_p": row["id.orig_p"],
            "resp_h": row["id.resp_h"],
            "resp_p": row["id.resp_p"],
            "proto": row["proto"],
            "conn_state": row["conn_state"],
            "label": "Malicious" if row["uid"] in {"C1", "C3"} else "Benign",
            "detailed": "Attack" if row["uid"] == "C1" else ("PartOfAHorizontalPortScan" if row["uid"] == "C3" else "-"),
        }
        for row in conns
    ]
    _write_labeled_tsv(scen / "conn.log.labeled", labeled_rows)
    return scen


def test_rf4_schema_leakage_guards_and_manifest():
    validate_rf4_schema_integrity()
    manifest = build_feature_manifest()
    assert manifest["schema_version"] == RF4_SCHEMA_VERSION
    assert manifest["historical_window_time_basis"] == RF4_HISTORICAL_TIME_BASIS
    assert manifest["total_ml_feature_count"] == len(RF4_FEATURE_COLUMNS)
    assert manifest["flow_feature_count"] == len(RF4_FLOW_FEATURE_COLUMNS)
    assert manifest["window_feature_count"] == len(RF4_WINDOW_FEATURE_COLUMNS)

    feat_set = set(RF4_FEATURE_COLUMNS)
    assert not (feat_set & RF4_FORBIDDEN_COLUMNS)
    assert not (feat_set & set(RF4_METADATA_COLUMNS))
    for banned in (
        "dst_port",
        "orig_port",
        "dst_port_bucket",
        "orig_port_bucket",
        "local_orig",
        "local_resp",
        "src_ip",
        "dst_ip",
        "flow_uid",
        "scenario_id",
        "capture_session_id",
        "binary_label",
        "detailed_label",
        "win_mean_duration_sec",
        "win_orig_ip_bytes_sum",
    ):
        assert banned not in feat_set
    assert RF4_EXCLUDED_V1_FLOW_COLS.issubset(RF4_FORBIDDEN_COLUMNS)

    with pytest.raises(ValueError):
        validate_scenario_split_separation(
            (
                RF4ScenarioSource("S1", "train", "A", "iot23", "S1"),
                RF4ScenarioSource("S1", "val", "A", "iot23", "S1"),
            )
        )


def test_running_count_tracker_o1_parity():
    rng = random.Random(42)
    tracker = _RunningCountTracker()
    ref: dict[str, int] = {}
    keys = ["a", "b", "c", "d", "e"]

    for _ in range(500):
        k = rng.choice(keys)
        if rng.random() < 0.6 or not ref:
            tracker.add(k)
            ref[k] = ref.get(k, 0) + 1
        else:
            rem = rng.choice(list(ref.keys()))
            tracker.remove(rem)
            ref[rem] -= 1
            if ref[rem] == 0:
                del ref[rem]
        assert tracker.counts == ref
        assert tracker.max_count == max(ref.values(), default=0)


def test_rf4_parity_with_zeek_v1_and_missingness_preservation(tmp_path: Path):
    t0 = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc).timestamp()
    scen = _build_multi_log_fixture(tmp_path, "SYNTH_PARITY", t0)

    meta_v1, flow_v1, win_v1 = compute_historical_windows_for_scenario(
        scen / "zeek_json", "SYNTH_PARITY", scen / "conn.log.labeled"
    )
    rf4_df, summ = extract_rf4_scenario_dataframe(
        scen / "zeek_json",
        scenario_id="SYNTH_PARITY",
        split="train",
        device_or_family="TestDevice",
        labeled_path=scen / "conn.log.labeled",
    )

    assert len(rf4_df) == len(flow_v1) == 4
    assert summ["retained_rows"] == 4
    assert (rf4_df["window_time_basis"] == RF4_HISTORICAL_TIME_BASIS).all()

    # Exact parity on all shared zeek_v1 flow columns and retained host-window columns
    shared_flow_cols = [c for c in flow_v1.columns if c in RF4_FLOW_FEATURE_COLUMNS]
    shared_win_cols = [c for c in win_v1.columns if c in RF4_WINDOW_FEATURE_COLUMNS]

    for col in shared_flow_cols + shared_win_cols:
        s_ref = flow_v1[col] if col in shared_flow_cols else win_v1[col]
        s_new = rf4_df[col]
        for v1, v2 in zip(s_ref.tolist(), s_new.tolist()):
            if pd.isna(v1) and pd.isna(v2):
                continue
            if isinstance(v1, float) or isinstance(v2, float):
                assert float(v1) == pytest.approx(float(v2), rel=1e-9, abs=1e-9), f"Mismatch in {col}"
            else:
                assert v1 == v2, f"Mismatch in {col}: {v1!r} != {v2!r}"

    # Verify new behavioural flow features on C1 (full bidirectional SSH-like flow)
    r_c1 = rf4_df[rf4_df["flow_uid"] == "C1"].iloc[0]
    assert bool(r_c1["hist_has_fin"]) is True
    assert bool(r_c1["hist_has_ack"]) is True
    assert bool(r_c1["hist_bidi_data"]) is True
    assert float(r_c1["resp_bytes_per_pkt"]) == pytest.approx(400 / 5)
    assert float(r_c1["orig_payload_share"]) == pytest.approx(120 / 200)
    assert float(r_c1["resp_payload_share"]) == pytest.approx(240 / 400)
    assert float(r_c1["byte_asymmetry"]) == pytest.approx((200 - 400) / 600)
    assert float(r_c1["orig_pkt_rate"]) == pytest.approx(4 / 2.0)

    # Verify strict None/NaN missingness preservation on C3 (no silent zero fill!)
    r_c3 = rf4_df[rf4_df["flow_uid"] == "C3"].iloc[0]
    assert bool(r_c3["duration_missing"]) is True
    assert bool(r_c3["conn_payload_telemetry_missing"]) is True
    assert bool(r_c3["has_history"]) is False
    for missing_col in (
        "duration_sec",
        "orig_payload_bytes",
        "resp_payload_bytes",
        "orig_payload_share",
        "resp_payload_share",
        "resp_bytes_per_pkt",
        "orig_pkt_rate",
        "history_len",
        "hist_has_syn",
        "hist_has_rst",
        "hist_has_data",
        "hist_has_fin",
        "hist_has_ack",
        "hist_bidi_data",
    ):
        assert pd.isna(r_c3[missing_col]), f"{missing_col} should be NaN/None, got {r_c3[missing_col]!r}"

    # Verify C4 (+65s) evicted C1 (t0) from its 60s sliding window [t0+5, t0+65]
    r_c4 = rf4_df[rf4_df["flow_uid"] == "C4"].iloc[0]
    assert int(r_c4["win_flow_count"]) == 3  # C2, C3, C4 remain; C1 evicted!
    assert int(r_c4["win_dns_query_count"]) == 0
    assert bool(r_c4["win_dns_empty"]) is True
    assert float(r_c4["win_dns_per_flow_ratio"]) == 0.0
    assert pd.isna(r_c4["win_dns_nxdomain_rate"])


def test_window_boundary_behavioural_ratios_and_session_isolation():
    engine = HistoricalWindowEngine(window_seconds=60.0)
    t0 = 1_700_000_000.0

    def _mk(uid: str, ts: float, dst_ip: str, resp_port: int, proto: str, state: str) -> _LightConn:
        return _LightConn(
            uid=uid,
            ts=ts,
            seq=0,
            src_ip="192.0.2.99",
            orig_port=40000,
            dst_ip=dst_ip,
            resp_port=resp_port,
            proto_norm=proto,
            ip_proto=6 if proto == "tcp" else 17,
            service_clean=None,
            conn_state_clean=state,
            history_raw="S",
            duration=None,
            orig_bytes=None,
            resp_bytes=None,
            orig_ip_bytes=60,
            resp_ip_bytes=0,
            orig_pkts=1,
            resp_pkts=0,
            raw_proto_lower=proto,
        )

    # Same src_ip in session_a AND session_b must remain completely isolated!
    engine.evaluate_conn("session_b", _mk("B1", t0, "203.0.113.9", 80, "tcp", "S0"))

    engine.evaluate_conn("session_a", _mk("A1", t0, "198.51.100.1", 22, "tcp", "REJ"))
    engine.evaluate_conn("session_a", _mk("A2", t0 + 10.0, "198.51.100.1", 22, "tcp", "REJ"))
    # Mixed-host benign UDP flow alongside TCP REJ brute force
    w_udp = engine.evaluate_conn("session_a", _mk("A3", t0 + 20.0, "198.51.100.53", 53, "udp", "SF"))
    assert w_udp["win_flow_count"] == 3  # session_b B1 NOT included!
    assert w_udp["flow_matches_win_dominant_proto"] is False  # tcp=2 > udp=1
    assert w_udp["win_same_proto_failed_rate"] == pytest.approx(0.0)  # udp has 0 failed
    assert w_udp["win_max_same_dst_tuple_share"] == pytest.approx(2 / 3)
    assert w_udp["win_dst_ip_fanout_ratio"] == pytest.approx(2 / 3)

    # Exact closed boundary: at t0 + 60.0, A1 at t0 is STILL inside [t0, t0+60]
    w_edge = engine.evaluate_conn("session_a", _mk("A4", t0 + 60.0, "198.51.100.1", 22, "tcp", "SF"))
    assert w_edge["win_flow_count"] == 4
    assert w_edge["win_same_state_count"] == 2  # A3(SF), A4(SF)
    assert w_edge["win_same_proto_failed_rate"] == pytest.approx(2 / 3)  # tcp: A1(REJ), A2(REJ), A4(SF)

    # Strictly older t0 < (t0+60.001 - 60.0) evicts A1 cleanly
    w_after = engine.evaluate_conn("session_a", _mk("A5", t0 + 60.001, "198.51.100.2", 22, "tcp", "SF"))
    assert w_after["win_flow_count"] == 4  # A2, A3, A4, A5 (A1 evicted)
    assert w_after["win_same_proto_failed_rate"] == pytest.approx(1 / 3)  # only A2 failed among tcp {A2, A4, A5}


def test_generate_rf4_dataset_flood_downsampling_preserves_windows_and_minority_slices(tmp_path: Path):
    iot_root = tmp_path / "iot23"
    ext_root = tmp_path / "ext"
    t_base = 1_700_000_000.0

    scenarios = (
        RF4ScenarioSource(
            "SC_TRAIN",
            "train",
            "HideAndSeek",
            "external",
            "SC_TRAIN",
            max_flood_benign_other=5,
            max_flood_malicious_s0=5,
        ),
        RF4ScenarioSource("SC_VAL", "val", "Mirai48", "iot23", "SC_VAL"),
        RF4ScenarioSource("SC_TEST", "test", "Muhstik3", "iot23", "SC_TEST"),
    )

    for sp_idx, spec in enumerate(scenarios):
        base = ext_root if spec.root_kind == "external" else iot_root
        scen_dir = base / spec.rel_dir
        t0 = t_base + sp_idx * 5000.0
        conns = []
        labels = []
        if spec.scenario_id == "SC_TRAIN":
            # 12 benign_other, 12 malicious_s0_tcp, 4 benign_s0_tcp, 4 malicious_non_syn
            entries = (
                [("benign_other", 0, "-", "udp", "SF", None)] * 12
                + [("benign_s0", 0, "-", "tcp", "S0", "S")] * 4
                + [("mal_s0", 1, "PartOfAHorizontalPortScan", "tcp", "S0", "S")] * 12
                + [("mal_non_syn", 1, "Attack", "tcp", "REJ", "Sr")] * 4
            )
        else:
            entries = (
                [("benign_other", 0, "-", "udp", "SF", None)] * 6
                + [("mal_non_syn", 1, "Attack", "tcp", "REJ", "Sr")] * 6
            )
        for i, (_, bin_l, det_l, proto, st, hist) in enumerate(entries):
            ts = t0 + i * 0.5
            uid = f"{spec.scenario_id}_{i}"
            conns.append(
                {
                    "ts": ts,
                    "uid": uid,
                    "id.orig_h": "192.0.2.50",
                    "id.orig_p": 41000 + i,
                    "id.resp_h": f"203.0.113.{(i % 5) + 1}",
                    "id.resp_p": 23 if bin_l == 1 else 53,
                    "proto": proto,
                    "ip_proto": 6 if proto == "tcp" else 17,
                    "conn_state": st,
                    **({"history": hist} if hist is not None else {}),
                    "orig_ip_bytes": 60,
                    "resp_ip_bytes": 0 if st == "S0" else 60,
                    "orig_pkts": 1,
                    "resp_pkts": 0 if st == "S0" else 1,
                }
            )
            labels.append(
                {
                    "ts": ts,
                    "uid": uid,
                    "orig_h": "192.0.2.50",
                    "orig_p": 41000 + i,
                    "resp_h": f"203.0.113.{(i % 5) + 1}",
                    "resp_p": 23 if bin_l == 1 else 53,
                    "proto": proto,
                    "conn_state": st,
                    "label": "Malicious" if bin_l == 1 else "Benign",
                    "detailed": det_l,
                }
            )
        _write_json_lines(scen_dir / "zeek_json" / "conn.log", conns)
        _write_labeled_tsv(scen_dir / "conn.log.labeled", labels)

    # Full un-downsampled reference for SC_TRAIN
    full_train_df, _ = extract_rf4_scenario_dataframe(
        ext_root / "SC_TRAIN" / "zeek_json",
        scenario_id="SC_TRAIN",
        split="train",
        device_or_family="HideAndSeek",
        labeled_path=ext_root / "SC_TRAIN" / "conn.log.labeled",
    )

    out_dir = tmp_path / "rf4_out"
    combined, feat_m, data_m = generate_rf4_dataset(
        raw_iot23_root=iot_root,
        external_root=ext_root,
        scenarios=scenarios,
        out_dir=out_dir,
    )

    assert (out_dir / "rf4_dataset.parquet").exists()
    assert (out_dir / "rf4_feature_manifest.json").exists()
    assert (out_dir / "rf4_dataset_manifest.json").exists()
    assert feat_m["total_ml_feature_count"] == len(RF4_FEATURE_COLUMNS)

    tr_sub = combined[combined["scenario_id"] == "SC_TRAIN"]
    # 5 benign_other + 4 benign_s0_tcp + 5 malicious_s0_tcp + 4 malicious_non_syn = 18
    assert len(tr_sub) == 18
    assert tr_sub["flow_slice_kind"].value_counts().to_dict() == {
        "benign_other": 5,
        "malicious_s0_tcp": 5,
        "benign_s0_tcp": 4,
        "malicious_non_syn": 4,
    }

    # Retained rows MUST match exact full-stream window values computed before downsampling!
    merged = tr_sub.merge(
        full_train_df[["flow_uid", "win_flow_count", "win_max_same_dst_ip_share"]],
        on="flow_uid",
        suffixes=("_sampled", "_full"),
    )
    assert (merged["win_flow_count_sampled"] == merged["win_flow_count_full"]).all()
    assert np.allclose(
        merged["win_max_same_dst_ip_share_sampled"].to_numpy(),
        merged["win_max_same_dst_ip_share_full"].to_numpy(),
    )
    assert data_m["splits"]["train"]["total_rows"] == 18
