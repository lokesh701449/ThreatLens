"""Tests for Phase C Step 1: Zeek log ingestion and zeek_v1 normalization."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
import sys
import threading

from pydantic import ValidationError
import pytest

# Ensure project root is on sys.path when invoked via `pytest tests/test_zeek_ingestion.py`.
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from zeek import (  # noqa: E402
    ZeekCollectorConfig,
    ZeekLogCollector,
    ZeekNormalizer,
    ZeekNormalizerConfig,
    load_historical_capture,
    parse_zeek_line,
)

BENIGN_CAPTURE_DIR = Path("/tmp/threatlens-zeek-benign")


def _write_jsonl(path: Path, rows: list[dict], *, append: bool = True) -> None:
    mode = "a" if append else "w"
    with path.open(mode, encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")


@pytest.mark.skipif(
    not BENIGN_CAPTURE_DIR.exists(),
    reason="/tmp/threatlens-zeek-benign capture directory not present",
)
def test_benign_capture_ingestion_and_normalization():
    batch = load_historical_capture(BENIGN_CAPTURE_DIR)
    counts = {}
    for rec in batch.records:
        counts[rec.log_type] = counts.get(rec.log_type, 0) + 1

    assert counts == {"x509": 3, "dns": 47, "ssl": 48, "quic": 14, "conn": 128}
    assert all(rec.stamp.t_ingest_utc is None for rec in batch.records)
    assert all(rec.stamp.ingestion_mode == "historical_unrecorded" for rec in batch.records)

    normalizer = ZeekNormalizer()
    flows = normalizer.normalize_batch(batch, capture_session_id="benign_en0")
    assert len(flows) == 128

    # Exact schema key count & no NSL-KDD coupling
    for flow in flows:
        assert flow.schema_version == "zeek_v1"
        assert len(flow.flow_features.model_dump()) == 64
        assert flow.event_metadata.t_ingest_utc is None
        assert flow.event_metadata.t_predict_utc is None
        assert flow.enrichment_audit.causal_availability_verified is False

    # Actual observed capture missingness & measured zeros
    dur_missing = [f for f in flows if f.flow_features.duration_missing]
    assert len(dur_missing) == 12
    for f in dur_missing:
        assert f.flow_features.duration_sec is None
        assert f.event_metadata.t_close_est_utc is None
        assert f.event_metadata.t_close_est_status == "unknown_null_duration"
        assert f.event_metadata.emission_time_quality == "unknown"

    complete_flows = [f for f in flows if not f.flow_features.duration_missing]
    assert len(complete_flows) == 116
    for f in complete_flows:
        assert f.event_metadata.t_close_est_utc is not None
        assert f.event_metadata.t_close_est_status == "observed_end"
        assert f.event_metadata.emission_time_quality == "estimated"

    measured_zero_resp_bytes = [f for f in flows if f.flow_features.resp_payload_bytes == 0]
    assert len(measured_zero_resp_bytes) == 5
    assert all(not f.flow_features.conn_payload_telemetry_missing for f in measured_zero_resp_bytes)
    assert sum(1 for f in flows if f.flow_features.resp_pkts == 0) == 15
    assert sum(1 for f in flows if f.flow_features.resp_ip_bytes == 0) == 15
    assert sum(1 for f in flows if f.flow_features.missed_bytes == 0) == 128

    # Missing service (32/128) and history (3/128)
    assert sum(1 for f in flows if not f.flow_features.service_identified) == 32
    no_hist = [f for f in flows if not f.flow_features.has_history]
    assert len(no_hist) == 3
    for f in no_hist:
        assert f.flow_features.history_len is None
        assert f.flow_features.hist_has_syn is None
        assert f.flow_features.hist_has_rst is None
        assert f.flow_features.hist_has_data is None

    # SSL (48) & structural X.509 matches (18) without claiming causal verification
    x509_recs = [r for r in batch.records if r.log_type == "x509"]
    assert sum(1 for r in x509_recs if r.san_dns is None) == 2
    assert sum(1 for r in x509_recs if r.san_dns is not None) == 1

    ssl_flows = [f for f in flows if f.flow_features.has_ssl_enrichment]
    assert len(ssl_flows) == 48
    x509_matched = [f for f in ssl_flows if f.enrichment_audit.x509_fingerprint_matched]
    assert len(x509_matched) == 18
    assert all(f.enrichment_audit.x509_causal_eligible is None for f in x509_matched)
    assert all(f.flow_features.x509_enriched for f in x509_matched)
    assert all(f.flow_features.x509_san_count == 1 for f in x509_matched)

    encrypted_tls = [f for f in ssl_flows if not f.flow_features.tls_cert_visible]
    assert len(encrypted_tls) == 30
    for f in encrypted_tls:
        assert f.flow_features.x509_enriched is False
        assert f.flow_features.x509_key_type == "none"
        assert f.flow_features.x509_san_count is None
        assert f.flow_features.tls_sni_check_missing is True


def test_independent_missingness_and_measured_zeros():
    norm = ZeekNormalizer()
    base = {
        "ts": 1797234500.0,
        "id.orig_h": "192.0.2.10",
        "id.orig_p": 51000,
        "id.resp_h": "198.51.100.20",
        "id.resp_p": 443,
        "ip_proto": 6,
        "orig_ip_bytes": 100,
        "resp_ip_bytes": 40,
        "orig_pkts": 2,
        "resp_pkts": 1,
    }

    # Case 1: duration missing ONLY; payload bytes present (resp_bytes is measured 0)
    c1 = parse_zeek_line(
        "conn",
        {**base, "uid": "C_DUR_ONLY", "proto": "tcp", "orig_bytes": 64, "resp_bytes": 0},
    )
    f1 = norm.normalize_conn(c1)
    assert f1 is not None
    assert f1.flow_features.duration_missing is True
    assert f1.flow_features.duration_sec is None
    assert f1.flow_features.conn_payload_telemetry_missing is False
    assert f1.flow_features.orig_payload_bytes == 64
    assert f1.flow_features.resp_payload_bytes == 0
    assert f1.event_metadata.t_close_est_utc is None

    # Case 2: duration present (0.0 measured); resp_bytes omitted ONLY
    c2 = parse_zeek_line(
        "conn",
        {**base, "uid": "C_RESP_MISS", "proto": "tcp", "duration": 0.0, "orig_bytes": 40},
    )
    f2 = norm.normalize_conn(c2)
    assert f2 is not None
    assert f2.flow_features.duration_missing is False
    assert f2.flow_features.duration_sec == 0.0
    assert f2.flow_features.conn_payload_telemetry_missing is True
    assert f2.flow_features.orig_payload_bytes == 40
    assert f2.flow_features.resp_payload_bytes is None

    # Case 3: both present with measured zeros
    c3 = parse_zeek_line(
        "conn",
        {**base, "uid": "C_MEASURED_ZERO", "proto": "tcp", "duration": 0.0, "orig_bytes": 0, "resp_bytes": 0},
    )
    f3 = norm.normalize_conn(c3)
    assert f3 is not None
    assert f3.flow_features.duration_missing is False
    assert f3.flow_features.conn_payload_telemetry_missing is False
    assert f3.flow_features.duration_sec == 0.0
    assert f3.flow_features.orig_payload_bytes == 0
    assert f3.flow_features.resp_payload_bytes == 0


def test_schema_fallbacks_and_nan_rejection():
    norm = ZeekNormalizer()
    # Missing proto -> "other" per approved zeek_v1 spec; omitted conn_state -> "UNKNOWN"
    conn = parse_zeek_line(
        "conn",
        {
            "ts": 1797234500.0,
            "uid": "C_FALLBACK",
            "id.orig_h": "192.0.2.10",
            "id.resp_h": "198.51.100.20",
        },
    )
    # Enrichment sub-logs present but lacking version / qtype_name / key_type use "unknown", not "none"
    norm.ingest_enrichment(parse_zeek_line("dns", {"ts": 1797234500.0, "uid": "C_FALLBACK", "query": "example.com"}))
    norm.ingest_enrichment(
        parse_zeek_line(
            "ssl",
            {"ts": 1797234500.0, "uid": "C_FALLBACK", "cert_chain_fps": ["abc123"]},
        )
    )
    norm.ingest_enrichment(parse_zeek_line("quic", {"ts": 1797234500.0, "uid": "C_FALLBACK"}))
    norm.ingest_enrichment(parse_zeek_line("x509", {"ts": 1797234499.0, "fingerprint": "abc123"}))

    flow = norm.normalize_conn(conn)
    assert flow is not None
    ff = flow.flow_features
    assert ff.proto == "other"
    assert ff.ip_proto == -1
    assert ff.dst_port == -1
    assert ff.dst_port_bucket == "unknown"
    assert ff.orig_port_bucket == "unknown"
    assert ff.service == "unknown"
    assert ff.service_identified is False
    assert ff.conn_state == "UNKNOWN"
    assert ff.dns_uid_primary_qtype == "unknown"
    assert ff.tls_version == "unknown"
    assert ff.quic_version == "unknown"
    assert ff.quic_alpn == "unknown"
    assert ff.x509_enriched is True
    assert ff.x509_key_type == "unknown"
    assert ff.x509_san_count is None

    with pytest.raises(ValueError):
        parse_zeek_line("conn", '{"ts": 1797234500.0, "uid": "C_NAN", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.1", "duration": NaN}')

    with pytest.raises(ValueError):
        parse_zeek_line(
            "conn",
            {"ts": 1797234500.0, "uid": "C_HIST", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.1"},
            ingestion_mode="historical_unrecorded",
            t_ingest_utc=datetime(2026, 12, 14, 7, 50, tzinfo=timezone.utc),
        )


def test_clock_skew_preserved_without_clamping_and_times_separated(tmp_path: Path):
    future_event_epoch = datetime(2026, 12, 14, 8, 0, 10, tzinfo=timezone.utc).timestamp()
    actual_wall_clock = datetime(2026, 12, 14, 8, 0, 5, tzinfo=timezone.utc)
    _write_jsonl(
        tmp_path / "conn.log",
        [
            {
                "ts": future_event_epoch,
                "uid": "C_SKEW",
                "id.orig_h": "192.0.2.5",
                "id.resp_h": "198.51.100.9",
                "proto": "udp",
                "duration": None,
            }
        ],
    )

    collector = ZeekLogCollector(
        ZeekCollectorConfig(log_dir=tmp_path, capture_ingest_time=True, clock_fn=lambda: actual_wall_clock)
    )
    batch = collector.poll()
    assert len(batch.records) == 1
    assert batch.diagnostics.clock_skew_records == 1
    rec = batch.records[0]
    assert rec.stamp.t_ingest_utc == actual_wall_clock
    assert rec.stamp.clock_skew_detected is True
    assert rec.stamp.ingest_lag_sec == pytest.approx(-5.0)

    flow = ZeekNormalizer().normalize_batch(batch)[0]
    assert flow.event_metadata.ts_utc == datetime(2026, 12, 14, 8, 0, 10, tzinfo=timezone.utc)
    assert flow.event_metadata.t_ingest_utc == actual_wall_clock
    assert flow.event_metadata.t_predict_utc is None
    assert flow.event_metadata.t_close_est_utc is None
    assert flow.event_metadata.clock_skew_detected is True
    assert flow.event_metadata.ingest_lag_sec == pytest.approx(-5.0)


def test_x509_structural_vs_causal_eligibility_and_immutability():
    t0 = datetime(2026, 12, 14, 8, 0, 0, tzinfo=timezone.utc)
    t_conn_ing = t0 + timedelta(seconds=5)
    t_late = t0 + timedelta(seconds=10)

    norm = ZeekNormalizer()
    # Cached X.509 cert ingested before conn cutoff (even with x509.ts < ssl.ts)
    norm.ingest_enrichment(
        parse_zeek_line(
            "x509",
            {
                "ts": (t0 - timedelta(seconds=30)).timestamp(),
                "fingerprint": "fp_early",
                "certificate.not_valid_before": (t0 - timedelta(days=1)).timestamp(),
                "certificate.not_valid_after": (t0 + timedelta(days=29)).timestamp(),
                "certificate.key_length": 256,
                "certificate.key_type": "ecdsa",
                "san.dns": ["example.com", "www.example.com"],
            },
            ingestion_mode="collector_ingest",
            t_ingest_utc=t0 + timedelta(seconds=1),
        )
    )
    # Late X.509 cert ingested AFTER conn cutoff
    norm.ingest_enrichment(
        parse_zeek_line(
            "x509",
            {
                "ts": t0.timestamp(),
                "fingerprint": "fp_late",
                "certificate.key_type": "rsa",
                "certificate.key_length": 2048,
            },
            ingestion_mode="collector_ingest",
            t_ingest_utc=t_late,
        )
    )
    norm.ingest_enrichment(
        parse_zeek_line(
            "ssl",
            {"ts": t0.timestamp(), "uid": "C_EARLY", "version": "TLSv12", "cert_chain_fps": ["fp_early"]},
            ingestion_mode="collector_ingest",
            t_ingest_utc=t0 + timedelta(seconds=2),
        )
    )
    norm.ingest_enrichment(
        parse_zeek_line(
            "ssl",
            {"ts": t0.timestamp(), "uid": "C_LATE", "version": "TLSv12", "cert_chain_fps": ["fp_late"]},
            ingestion_mode="collector_ingest",
            t_ingest_utc=t0 + timedelta(seconds=2),
        )
    )

    f_early = norm.normalize_conn(
        parse_zeek_line(
            "conn",
            {"ts": t0.timestamp(), "uid": "C_EARLY", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.1", "proto": "tcp"},
            ingestion_mode="collector_ingest",
            t_ingest_utc=t_conn_ing,
        )
    )
    assert f_early is not None
    assert f_early.enrichment_audit.x509_fingerprint_matched is True
    assert f_early.enrichment_audit.x509_causal_eligible is True
    assert f_early.flow_features.x509_enriched is True
    assert f_early.flow_features.x509_san_count == 2
    assert f_early.flow_features.x509_is_expired is False

    f_late = norm.normalize_conn(
        parse_zeek_line(
            "conn",
            {"ts": t0.timestamp(), "uid": "C_LATE", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.2", "proto": "tcp"},
            ingestion_mode="collector_ingest",
            t_ingest_utc=t_conn_ing,
        )
    )
    assert f_late is not None
    assert f_late.enrichment_audit.causal_availability_verified is True
    assert f_late.enrichment_audit.x509_fingerprint_matched is True
    assert f_late.enrichment_audit.x509_causal_eligible is False
    assert f_late.enrichment_audit.x509_excluded_late is True
    assert f_late.flow_features.x509_enriched is False
    assert f_late.flow_features.x509_key_type == "none"
    assert f_late.flow_features.x509_key_length is None

    # Late DNS arriving after C_LATE emission logs audit without mutating C_LATE
    norm.ingest_enrichment(
        parse_zeek_line(
            "dns",
            {"ts": t0.timestamp(), "uid": "C_LATE", "query": "late.example.com", "qtype_name": "A"},
            ingestion_mode="collector_ingest",
            t_ingest_utc=t_late,
        )
    )
    assert norm.get_emitted_flow("C_LATE").flow_features.has_dns_enrichment is False
    assert len(norm.late_enrichment_log) == 1


def test_deterministic_one_to_many_dns_aggregation():
    t0 = 1797234500.0
    dns_rows = [
        {"ts": t0 + 0.1, "uid": "C_DNS_MULTI", "trans_id": 1, "query": "aaaa.example.com", "qtype_name": "A", "rcode_name": "NOERROR", "answers": ["198.51.100.1"], "TTLs": [60.0], "rtt": 0.02},
        {"ts": t0 + 0.2, "uid": "C_DNS_MULTI", "trans_id": 2, "query": "empty.example.com", "qtype_name": "AAAA", "rcode_name": "NXDOMAIN"},
        {"ts": t0 + 0.3, "uid": "C_DNS_MULTI", "trans_id": 3, "query": "unans.example.com", "qtype_name": "TXT", "rtt": 0.04},
    ]
    conn_dict = {"ts": t0, "uid": "C_DNS_MULTI", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.53", "proto": "udp"}

    shuffled = list(dns_rows)
    random.Random(42).shuffle(shuffled)

    norm_a = ZeekNormalizer()
    flows_a = norm_a.normalize_batch([parse_zeek_line("dns", r) for r in dns_rows] + [parse_zeek_line("conn", conn_dict)])

    norm_b = ZeekNormalizer()
    flows_b = norm_b.normalize_batch([parse_zeek_line("dns", r) for r in shuffled] + [parse_zeek_line("conn", conn_dict)])

    assert len(flows_a) == 1
    assert flows_a[0].flow_features == flows_b[0].flow_features
    ff = flows_a[0].flow_features
    assert ff.dns_uid_query_count == 3
    assert ff.dns_uid_primary_qtype == "mixed"
    assert ff.dns_uid_distinct_qtypes == 3
    assert ff.dns_uid_unanswered_count == 1
    assert ff.dns_uid_answered_query_count == 2
    assert ff.dns_uid_nxdomain_count == 1
    assert ff.dns_uid_noerror_count == 1
    assert ff.dns_uid_mean_answer_count == pytest.approx(0.5)
    assert ff.dns_uid_max_answer_count == 1
    assert ff.dns_uid_min_ttl == pytest.approx(60.0)
    assert ff.dns_uid_mean_rtt_sec == pytest.approx(0.03)
    assert ff.dns_uid_mean_query_entropy is not None and ff.dns_uid_mean_query_entropy > 0


def test_collector_durability_crash_restart_partial_lines_and_bounded_dedup(tmp_path: Path):
    ckpt_path = tmp_path / "collector_ckpt.json"
    t_now = datetime(2026, 12, 14, 9, 0, 0, tzinfo=timezone.utc)

    conn1 = {"ts": 1797234500.0, "uid": "C1", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.1", "proto": "tcp"}
    conn2 = {"ts": 1797234501.0, "uid": "C2", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.2", "proto": "tcp"}
    x509_row = {"ts": 1797234490.0, "fingerprint": "fp_persist", "certificate.key_type": "ecdsa", "certificate.key_length": 256}
    _write_jsonl(tmp_path / "x509.log", [x509_row])
    _write_jsonl(tmp_path / "conn.log", [conn1])

    cfg = ZeekCollectorConfig(
        log_dir=tmp_path,
        checkpoint_path=ckpt_path,
        max_dedup_entries_per_log=1,
        clock_fn=lambda: t_now,
    )
    collector = ZeekLogCollector(cfg)
    batch1 = collector.poll()
    assert len(batch1.records) == 2

    # Unconfirmed checkpoint commit MUST fail cleanly
    with pytest.raises(ValueError, match="downstream storage acceptance"):
        collector.commit_checkpoint(batch1)

    # Simulate crash BEFORE commit: restart replays exact uncommitted batch without data loss
    restarted = ZeekLogCollector(cfg)
    replay_batch = restarted.poll()
    assert len(replay_batch.records) == 2
    restarted.commit_checkpoint(replay_batch, durable_storage_confirmed=True)
    assert ckpt_path.exists()

    # Stray temp file simulating crash during atomic replace must not corrupt committed checkpoint
    ckpt_path.with_name(f".{ckpt_path.name}.tmp.99999").write_text("{corrupt", encoding="utf-8")
    resumed = ZeekLogCollector(cfg)
    assert resumed.poll().records == []

    # Partial trailing JSON line across polls + bounded dedup eviction does not break x509 index
    partial_line = json.dumps(conn2)
    with (tmp_path / "conn.log").open("a", encoding="utf-8") as fh:
        fh.write(partial_line[:25])
    assert resumed.poll().records == []  # No partial parse error

    with (tmp_path / "conn.log").open("a", encoding="utf-8") as fh:
        fh.write(partial_line[25:] + "\n")

    # Add 2 more conn rows so max_dedup_entries_per_log=1 triggers observable eviction
    conn3 = {"ts": 1797234502.0, "uid": "C3", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.3", "proto": "tcp"}
    _write_jsonl(tmp_path / "conn.log", [conn3])
    _write_jsonl(
        tmp_path / "ssl.log",
        [{"ts": 1797234502.0, "uid": "C3", "version": "TLSv12", "cert_chain_fps": ["fp_persist"]}],
    )

    batch2 = resumed.poll()
    resumed.commit_checkpoint(batch2, durable_storage_confirmed=True)
    assert batch2.diagnostics.dedup_cache_evictions >= 1

    # Even though collector dedup rotated, normalizer preserves x509 cert across polls
    norm = ZeekNormalizer()
    norm.normalize_batch(replay_batch)
    flows2 = norm.normalize_batch(batch2)
    c3_flow = next(f for f in flows2 if f.event_metadata.flow_uid == "C3")
    assert c3_flow.flow_features.x509_enriched is True

    # Log truncation resets offset cleanly
    _write_jsonl(
        tmp_path / "conn.log",
        [{"ts": 1797234600.0, "uid": "C_ROTATED", "id.orig_h": "192.0.2.2", "id.resp_h": "198.51.100.9", "proto": "udp"}],
        append=False,
    )
    batch3 = resumed.poll()
    assert batch3.diagnostics.rotations_or_truncations >= 1
    assert any(getattr(r, "uid", None) == "C_ROTATED" for r in batch3.records)


def test_bounded_normalizer_retention_and_active_flow_protection():
    t0 = 1797234500.0
    cfg = ZeekNormalizerConfig(
        max_dns_uids=2,
        max_ssl_uids=2,
        max_quic_uids=2,
        max_x509_fingerprints=2,
        max_seen_enrichment_keys=3,
        max_emitted_uids=3,
        max_emitted_flows=2,
        max_emitted_leaf_fp_associations=2,
        max_late_enrichment_log=2,
        active_flow_ttl_sec=3600.0,
    )
    norm = ZeekNormalizer(cfg)

    # U_ACTIVE stays open (un-emitted); U_DONE emits; U_ACTIVE2 arrives -> U_DONE evicted first
    norm.ingest_enrichment(parse_zeek_line("dns", {"ts": t0, "uid": "U_ACTIVE", "query": "keep.example.com", "qtype_name": "A"}))
    norm.ingest_enrichment(parse_zeek_line("dns", {"ts": t0 + 1, "uid": "U_DONE", "query": "done.example.com", "qtype_name": "A"}))
    assert norm.normalize_conn(parse_zeek_line("conn", {"ts": t0 + 1, "uid": "U_DONE", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.1", "proto": "udp"})) is not None
    norm.ingest_enrichment(parse_zeek_line("dns", {"ts": t0 + 2, "uid": "U_ACTIVE2", "query": "second.example.com", "qtype_name": "AAAA"}))

    diag1 = norm.diagnostics
    assert diag1.dns_uid_evictions == 1
    assert diag1.dns_active_uid_evictions == 0  # Emitted U_DONE sacrificed, active U_ACTIVE preserved!

    active_flow = norm.normalize_conn(
        parse_zeek_line("conn", {"ts": t0 + 3, "uid": "U_ACTIVE", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.2", "proto": "udp"})
    )
    assert active_flow is not None
    assert active_flow.flow_features.has_dns_enrichment is True

    # Exceed active-only capacity -> bounded eviction must be surfaced via active eviction counters & warnings
    norm.ingest_enrichment(parse_zeek_line("dns", {"ts": t0 + 4, "uid": "U_OPEN1", "query": "o1.example.com", "qtype_name": "A"}))
    norm.ingest_enrichment(parse_zeek_line("dns", {"ts": t0 + 5, "uid": "U_OPEN2", "query": "o2.example.com", "qtype_name": "A"}))
    norm.ingest_enrichment(parse_zeek_line("dns", {"ts": t0 + 6, "uid": "U_OPEN3", "query": "o3.example.com", "qtype_name": "A"}))
    assert norm.diagnostics.dns_active_uid_evictions >= 1
    assert any("active_flow_enrichment_evicted log=dns" in w for w in norm.diagnostics.warnings)

    # Bound SSL, QUIC, X.509, seen keys, emitted flows/uids/leaf fps, and late_enrichment_log
    for idx in range(4):
        uid = f"U_FLOW_{idx}"
        fp = f"fp_{idx}"
        norm.ingest_enrichment(parse_zeek_line("ssl", {"ts": t0 + 10 + idx, "uid": uid, "version": "TLSv12", "cert_chain_fps": [fp]}))
        norm.ingest_enrichment(parse_zeek_line("quic", {"ts": t0 + 10 + idx, "uid": uid, "version": "1"}))
        norm.ingest_enrichment(parse_zeek_line("x509", {"ts": t0 + 9 + idx, "fingerprint": fp, "certificate.key_type": "rsa"}))
        norm.normalize_conn(parse_zeek_line("conn", {"ts": t0 + 11 + idx, "uid": uid, "id.orig_h": "192.0.2.1", "id.resp_h": f"198.51.100.{idx + 10}", "proto": "tcp"}))

    # Generate >2 late events to trigger late_enrichment_log eviction
    for k in range(4):
        norm.ingest_enrichment(parse_zeek_line("x509", {"ts": t0 + 20 + k, "fingerprint": "fp_3", "certificate.key_type": "rsa"}))

    diag_end = norm.diagnostics
    assert len(norm.emitted_flows) <= cfg.max_emitted_flows
    assert len(norm.late_enrichment_log) <= cfg.max_late_enrichment_log
    assert diag_end.ssl_uid_evictions >= 1
    assert diag_end.quic_uid_evictions >= 1
    assert diag_end.x509_evictions >= 1
    assert diag_end.seen_enrichment_key_evictions >= 1
    assert diag_end.emitted_uid_evictions >= 1
    assert diag_end.emitted_flow_evictions >= 1
    assert diag_end.emitted_leaf_assoc_evictions >= 1
    assert diag_end.late_enrichment_log_evictions >= 1


def test_late_x509_arrival_records_audit_without_mutation():
    t0 = datetime(2026, 12, 14, 10, 0, 0, tzinfo=timezone.utc)
    norm = ZeekNormalizer()

    # Poll 1: SSL references leaf cert fp_delayed before x509.log has emitted it
    norm.ingest_enrichment(
        parse_zeek_line(
            "ssl",
            {"ts": t0.timestamp(), "uid": "C_WAIT_CERT", "version": "TLSv12", "cert_chain_fps": ["fp_delayed"]},
            ingestion_mode="collector_ingest",
            t_ingest_utc=t0 + timedelta(seconds=1),
        )
    )
    emitted = norm.normalize_conn(
        parse_zeek_line(
            "conn",
            {"ts": t0.timestamp(), "uid": "C_WAIT_CERT", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.5", "proto": "tcp"},
            ingestion_mode="collector_ingest",
            t_ingest_utc=t0 + timedelta(seconds=2),
        )
    )
    assert emitted is not None
    assert emitted.flow_features.x509_enriched is False
    assert emitted.enrichment_audit.x509_fingerprint_matched is False

    # Poll 2: matching X.509 arrives late -> records audit, never mutates C_WAIT_CERT
    norm.ingest_enrichment(
        parse_zeek_line(
            "x509",
            {"ts": t0.timestamp(), "fingerprint": "fp_delayed", "certificate.key_type": "ecdsa", "certificate.key_length": 256},
            ingestion_mode="collector_ingest",
            t_ingest_utc=t0 + timedelta(seconds=8),
        )
    )
    assert norm.diagnostics.late_enrichment_events_recorded == 1
    assert any(
        "log=x509 session=default flow_uid=C_WAIT_CERT fingerprint=fp_delayed was_enriched=false" in entry
        for entry in norm.late_enrichment_log
    )
    stored = norm.get_emitted_flow("C_WAIT_CERT")
    assert stored is not None
    assert stored.flow_features.x509_enriched is False
    assert stored.flow_features.x509_key_type == "none"


def test_output_immutability_prevents_internal_state_corruption():
    norm = ZeekNormalizer()
    conn = parse_zeek_line(
        "conn",
        {"ts": 1797234500.0, "uid": "C_IMM", "id.orig_h": "192.0.2.44", "id.resp_h": "198.51.100.44", "proto": "tcp", "duration": 1.25},
    )
    emitted = norm.normalize_conn(conn)
    assert emitted is not None

    with pytest.raises(ValidationError):
        emitted.flow_features.duration_sec = 999.0  # type: ignore[misc]
    with pytest.raises(ValidationError):
        emitted.event_metadata.src_ip = "0.0.0.0"  # type: ignore[misc]
    with pytest.raises(ValidationError):
        emitted.enrichment_audit.dns_records_matched = 42  # type: ignore[misc]

    # Even forced object.__setattr__ bypass on caller reference leaves internal store untouched
    object.__setattr__(emitted.flow_features, "duration_sec", 9999.0)
    view_ref = norm.emitted_flows[("default", "C_IMM")]
    object.__setattr__(view_ref.event_metadata, "src_ip", "0.0.0.0")

    retained = norm.get_emitted_flow("C_IMM")
    assert retained is not None
    assert retained.flow_features.duration_sec == 1.25
    assert retained.event_metadata.src_ip == "192.0.2.44"


def test_collector_concurrency_and_stale_commit_rejection(tmp_path: Path):
    ckpt_path = tmp_path / "ckpt.json"
    _write_jsonl(
        tmp_path / "conn.log",
        [{"ts": 1797234500.0, "uid": "C_LOCK_1", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.1", "proto": "tcp"}],
    )

    collector = ZeekLogCollector(ZeekCollectorConfig(log_dir=tmp_path, checkpoint_path=ckpt_path))
    batches = []
    errors: list[Exception] = []
    lock = threading.Lock()

    def _poll_worker():
        try:
            b = collector.poll()
            with lock:
                batches.append(b)
        except Exception as exc:  # pragma: no cover - defensive failure capture
            with lock:
                errors.append(exc)

    threads = [threading.Thread(target=_poll_worker) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert errors == []
    assert len(batches) == 4
    assert all(len(b.records) == 1 for b in batches)

    committed = collector.commit_checkpoint(batches[0], durable_storage_confirmed=True)
    assert committed.generation == 1

    # Committing another batch polled at generation 0 must be rejected cleanly
    with pytest.raises(RuntimeError, match="Stale poll batch rejected"):
        collector.commit_checkpoint(batches[1], durable_storage_confirmed=True)
    assert collector.checkpoint.generation == 1


def test_nested_parsed_record_lists_are_isolated_by_deep_copy():
    t0 = 1797234500.0
    norm = ZeekNormalizer()

    dns_rec = parse_zeek_line(
        "dns",
        {
            "ts": t0,
            "uid": "C_NESTED",
            "query": "nested.example.com",
            "qtype_name": "A",
            "rcode_name": "NOERROR",
            "answers": ["198.51.100.1"],
            "TTLs": [60.0],
        },
    )
    ssl_rec = parse_zeek_line(
        "ssl",
        {"ts": t0, "uid": "C_NESTED", "version": "TLSv12", "cert_chain_fps": ["fp_orig"]},
    )
    x509_rec = parse_zeek_line(
        "x509",
        {
            "ts": t0 - 5.0,
            "fingerprint": "fp_orig",
            "certificate.key_type": "ecdsa",
            "certificate.key_length": 256,
            "san.dns": ["a.example.com", "b.example.com"],
        },
    )

    norm.ingest_enrichment(dns_rec)
    norm.ingest_enrichment(ssl_rec)
    norm.ingest_enrichment(x509_rec)

    # Mutate original caller-held lists after ingestion
    assert dns_rec.answers is not None and dns_rec.ttls is not None
    dns_rec.answers.append("203.0.113.99")
    dns_rec.answers.append("203.0.113.100")
    dns_rec.ttls[0] = 1.0

    assert ssl_rec.cert_chain_fps is not None
    ssl_rec.cert_chain_fps[0] = "fp_tampered"

    assert x509_rec.san_dns is not None
    x509_rec.san_dns.append("tampered.example.com")

    conn = parse_zeek_line(
        "conn",
        {"ts": t0, "uid": "C_NESTED", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.1", "proto": "tcp"},
    )
    flow = norm.normalize_conn(conn)
    assert flow is not None
    assert flow.flow_features.dns_uid_mean_answer_count == 1.0
    assert flow.flow_features.dns_uid_min_ttl == 60.0
    assert flow.flow_features.x509_enriched is True
    assert flow.flow_features.x509_san_count == 2


def test_per_uid_and_per_fingerprint_record_bounds_and_dedup_eviction():
    t0 = 1797234500.0
    cfg = ZeekNormalizerConfig(
        max_dns_records_per_uid=2,
        max_ssl_records_per_uid=2,
        max_quic_records_per_uid=2,
        max_x509_records_per_fp=2,
        max_seen_enrichment_keys=1,
    )
    dns_rows = [
        {"ts": t0 + i, "uid": "U_FLOOD", "trans_id": i, "query": f"q{i}.example.com", "qtype_name": "A", "rcode_name": "NOERROR", "answers": ["198.51.100.1"], "TTLs": [float(10 * (i + 1))]}
        for i in range(4)
    ]
    conn_dict = {"ts": t0 + 10, "uid": "U_FLOOD", "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.1", "proto": "tcp"}

    # Compare sequential vs shuffled ingestion after dedup eviction
    shuffled = list(dns_rows)
    random.Random(99).shuffle(shuffled)

    norm_seq = ZeekNormalizer(cfg)
    for row in dns_rows:
        norm_seq.ingest_enrichment(parse_zeek_line("dns", row))
    # Force seen-key eviction then replay an already-retained line -> still deduplicated cleanly
    norm_seq.ingest_enrichment(parse_zeek_line("dns", {"ts": t0 + 99, "uid": "U_OTHER", "query": "evict.example.com", "qtype_name": "A"}))
    norm_seq.ingest_enrichment(parse_zeek_line("dns", dns_rows[-1]))

    # Also test SSL, QUIC, X.509 per-key caps
    for i in range(3):
        norm_seq.ingest_enrichment(parse_zeek_line("ssl", {"ts": t0 + i, "uid": "U_FLOOD", "version": f"TLSv1{i}", "cert_chain_fps": ["fp_shared"]}))
        norm_seq.ingest_enrichment(parse_zeek_line("quic", {"ts": t0 + i, "uid": "U_FLOOD", "version": f"{i + 1}", "client_protocol": "h3"}))
        norm_seq.ingest_enrichment(parse_zeek_line("x509", {"ts": t0 + i, "fingerprint": "fp_shared", "certificate.key_type": "rsa", "certificate.key_length": 1024 * (i + 1)}))

    norm_shuf = ZeekNormalizer(cfg)
    for row in shuffled:
        norm_shuf.ingest_enrichment(parse_zeek_line("dns", row))

    f_seq = norm_seq.normalize_conn(parse_zeek_line("conn", conn_dict))
    f_shuf = norm_shuf.normalize_conn(parse_zeek_line("conn", conn_dict))
    assert f_seq is not None and f_shuf is not None

    # Only top-2 deterministic DNS records retained (t0+2, t0+3 -> TTLs 30.0, 40.0)
    assert f_seq.flow_features.dns_uid_query_count == 2
    assert f_seq.flow_features.dns_uid_min_ttl == 30.0
    assert f_shuf.flow_features.dns_uid_min_ttl == 30.0
    assert f_seq.flow_features.tls_version == "TLSv12"
    assert f_seq.flow_features.quic_version == "3"
    assert f_seq.flow_features.x509_key_length == 3072

    diag = norm_seq.diagnostics
    assert diag.seen_enrichment_key_evictions >= 1
    assert diag.duplicate_enrichments_skipped >= 1
    assert diag.dns_record_evictions == 2
    assert diag.ssl_record_evictions == 1
    assert diag.quic_record_evictions == 1
    assert diag.x509_record_evictions == 1
    assert any("record_limit_evicted log=dns" in w for w in diag.warnings)


def test_global_leaf_fingerprint_association_bound():
    t0 = 1797234500.0
    norm = ZeekNormalizer(ZeekNormalizerConfig(max_emitted_leaf_fp_associations=3))

    for i in range(5):
        uid = f"U_ASSOC_{i}"
        fp = "fp_A" if i < 3 else "fp_B"
        norm.ingest_enrichment(parse_zeek_line("ssl", {"ts": t0 + i, "uid": uid, "version": "TLSv12", "cert_chain_fps": [fp]}))
        flow = norm.normalize_conn(
            parse_zeek_line("conn", {"ts": t0 + i, "uid": uid, "id.orig_h": "192.0.2.1", "id.resp_h": f"198.51.100.{i + 1}", "proto": "tcp"})
        )
        assert flow is not None and flow.flow_features.x509_enriched is False

    assert norm.emitted_leaf_assoc_count == 3
    assert norm.diagnostics.emitted_leaf_assoc_evictions == 2

    # Late x509 arrival for fp_A only matches the 1 still-retained association (U_ASSOC_2)
    norm.ingest_enrichment(parse_zeek_line("x509", {"ts": t0 + 10, "fingerprint": "fp_A", "certificate.key_type": "rsa"}))
    assert norm.diagnostics.late_enrichment_events_recorded == 1
    assert "flow_uid=U_ASSOC_2" in norm.late_enrichment_log[0]
    assert norm.get_emitted_flow("U_ASSOC_2").flow_features.x509_enriched is False


def test_multi_session_same_uid_isolation():
    t0 = 1797234500.0
    uid = "C_SHARED_UID"
    norm = ZeekNormalizer()

    # Session A: UDP flow with DNS enrichment
    norm.ingest_enrichment(
        parse_zeek_line("dns", {"ts": t0, "uid": uid, "query": "a.example.com", "qtype_name": "A"}),
        capture_session_id="session_a",
    )
    # Session B: TCP flow sharing the exact same UID, with SSL + X.509 enrichment
    norm.ingest_enrichment(
        parse_zeek_line("ssl", {"ts": t0, "uid": uid, "version": "TLSv12", "cert_chain_fps": ["fp_b"]}),
        capture_session_id="session_b",
    )
    norm.ingest_enrichment(
        parse_zeek_line("x509", {"ts": t0 - 1, "fingerprint": "fp_b", "certificate.key_type": "ecdsa"}),
        capture_session_id="session_b",
    )

    flow_a = norm.normalize_conn(
        parse_zeek_line("conn", {"ts": t0, "uid": uid, "id.orig_h": "192.0.2.1", "id.resp_h": "198.51.100.53", "proto": "udp"}),
        capture_session_id="session_a",
    )
    flow_b = norm.normalize_conn(
        parse_zeek_line("conn", {"ts": t0, "uid": uid, "id.orig_h": "192.0.2.2", "id.resp_h": "198.51.100.44", "proto": "tcp"}),
        capture_session_id="session_b",
    )

    assert flow_a is not None and flow_b is not None
    assert norm.diagnostics.flows_emitted == 2
    assert norm.diagnostics.duplicate_flows_skipped == 0

    assert flow_a.event_metadata.capture_session_id == "session_a"
    assert flow_a.flow_features.has_dns_enrichment is True
    assert flow_a.flow_features.has_ssl_enrichment is False
    assert flow_a.flow_features.x509_enriched is False

    assert flow_b.event_metadata.capture_session_id == "session_b"
    assert flow_b.flow_features.has_dns_enrichment is False
    assert flow_b.flow_features.has_ssl_enrichment is True
    assert flow_b.flow_features.x509_enriched is True

    # Late DNS arriving in session_b only logs against session_b, not session_a
    norm.ingest_enrichment(
        parse_zeek_line("dns", {"ts": t0 + 5, "uid": uid, "query": "late-b.example.com", "qtype_name": "A"}),
        capture_session_id="session_b",
    )
    assert len(norm.late_enrichment_log) == 1
    assert "session=session_b" in norm.late_enrichment_log[0]
    assert list(norm.emitted_flows_for_session("session_a").keys()) == [uid]
    assert list(norm.emitted_flows_for_session("session_b").keys()) == [uid]


def test_prediction_and_ingestion_chronology_validation():
    t_event = datetime(2026, 12, 14, 10, 0, 10, tzinfo=timezone.utc)
    # Intentionally include negative skew (t_ingest < ts) to verify clock skew is not clamped
    t_ingest = datetime(2026, 12, 14, 10, 0, 5, tzinfo=timezone.utc)

    base_raw = {
        "ts": t_event.timestamp(),
        "id.orig_h": "192.0.2.1",
        "id.resp_h": "198.51.100.1",
        "proto": "tcp",
    }

    norm = ZeekNormalizer()
    # Prediction after ingestion -> valid, clock skew preserved
    c_after = parse_zeek_line("conn", {**base_raw, "uid": "C_PRED_AFTER"}, ingestion_mode="collector_ingest", t_ingest_utc=t_ingest)
    f_after = norm.normalize_conn(c_after, t_predict_utc=t_ingest + timedelta(seconds=1))
    assert f_after is not None
    assert f_after.event_metadata.t_predict_utc == t_ingest + timedelta(seconds=1)
    assert f_after.event_metadata.clock_skew_detected is True

    # Prediction equal to ingestion -> valid
    c_equal = parse_zeek_line("conn", {**base_raw, "uid": "C_PRED_EQUAL"}, ingestion_mode="collector_ingest", t_ingest_utc=t_ingest)
    f_equal = norm.normalize_conn(c_equal, t_predict_utc=t_ingest)
    assert f_equal is not None
    assert f_equal.event_metadata.t_predict_utc == t_ingest

    # Prediction earlier than ingestion -> rejected
    c_before = parse_zeek_line("conn", {**base_raw, "uid": "C_PRED_BEFORE"}, ingestion_mode="collector_ingest", t_ingest_utc=t_ingest)
    with pytest.raises(ValueError, match="cannot be earlier than t_ingest_utc"):
        norm.normalize_conn(c_before, t_predict_utc=t_ingest - timedelta(milliseconds=1))

    # Historical records without t_ingest_utc remain accepted cleanly
    c_hist = parse_zeek_line("conn", {**base_raw, "uid": "C_HIST_OK"}, ingestion_mode="historical_unrecorded")
    f_hist = norm.normalize_conn(c_hist, t_predict_utc=t_ingest)
    assert f_hist is not None
    assert f_hist.event_metadata.t_ingest_utc is None
    assert f_hist.event_metadata.t_predict_utc == t_ingest
