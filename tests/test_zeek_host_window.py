"""Unit and integration tests for Phase C Step 2: zeek_v1_host_window aggregation."""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
import sys

from pydantic import ValidationError
import pytest

# Ensure project root is on sys.path when invoked via `pytest tests/test_zeek_host_window.py`.
ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from zeek import (  # noqa: E402
    ZeekCollectorConfig,
    ZeekHostWindowAggregator,
    ZeekHostWindowConfig,
    ZeekLogCollector,
    parse_zeek_line,
)


def _conn(
    uid: str,
    *,
    t_event: datetime,
    t_ingest: datetime,
    src_ip: str = "192.0.2.50",
    dst_ip: str = "198.51.100.10",
    resp_port: int | None = 443,
    proto: str | None = "tcp",
    conn_state: str | None = "SF",
    service: str | None = "ssl",
    duration: float | None = 1.0,
    orig_bytes: int | None = 100,
    resp_bytes: int | None = 200,
    orig_ip_bytes: int | None = 160,
    resp_ip_bytes: int | None = 260,
    orig_pkts: int | None = 3,
    resp_pkts: int | None = 4,
    seq: int = 0,
):
    raw = {
        "ts": t_event.timestamp(),
        "uid": uid,
        "id.orig_h": src_ip,
        "id.resp_h": dst_ip,
    }
    if resp_port is not None:
        raw["id.resp_p"] = resp_port
    if proto is not None:
        raw["proto"] = proto
    if conn_state is not None:
        raw["conn_state"] = conn_state
    if service is not None:
        raw["service"] = service
    if duration is not None:
        raw["duration"] = duration
    if orig_bytes is not None:
        raw["orig_bytes"] = orig_bytes
    if resp_bytes is not None:
        raw["resp_bytes"] = resp_bytes
    if orig_ip_bytes is not None:
        raw["orig_ip_bytes"] = orig_ip_bytes
    if resp_ip_bytes is not None:
        raw["resp_ip_bytes"] = resp_ip_bytes
    if orig_pkts is not None:
        raw["orig_pkts"] = orig_pkts
    if resp_pkts is not None:
        raw["resp_pkts"] = resp_pkts
    return parse_zeek_line(
        "conn",
        raw,
        ingestion_mode="collector_ingest",
        t_ingest_utc=t_ingest,
        ingest_seq=seq,
    )


def test_empty_window_and_startup_partial_span():
    agg = ZeekHostWindowAggregator()
    t0 = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)

    empty = agg.evaluate_window("192.0.2.99", window_end_utc=t0)
    hw = empty.host_window_features
    assert empty.schema_version == "zeek_v1"
    assert empty.window_metadata.enrichment_cutoff_t_ingest_utc is None
    assert hw.win_observed_span_sec == 0.0
    assert hw.win_is_partial is True
    assert hw.win_flow_count == 0
    assert hw.win_flow_rate_per_sec == 0.0
    assert hw.win_unique_dst_ip_count == 0
    assert hw.win_unique_dst_port_count == 0
    assert hw.win_unique_dst_tuple_count == 0
    assert hw.win_tcp_ratio is None
    assert hw.win_udp_ratio is None
    assert hw.win_icmp_ratio is None
    assert hw.win_other_proto_ratio is None
    assert hw.win_failed_conn_rate is None
    assert hw.win_mean_duration_sec is None
    assert hw.win_orig_ip_bytes_sum is None
    assert hw.win_resp_ip_bytes_sum is None
    assert hw.win_orig_payload_bytes_sum is None
    assert hw.win_resp_payload_bytes_sum is None
    assert hw.win_dns_query_count == 0
    assert hw.win_dns_empty is True
    assert hw.win_dns_nxdomain_rate is None
    assert hw.win_tls_handshake_count == 0
    assert hw.win_tls_empty is True
    assert hw.win_quic_flow_count == 0


def test_boundary_timestamps_use_ingestion_time_not_event_time():
    agg = ZeekHostWindowAggregator(ZeekHostWindowConfig(window_seconds=60))
    t_base = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    t_predict = t_base + timedelta(seconds=100)  # Window = [t_base + 40s, t_base + 100s]

    # Exact lower boundary (inclusive): t_ingest = t_predict - 60s, even though event time ts is 120s earlier!
    c_start_edge = _conn("U_START", t_event=t_base - timedelta(seconds=20), t_ingest=t_base + timedelta(seconds=40))
    # Just before lower boundary (excluded): t_ingest = t_predict - 60s - 1ms
    c_too_old = _conn("U_TOO_OLD", t_event=t_base + timedelta(seconds=90), t_ingest=t_base + timedelta(seconds=39, milliseconds=999))
    # Exact upper boundary (inclusive): t_ingest = t_predict
    c_end_edge = _conn("U_END", t_event=t_base + timedelta(seconds=95), t_ingest=t_predict)
    # Just after upper boundary (excluded future record): t_ingest = t_predict + 1ms (even though ts is inside window!)
    c_future = _conn("U_FUTURE", t_event=t_base + timedelta(seconds=50), t_ingest=t_predict + timedelta(milliseconds=1))

    agg.ingest_batch([c_start_edge, c_too_old, c_end_edge, c_future])
    win = agg.evaluate_window("192.0.2.50", window_end_utc=t_predict)

    assert win.host_window_features.win_flow_count == 2
    assert win.window_metadata.window_start_utc == t_base + timedelta(seconds=40)
    assert win.window_metadata.window_end_t_predict_utc == t_predict
    assert win.window_metadata.enrichment_cutoff_t_ingest_utc == t_predict
    # First ingested record in session was t_base + 39.999s -> span from session start to t_predict = 60.001 -> capped at 60.0
    assert win.host_window_features.win_observed_span_sec == 60.0
    assert win.host_window_features.win_is_partial is False

    # Chronology and historical guards
    with pytest.raises(ValueError, match="cannot be earlier than t_ingest_utc"):
        agg.evaluate_for_conn(c_end_edge, t_predict_utc=t_predict - timedelta(milliseconds=1), auto_ingest=False)

    hist_conn = parse_zeek_line(
        "conn",
        {"ts": t_base.timestamp(), "uid": "U_HIST", "id.orig_h": "192.0.2.50", "id.resp_h": "198.51.100.1", "proto": "tcp"},
        ingestion_mode="historical_unrecorded",
    )
    with pytest.raises(ValueError, match="historical_unrecorded"):
        agg.ingest_record(hist_conn)


def test_host_window_feature_calculations_protocols_failures_bytes_duration_and_dns():
    agg = ZeekHostWindowAggregator()
    t0 = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)

    rows = [
        # 1) TCP SF, dur=2.0, payload 100/200, ip 140/240
        _conn("C1", t_event=t0, t_ingest=t0 + timedelta(seconds=1), dst_ip="198.51.100.1", resp_port=443, proto="tcp", conn_state="SF", service="ssl", duration=2.0, orig_bytes=100, resp_bytes=200, orig_ip_bytes=140, resp_ip_bytes=240, orig_pkts=2, resp_pkts=3),
        # 2) UDP S0 (failed), dur=None, payload None/None, ip 60/0
        _conn("C2", t_event=t0 + timedelta(seconds=2), t_ingest=t0 + timedelta(seconds=5), dst_ip="198.51.100.2", resp_port=5353, proto="udp", conn_state="S0", service=None, duration=None, orig_bytes=None, resp_bytes=None, orig_ip_bytes=60, resp_ip_bytes=0, orig_pkts=1, resp_pkts=0),
        # 3) ICMP OTH, dur=4.0, payload 32/32, ip 50/50
        _conn("C3", t_event=t0 + timedelta(seconds=3), t_ingest=t0 + timedelta(seconds=6), dst_ip="198.51.100.2", resp_port=8, proto="icmp", conn_state="OTH", service=None, duration=4.0, orig_bytes=32, resp_bytes=32, orig_ip_bytes=50, resp_ip_bytes=50, orig_pkts=1, resp_pkts=1),
        # 4) GRE / other REJ (failed), dur=0.0, payload 0/0, ip 40/40
        _conn("C4", t_event=t0 + timedelta(seconds=4), t_ingest=t0 + timedelta(seconds=7), dst_ip="198.51.100.3", resp_port=443, proto="gre", conn_state="REJ", service="unknown_svc", duration=0.0, orig_bytes=0, resp_bytes=0, orig_ip_bytes=40, resp_ip_bytes=40, orig_pkts=1, resp_pkts=1),
    ]
    dns_rows = [
        parse_zeek_line("dns", {"ts": t0.timestamp(), "uid": "C2", "id.orig_h": "192.0.2.50", "query": "ok.example.com", "rcode_name": "NOERROR"}, ingestion_mode="collector_ingest", t_ingest_utc=t0 + timedelta(seconds=4)),
        parse_zeek_line("dns", {"ts": t0.timestamp(), "uid": "C2", "id.orig_h": "192.0.2.50", "query": "bad.example.com", "rcode_name": "NXDOMAIN"}, ingestion_mode="collector_ingest", t_ingest_utc=t0 + timedelta(seconds=5)),
        parse_zeek_line("dns", {"ts": t0.timestamp(), "uid": "C2", "id.orig_h": "192.0.2.50", "query": "drop.example.com"}, ingestion_mode="collector_ingest", t_ingest_utc=t0 + timedelta(seconds=6)),
    ]
    ssl_rows = [
        parse_zeek_line("ssl", {"ts": t0.timestamp(), "uid": "C1", "id.orig_h": "192.0.2.50", "resumed": True, "established": True}, ingestion_mode="collector_ingest", t_ingest_utc=t0 + timedelta(seconds=2)),
        parse_zeek_line("ssl", {"ts": t0.timestamp(), "uid": "C1b", "id.orig_h": "192.0.2.50", "resumed": False, "established": False}, ingestion_mode="collector_ingest", t_ingest_utc=t0 + timedelta(seconds=3)),
    ]
    quic_row = parse_zeek_line("quic", {"ts": t0.timestamp(), "uid": "C_Q1", "id.orig_h": "192.0.2.50", "version": "1"}, ingestion_mode="collector_ingest", t_ingest_utc=t0 + timedelta(seconds=6))

    agg.ingest_batch([*rows, *dns_rows, *ssl_rows, quic_row])
    win = agg.evaluate_for_conn(rows[-1], auto_ingest=False)
    hw = win.host_window_features

    assert hw.win_flow_count == 4
    assert hw.win_observed_span_sec == pytest.approx(6.0)
    assert hw.win_is_partial is True
    assert hw.win_flow_rate_per_sec == pytest.approx(4 / 6.0)
    assert hw.win_unique_dst_ip_count == 3  # .1, .2, .3
    assert hw.win_unique_dst_port_count == 3  # 443, 5353, 8
    assert hw.win_unique_dst_tuple_count == 4  # (.1,443), (.2,5353), (.2,8), (.3,443)

    assert hw.win_tcp_count == 1 and hw.win_tcp_ratio == pytest.approx(0.25)
    assert hw.win_udp_count == 1 and hw.win_udp_ratio == pytest.approx(0.25)
    assert hw.win_icmp_count == 1 and hw.win_icmp_ratio == pytest.approx(0.25)
    assert hw.win_other_proto_count == 1 and hw.win_other_proto_ratio == pytest.approx(0.25)
    assert (hw.win_tcp_ratio + hw.win_udp_ratio + hw.win_icmp_ratio + hw.win_other_proto_ratio) == pytest.approx(1.0)

    assert hw.win_s0_count == 1 and hw.win_s0_rate == pytest.approx(0.25)
    assert hw.win_rej_rst_count == 1 and hw.win_rej_rst_rate == pytest.approx(0.25)
    assert hw.win_sf_count == 1 and hw.win_sf_rate == pytest.approx(0.25)
    assert hw.win_failed_conn_count == 2 and hw.win_failed_conn_rate == pytest.approx(0.5)

    assert hw.win_unknown_service_ratio == pytest.approx(0.5)
    assert hw.win_payload_missing_ratio == pytest.approx(0.25)
    assert hw.win_duration_missing_ratio == pytest.approx(0.25)
    assert hw.win_mean_duration_sec == pytest.approx((2.0 + 4.0 + 0.0) / 3.0)

    assert hw.win_orig_ip_bytes_sum == 290
    assert hw.win_resp_ip_bytes_sum == 330
    assert hw.win_orig_payload_bytes_sum == 132
    assert hw.win_resp_payload_bytes_sum == 232
    assert hw.win_orig_pkts_sum == 5
    assert hw.win_resp_pkts_sum == 5

    assert hw.win_dns_query_count == 3
    assert hw.win_dns_empty is False
    assert hw.win_dns_nxdomain_count == 1 and hw.win_dns_nxdomain_rate == pytest.approx(1 / 3)
    assert hw.win_dns_unanswered_count == 1 and hw.win_dns_unanswered_rate == pytest.approx(1 / 3)
    assert hw.win_dns_mean_query_entropy is not None and hw.win_dns_mean_query_entropy > 0

    assert hw.win_tls_handshake_count == 2
    assert hw.win_tls_empty is False
    assert hw.win_tls_resumption_rate == pytest.approx(0.5)
    assert hw.win_tls_unestablished_rate == pytest.approx(0.5)
    assert hw.win_quic_flow_count == 1


def test_missing_telemetry_preserved_distinct_from_measured_zeros():
    agg = ZeekHostWindowAggregator()
    t0 = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)

    # All telemetry omitted across window flows -> None, NEVER silently 0
    c_miss = _conn(
        "C_MISS",
        t_event=t0,
        t_ingest=t0 + timedelta(seconds=1),
        src_ip="192.0.2.10",
        resp_port=None,
        proto=None,
        conn_state=None,
        service=None,
        duration=None,
        orig_bytes=None,
        resp_bytes=None,
        orig_ip_bytes=None,
        resp_ip_bytes=None,
        orig_pkts=None,
        resp_pkts=None,
    )
    ssl_miss = parse_zeek_line(
        "ssl",
        {"ts": t0.timestamp(), "uid": "C_MISS", "id.orig_h": "192.0.2.10", "version": "TLSv13"},
        ingestion_mode="collector_ingest",
        t_ingest_utc=t0 + timedelta(seconds=1),
    )
    agg.ingest_batch([c_miss, ssl_miss])
    w_miss = agg.evaluate_window("192.0.2.10", window_end_utc=t0 + timedelta(seconds=2))
    hw_miss = w_miss.host_window_features
    assert hw_miss.win_flow_count == 1
    assert hw_miss.win_other_proto_count == 1 and hw_miss.win_other_proto_ratio == 1.0
    assert hw_miss.win_unique_dst_port_count == 0
    assert hw_miss.win_mean_duration_sec is None
    assert hw_miss.win_duration_missing_ratio == 1.0
    assert hw_miss.win_payload_missing_ratio == 1.0
    assert hw_miss.win_orig_ip_bytes_sum is None
    assert hw_miss.win_resp_ip_bytes_sum is None
    assert hw_miss.win_orig_payload_bytes_sum is None
    assert hw_miss.win_resp_payload_bytes_sum is None
    assert hw_miss.win_orig_pkts_sum is None
    assert hw_miss.win_resp_pkts_sum is None
    assert hw_miss.win_tls_handshake_count == 1
    assert hw_miss.win_tls_resumption_rate is None
    assert hw_miss.win_tls_unestablished_rate is None

    # Measured zeros stay 0 / 0.0
    c_zero = _conn(
        "C_ZERO",
        t_event=t0,
        t_ingest=t0 + timedelta(seconds=1),
        src_ip="192.0.2.20",
        duration=0.0,
        orig_bytes=0,
        resp_bytes=0,
        orig_ip_bytes=0,
        resp_ip_bytes=0,
        orig_pkts=0,
        resp_pkts=0,
    )
    agg.ingest_record(c_zero)
    w_zero = agg.evaluate_window("192.0.2.20", window_end_utc=t0 + timedelta(seconds=2))
    hw_zero = w_zero.host_window_features
    assert hw_zero.win_mean_duration_sec == 0.0
    assert hw_zero.win_duration_missing_ratio == 0.0
    assert hw_zero.win_payload_missing_ratio == 0.0
    assert hw_zero.win_orig_ip_bytes_sum == 0
    assert hw_zero.win_resp_ip_bytes_sum == 0
    assert hw_zero.win_orig_payload_bytes_sum == 0
    assert hw_zero.win_resp_payload_bytes_sum == 0
    assert hw_zero.win_orig_pkts_sum == 0
    assert hw_zero.win_resp_pkts_sum == 0


def test_multiple_source_ips_and_capture_session_isolation():
    agg = ZeekHostWindowAggregator()
    t0 = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)

    # Same UID & same src_ip across two sessions -> isolated cleanly; second IP inside session_a also isolated
    agg.ingest_batch(
        [
            _conn("SHARED_UID", t_event=t0, t_ingest=t0 + timedelta(seconds=1), src_ip="192.0.2.1", dst_ip="198.51.100.1", proto="tcp"),
            _conn("HOST_2_UID", t_event=t0, t_ingest=t0 + timedelta(seconds=2), src_ip="192.0.2.2", dst_ip="198.51.100.99", proto="icmp"),
        ],
        capture_session_id="session_a",
    )
    agg.ingest_batch(
        [
            _conn("SHARED_UID", t_event=t0, t_ingest=t0 + timedelta(seconds=70), src_ip="192.0.2.1", dst_ip="198.51.100.2", proto="udp"),
            parse_zeek_line("dns", {"ts": t0.timestamp(), "uid": "SHARED_UID", "id.orig_h": "192.0.2.1", "query": "b.example.com"}, ingestion_mode="collector_ingest", t_ingest_utc=t0 + timedelta(seconds=70)),
        ],
        capture_session_id="session_b",
    )

    wa_1 = agg.evaluate_window("192.0.2.1", window_end_utc=t0 + timedelta(seconds=10), capture_session_id="session_a")
    wa_2 = agg.evaluate_window("192.0.2.2", window_end_utc=t0 + timedelta(seconds=10), capture_session_id="session_a")
    wb_1 = agg.evaluate_window("192.0.2.1", window_end_utc=t0 + timedelta(seconds=75), capture_session_id="session_b")

    assert wa_1.host_window_features.win_flow_count == 1
    assert wa_1.host_window_features.win_tcp_count == 1
    assert wa_1.host_window_features.win_dns_query_count == 0
    assert wa_1.host_window_features.win_observed_span_sec == pytest.approx(9.0)

    assert wa_2.host_window_features.win_flow_count == 1
    assert wa_2.host_window_features.win_icmp_count == 1

    # session_b start_ingest was t0+70s -> observed_span = 5s (not contaminated by session_a's t0+1s!)
    assert wb_1.window_metadata.capture_session_id == "session_b"
    assert wb_1.host_window_features.win_flow_count == 1
    assert wb_1.host_window_features.win_udp_count == 1
    assert wb_1.host_window_features.win_dns_query_count == 1
    assert wb_1.host_window_features.win_observed_span_sec == pytest.approx(5.0)


def test_deterministic_finalization_watermark_pruning_and_bounded_memory(tmp_path: Path):
    t0 = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
    records = [
        _conn(f"C_{i}", t_event=t0 + timedelta(seconds=i), t_ingest=t0 + timedelta(seconds=i * 10), src_ip="192.0.2.50", dst_ip=f"198.51.100.{i + 1}", seq=i)
        for i in range(6)
    ]
    shuffled = list(records)
    random.Random(7).shuffle(shuffled)

    agg_a = ZeekHostWindowAggregator(ZeekHostWindowConfig(window_seconds=60))
    agg_b = ZeekHostWindowAggregator(ZeekHostWindowConfig(window_seconds=60))
    agg_a.ingest_batch(records, capture_session_id="s1")
    agg_b.ingest_batch(shuffled, capture_session_id="s1")

    wm = t0 + timedelta(seconds=60)
    fin_a = agg_a.advance_watermark(wm, capture_session_id="s1")
    fin_b = agg_b.advance_watermark(wm, capture_session_id="s1")
    assert len(fin_a) == 1 and fin_a == fin_b
    assert fin_a[0].window_metadata.is_finalized is True
    assert fin_a[0].host_window_features.win_flow_count == 6

    # Regression check on watermark
    with pytest.raises(ValueError, match="Cannot regress watermark"):
        agg_a.advance_watermark(wm - timedelta(seconds=1), capture_session_id="s1")

    # Advancing watermark to t0 + 100s prunes records strictly older than t0 + 40s (i=0,1,2,3 -> 4 records pruned)
    agg_a.advance_watermark(t0 + timedelta(seconds=100), capture_session_id="s1")
    assert agg_a.diagnostics.records_pruned_expired == 4

    # Late arrival inside already-finalized wm is audited WITHOUT mutating cached finalized window
    late_rec = _conn("C_LATE_WIN", t_event=t0, t_ingest=t0 + timedelta(seconds=55), src_ip="192.0.2.50")
    agg_a.ingest_record(late_rec, capture_session_id="s1")
    assert agg_a.diagnostics.late_arrivals_for_finalized_windows == 1
    cached = agg_a.get_finalized_window("192.0.2.50", window_end_utc=wm, capture_session_id="s1")
    assert cached is not None
    assert cached.host_window_features.win_flow_count == 6

    # Immutability check
    with pytest.raises(ValidationError):
        cached.host_window_features.win_flow_count = 999  # type: ignore[misc]
    object.__setattr__(cached.host_window_features, "win_flow_count", 999)
    assert agg_a.get_finalized_window("192.0.2.50", window_end_utc=wm, capture_session_id="s1").host_window_features.win_flow_count == 6

    # Bounded host/record/seen/emitted retention + end-to-end collector integration
    bounded = ZeekHostWindowAggregator(
        ZeekHostWindowConfig(
            window_seconds=60,
            max_hosts=2,
            max_records_per_host_log=2,
            max_seen_keys=2,
            max_emitted_windows=2,
        )
    )
    for idx in range(5):
        bounded.ingest_record(
            _conn(f"B_{idx}", t_event=t0, t_ingest=t0 + timedelta(seconds=idx), src_ip=f"192.0.2.{idx + 1}")
        )
        bounded.ingest_record(
            _conn(f"BR_{idx}", t_event=t0, t_ingest=t0 + timedelta(seconds=10 + idx), src_ip="192.0.2.200")
        )
        bounded.finalize_window(f"192.0.2.{idx + 1}", window_end_utc=t0 + timedelta(seconds=20))

    diag = bounded.diagnostics
    assert bounded.host_count <= 2
    assert diag.host_evictions >= 1
    assert diag.active_host_evictions >= 1
    assert diag.host_record_evictions >= 1
    assert diag.active_record_evictions >= 1
    assert diag.seen_key_evictions >= 1
    assert diag.finalized_window_evictions >= 1
    assert any("active_host_evicted" in w for w in diag.warnings)

    # Collector -> Aggregator integration test
    (tmp_path / "conn.log").write_text(
        json.dumps({"ts": t0.timestamp(), "uid": "C_INT_1", "id.orig_h": "192.0.2.77", "id.resp_h": "198.51.100.77", "proto": "tcp", "conn_state": "SF"}) + "\n",
        encoding="utf-8",
    )
    collector = ZeekLogCollector(ZeekCollectorConfig(log_dir=tmp_path, clock_fn=lambda: t0 + timedelta(seconds=2)))
    batch = collector.poll()
    int_agg = ZeekHostWindowAggregator()
    assert int_agg.ingest_batch(batch) == 1
    win_int = int_agg.evaluate_window("192.0.2.77", window_end_utc=t0 + timedelta(seconds=5))
    assert win_int.host_window_features.win_flow_count == 1
