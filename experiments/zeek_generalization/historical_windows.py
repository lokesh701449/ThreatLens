"""Clearly isolated NON-CAUSAL historical capture-timestamp host-window builder.

IMPORTANT: Offline IoT-23 PCAP captures lack collector `t_ingest_utc`. This module
reconstructs 60-second source-IP aggregates strictly over Zeek capture timestamps
(`ts_utc`) for experimental ablation (`flow-only` vs `flow + historical window`).
It makes NO claim of live causal ingestion equivalence and never weakens
`zeek.windowing.ZeekHostWindowAggregator`.
"""

from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd

from ml.zeek.dataset import (
    convert_zeek_dir_to_records,
    parse_iot23_labeled_conn,
    _match_flow_labels,
)
from ml.zeek.download_iot23 import IOT23_SCENARIOS, IoT23ScenarioSpec
from ml.zeek.preprocessing import ZEEK_FLOW_FEATURE_COLUMNS, flows_to_feature_dataframe
from zeek.schemas import (
    ParsedConnRecord,
    ParsedDnsRecord,
    ParsedQuicRecord,
    ParsedSslRecord,
    ZeekHostWindowFeatures,
)
from zeek.windowing import _REJ_RST_STATES, _nullable_int_sum

HISTORICAL_WINDOW_COLUMNS: tuple[str, ...] = tuple(ZeekHostWindowFeatures.model_fields.keys())

HISTORICAL_WINDOW_SKEWED_COLS: tuple[str, ...] = (
    "win_observed_span_sec",
    "win_flow_count",
    "win_flow_rate_per_sec",
    "win_unique_dst_ip_count",
    "win_unique_dst_port_count",
    "win_unique_dst_tuple_count",
    "win_s0_count",
    "win_rej_rst_count",
    "win_sf_count",
    "win_failed_conn_count",
    "win_tcp_count",
    "win_udp_count",
    "win_icmp_count",
    "win_other_proto_count",
    "win_mean_duration_sec",
    "win_orig_ip_bytes_sum",
    "win_resp_ip_bytes_sum",
    "win_orig_payload_bytes_sum",
    "win_resp_payload_bytes_sum",
    "win_orig_pkts_sum",
    "win_resp_pkts_sum",
    "win_dns_query_count",
    "win_dns_nxdomain_count",
    "win_dns_unanswered_count",
    "win_tls_handshake_count",
    "win_quic_flow_count",
)

HISTORICAL_WINDOW_BOOL_COLS: tuple[str, ...] = (
    "win_is_partial",
    "win_dns_empty",
    "win_tls_empty",
)

HISTORICAL_WINDOW_BOUNDED_COLS: tuple[str, ...] = tuple(
    c
    for c in HISTORICAL_WINDOW_COLUMNS
    if c not in HISTORICAL_WINDOW_SKEWED_COLS and c not in HISTORICAL_WINDOW_BOOL_COLS
)


def _shannon_entropy_cached(query: str, cache: dict[str, float]) -> float:
    val = cache.get(query)
    if val is not None:
        return val
    if not query:
        cache[query] = 0.0
        return 0.0
    length = len(query)
    counts = Counter(query)
    ent = -sum((c / length) * np.log2(c / length) for c in counts.values())
    cache[query] = float(ent)
    return float(ent)


def compute_historical_windows_for_scenario(
    zeek_dir: Path,
    scenario_id: str,
    labeled_path: Path,
    *,
    window_seconds: float = 60.0,
    ts_tolerance_sec: float = 0.05,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Extract flows, metadata/labels, and non-causal 60s capture-time host windows for one scenario."""
    from zeek import ZeekCollectorConfig, ZeekLogCollector

    collector = ZeekLogCollector(
        ZeekCollectorConfig(log_dir=zeek_dir, checkpoint_path=None, capture_ingest_time=False)
    )
    batch = collector.poll()

    flows, _, conn_records = convert_zeek_dir_to_records(
        zeek_dir, capture_session_id=scenario_id, capture_ingest_time=False
    )
    labeled_rows = parse_iot23_labeled_conn(labeled_path)
    matched, _ = _match_flow_labels(flows, conn_records, labeled_rows, ts_tolerance_sec=ts_tolerance_sec)

    matched_uid_set = {f.event_metadata.flow_uid: (f, lbl, det) for f, lbl, det in matched}
    matched_conn = [c for c in conn_records if c.uid in matched_uid_set]

    # Sort all capture-time events strictly by (ts_epoch, kind_order, ingest_seq)
    # Process sub-logs at exact timestamp before conn at the same timestamp.
    events: list[tuple[float, int, int, Any]] = []
    min_ts: float | None = None
    for rec in batch.records:
        ts_ep = rec.ts_utc.timestamp()
        if min_ts is None or ts_ep < min_ts:
            min_ts = ts_ep
        if isinstance(rec, ParsedConnRecord):
            if rec.uid in matched_uid_set:
                events.append((ts_ep, 1, rec.ingest_seq, rec))
        elif isinstance(rec, (ParsedDnsRecord, ParsedSslRecord, ParsedQuicRecord)):
            if getattr(rec, "src_ip", None):
                events.append((ts_ep, 0, rec.ingest_seq, rec))

    events.sort(key=lambda x: (x[0], x[1], x[2]))
    session_start = min_ts or 0.0

    # O(N) sliding deques per src_ip over [ts - 60, ts]
    conn_q: dict[str, deque[tuple[float, ParsedConnRecord]]] = defaultdict(deque)
    dns_q: dict[str, deque[tuple[float, ParsedDnsRecord]]] = defaultdict(deque)
    ssl_q: dict[str, deque[tuple[float, ParsedSslRecord]]] = defaultdict(deque)
    quic_q: dict[str, deque[tuple[float, ParsedQuicRecord]]] = defaultdict(deque)
    entropy_cache: dict[str, float] = {}

    win_by_uid: dict[str, dict[str, Any]] = {}

    for ts_ep, _, _, rec in events:
        src_ip = getattr(rec, "src_ip", None)
        if not src_ip:
            continue
        cutoff = ts_ep - window_seconds

        if isinstance(rec, ParsedDnsRecord):
            dns_q[src_ip].append((ts_ep, rec))
        elif isinstance(rec, ParsedSslRecord):
            ssl_q[src_ip].append((ts_ep, rec))
        elif isinstance(rec, ParsedQuicRecord):
            quic_q[src_ip].append((ts_ep, rec))
        elif isinstance(rec, ParsedConnRecord):
            cq = conn_q[src_ip]
            dq = dns_q[src_ip]
            sq = ssl_q[src_ip]
            qq = quic_q[src_ip]
            cq.append((ts_ep, rec))

            while cq and cq[0][0] < cutoff:
                cq.popleft()
            while dq and dq[0][0] < cutoff:
                dq.popleft()
            while sq and sq[0][0] < cutoff:
                sq.popleft()
            while qq and qq[0][0] < cutoff:
                qq.popleft()

            conn_rows = [r for _, r in cq]
            dns_rows = [r for _, r in dq]
            ssl_rows = [r for _, r in sq]
            quic_rows = [r for _, r in qq]

            observed_span = min(window_seconds, max(0.0, ts_ep - session_start))
            flow_count = len(conn_rows)
            s0_count = sum(1 for r in conn_rows if (r.conn_state or "").strip() == "S0")
            rej_rst_count = sum(1 for r in conn_rows if (r.conn_state or "").strip() in _REJ_RST_STATES)
            sf_count = sum(1 for r in conn_rows if (r.conn_state or "").strip() == "SF")
            failed_count = s0_count + rej_rst_count
            tcp_count = sum(1 for r in conn_rows if (r.proto or "").strip().lower() == "tcp")
            udp_count = sum(1 for r in conn_rows if (r.proto or "").strip().lower() == "udp")
            icmp_count = sum(1 for r in conn_rows if (r.proto or "").strip().lower() == "icmp")
            other_count = flow_count - tcp_count - udp_count - icmp_count
            unknown_svc = sum(1 for r in conn_rows if not (r.service and r.service.strip()))
            payload_miss = sum(1 for r in conn_rows if r.orig_bytes is None or r.resp_bytes is None)
            durations = [r.duration for r in conn_rows if r.duration is not None]

            dns_count = len(dns_rows)
            dns_empty = dns_count == 0
            if not dns_empty:
                dns_nx = sum(1 for r in dns_rows if r.rcode_name == "NXDOMAIN")
                dns_unans = sum(1 for r in dns_rows if r.rcode_name is None)
                queries = [r.query for r in dns_rows if r.query is not None]
                dns_nx_rate: float | None = dns_nx / dns_count
                dns_unans_rate: float | None = dns_unans / dns_count
                dns_ent: float | None = (
                    sum(_shannon_entropy_cached(q, entropy_cache) for q in queries) / len(queries)
                    if queries
                    else None
                )
            else:
                dns_nx = None
                dns_unans = None
                dns_nx_rate = None
                dns_unans_rate = None
                dns_ent = None

            tls_count = len(ssl_rows)
            tls_empty = tls_count == 0
            if not tls_empty:
                res_vals = [r.resumed for r in ssl_rows if r.resumed is not None]
                est_vals = [r.established for r in ssl_rows if r.established is not None]
                tls_res_rate = (sum(1 for v in res_vals if v) / len(res_vals)) if res_vals else None
                tls_unest_rate = (sum(1 for v in est_vals if not v) / len(est_vals)) if est_vals else None
            else:
                tls_res_rate = None
                tls_unest_rate = None

            win_by_uid[rec.uid] = {
                "win_observed_span_sec": observed_span,
                "win_is_partial": observed_span < window_seconds,
                "win_flow_count": flow_count,
                "win_flow_rate_per_sec": flow_count / max(observed_span, 1.0),
                "win_unique_dst_ip_count": len({r.dst_ip for r in conn_rows}),
                "win_unique_dst_port_count": len({r.resp_port for r in conn_rows if r.resp_port is not None}),
                "win_unique_dst_tuple_count": len({(r.dst_ip, r.resp_port) for r in conn_rows if r.resp_port is not None}),
                "win_s0_count": s0_count,
                "win_s0_rate": s0_count / flow_count,
                "win_rej_rst_count": rej_rst_count,
                "win_rej_rst_rate": rej_rst_count / flow_count,
                "win_sf_count": sf_count,
                "win_sf_rate": sf_count / flow_count,
                "win_failed_conn_count": failed_count,
                "win_failed_conn_rate": failed_count / flow_count,
                "win_tcp_count": tcp_count,
                "win_tcp_ratio": tcp_count / flow_count,
                "win_udp_count": udp_count,
                "win_udp_ratio": udp_count / flow_count,
                "win_icmp_count": icmp_count,
                "win_icmp_ratio": icmp_count / flow_count,
                "win_other_proto_count": other_count,
                "win_other_proto_ratio": other_count / flow_count,
                "win_unknown_service_ratio": unknown_svc / flow_count,
                "win_payload_missing_ratio": payload_miss / flow_count,
                "win_mean_duration_sec": (sum(durations) / len(durations)) if durations else None,
                "win_duration_missing_ratio": (flow_count - len(durations)) / flow_count,
                "win_orig_ip_bytes_sum": _nullable_int_sum([r.orig_ip_bytes for r in conn_rows]),
                "win_resp_ip_bytes_sum": _nullable_int_sum([r.resp_ip_bytes for r in conn_rows]),
                "win_orig_payload_bytes_sum": _nullable_int_sum([r.orig_bytes for r in conn_rows]),
                "win_resp_payload_bytes_sum": _nullable_int_sum([r.resp_bytes for r in conn_rows]),
                "win_orig_pkts_sum": _nullable_int_sum([r.orig_pkts for r in conn_rows]),
                "win_resp_pkts_sum": _nullable_int_sum([r.resp_pkts for r in conn_rows]),
                "win_dns_query_count": dns_count,
                "win_dns_empty": dns_empty,
                "win_dns_nxdomain_count": dns_nx,
                "win_dns_nxdomain_rate": dns_nx_rate,
                "win_dns_unanswered_count": dns_unans,
                "win_dns_unanswered_rate": dns_unans_rate,
                "win_dns_mean_query_entropy": dns_ent,
                "win_tls_handshake_count": tls_count,
                "win_tls_empty": tls_empty,
                "win_tls_resumption_rate": tls_res_rate,
                "win_tls_unestablished_rate": tls_unest_rate,
                "win_quic_flow_count": len(quic_rows),
            }

    matched_flows = [m[0] for m in matched]
    flow_df = flows_to_feature_dataframe(matched_flows)
    win_rows = [win_by_uid[f.event_metadata.flow_uid] for f in matched_flows]
    win_df = pd.DataFrame(win_rows, columns=list(HISTORICAL_WINDOW_COLUMNS))
    meta_df = pd.DataFrame(
        {
            "scenario_id": [scenario_id] * len(matched),
            "flow_uid": [f.event_metadata.flow_uid for f in matched_flows],
            "binary_label": [m[1] for m in matched],
            "detailed_label": [m[2] for m in matched],
            "window_time_basis": ["historical_capture_ts_non_causal"] * len(matched),
        }
    )
    return meta_df, flow_df, win_df


def build_iot23_with_historical_windows(
    raw_root: Path,
    *,
    scenarios: tuple[IoT23ScenarioSpec, ...] = IOT23_SCENARIOS,
) -> pd.DataFrame:
    """Build combined DataFrame containing flow features, historical non-causal windows, and metadata."""
    chunks: list[pd.DataFrame] = []
    for spec in scenarios:
        safe = spec.scenario_id.replace("/", "__")
        scen_dir = raw_root / safe
        meta_df, flow_df, win_df = compute_historical_windows_for_scenario(
            scen_dir / "zeek_json",
            spec.scenario_id,
            scen_dir / "conn.log.labeled",
        )
        meta_df["split"] = spec.split
        meta_df["device_or_family"] = spec.device_or_family
        chunks.append(pd.concat([meta_df, flow_df, win_df], axis=1))
    return pd.concat(chunks, ignore_index=True)
