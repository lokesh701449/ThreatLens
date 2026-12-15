"""Streaming O(1) sliding-window behavioural extractor for RF_4.

Computes RF_4 flow-level and 60-second historical capture-time host-window features
with exact parity to zeek_v1 normalization and zeek_v1_host_window boundaries,
strictly isolated per capture_session_id and never modifying live causal windows.
"""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
import gc
import json
import math
from pathlib import Path
import sys
from typing import Any

import numpy as np
import pandas as pd

from experiments.zeek_rf4.schema import (
    RF4_FEATURE_COLUMNS,
    RF4_HISTORICAL_TIME_BASIS,
    RF4_METADATA_COLUMNS,
)
from zeek.normalizer import ZeekNormalizer, _port_bucket, _rec_sort_key, _dns_sort_key, _shannon_entropy
from zeek.parser import parse_zeek_lines
from zeek.schemas import ParsedDnsRecord, ParsedQuicRecord, ParsedSslRecord, ParsedX509Record
from zeek.windowing import _REJ_RST_STATES


class _RunningCountTracker:
    """Exact O(1) frequency + max-count tracker for sliding windows."""

    __slots__ = ("counts", "freq_counts", "max_count")

    def __init__(self) -> None:
        self.counts: dict[Any, int] = {}
        self.freq_counts: dict[int, int] = {}
        self.max_count: int = 0

    def add(self, key: Any) -> None:
        old = self.counts.get(key, 0)
        if old > 0:
            fc = self.freq_counts[old] - 1
            if fc == 0:
                del self.freq_counts[old]
            else:
                self.freq_counts[old] = fc
        new = old + 1
        self.counts[key] = new
        self.freq_counts[new] = self.freq_counts.get(new, 0) + 1
        if new > self.max_count:
            self.max_count = new

    def remove(self, key: Any) -> None:
        old = self.counts.get(key, 0)
        if old == 0:
            return
        fc = self.freq_counts[old] - 1
        if fc == 0:
            del self.freq_counts[old]
        else:
            self.freq_counts[old] = fc
        new = old - 1
        if new == 0:
            del self.counts[key]
        else:
            self.counts[key] = new
            self.freq_counts[new] = self.freq_counts.get(new, 0) + 1
        if old == self.max_count and old not in self.freq_counts:
            self.max_count = new


@dataclass(slots=True)
class _LightConn:
    """Compact Zeek conn.log record preserving None missingness accurately."""

    uid: str
    ts: float
    seq: int
    src_ip: str
    orig_port: int | None
    dst_ip: str
    resp_port: int | None
    proto_norm: str
    ip_proto: int
    service_clean: str | None
    conn_state_clean: str
    history_raw: str | None
    duration: float | None
    orig_bytes: int | None
    resp_bytes: int | None
    orig_ip_bytes: int | None
    resp_ip_bytes: int | None
    orig_pkts: int | None
    resp_pkts: int | None
    raw_proto_lower: str

    @property
    def is_s0(self) -> bool:
        return self.conn_state_clean == "S0"

    @property
    def is_rej_rst(self) -> bool:
        return self.conn_state_clean in _REJ_RST_STATES

    @property
    def is_sf(self) -> bool:
        return self.conn_state_clean == "SF"

    @property
    def is_failed(self) -> bool:
        return self.is_s0 or self.is_rej_rst


def _opt_str_clean(raw: Any) -> str | None:
    if raw is None:
        return None
    s = str(raw).strip()
    return s if s else None


def _opt_int_strict(raw: Any, key: str) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"Expected int for {key}, got {type(raw).__name__}")
    if isinstance(raw, float) and (not math.isfinite(raw) or not raw.is_integer()):
        raise ValueError(f"Expected finite integer for {key}, got {raw!r}")
    return int(raw)


def _opt_float_strict(raw: Any, key: str) -> float | None:
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"Expected float for {key}, got {type(raw).__name__}")
    out = float(raw)
    if not math.isfinite(out):
        raise ValueError(f"Non-finite float for {key}: {raw!r}")
    return out


def _normalize_proto(raw_proto: Any) -> tuple[str, str]:
    raw_lower = str(raw_proto).strip().lower() if raw_proto is not None else ""
    if raw_lower in {"tcp", "udp", "icmp"}:
        return raw_lower, raw_lower
    return "other", raw_lower


def _parse_light_conn(line: str, seq: int) -> _LightConn:
    d = json.loads(line)
    ts_raw = d.get("ts")
    if isinstance(ts_raw, bool) or not isinstance(ts_raw, (int, float)) or not math.isfinite(float(ts_raw)):
        raise ValueError(f"Invalid conn ts: {ts_raw!r}")
    uid = _opt_str_clean(d.get("uid"))
    src_ip = _opt_str_clean(d.get("id.orig_h"))
    dst_ip = _opt_str_clean(d.get("id.resp_h"))
    if not uid or not src_ip or not dst_ip:
        raise ValueError(f"Missing uid or endpoints in conn line seq={seq}")

    proto_norm, raw_proto_lower = _normalize_proto(d.get("proto"))
    ip_proto_raw = _opt_int_strict(d.get("ip_proto"), "ip_proto")
    service_clean = _opt_str_clean(d.get("service"))
    conn_state_clean = _opt_str_clean(d.get("conn_state")) or "unknown"
    history_raw = d.get("history")
    if history_raw is not None:
        history_raw = str(history_raw)
        if not history_raw.strip():
            history_raw = None

    return _LightConn(
        uid=uid,
        ts=float(ts_raw),
        seq=seq,
        src_ip=src_ip,
        orig_port=_opt_int_strict(d.get("id.orig_p"), "id.orig_p"),
        dst_ip=dst_ip,
        resp_port=_opt_int_strict(d.get("id.resp_p"), "id.resp_p"),
        proto_norm=proto_norm,
        ip_proto=ip_proto_raw if ip_proto_raw is not None else -1,
        service_clean=service_clean,
        conn_state_clean=conn_state_clean,
        history_raw=history_raw,
        duration=_opt_float_strict(d.get("duration"), "duration"),
        orig_bytes=_opt_int_strict(d.get("orig_bytes"), "orig_bytes"),
        resp_bytes=_opt_int_strict(d.get("resp_bytes"), "resp_bytes"),
        orig_ip_bytes=_opt_int_strict(d.get("orig_ip_bytes"), "orig_ip_bytes"),
        resp_ip_bytes=_opt_int_strict(d.get("resp_ip_bytes"), "resp_ip_bytes"),
        orig_pkts=_opt_int_strict(d.get("orig_pkts"), "orig_pkts"),
        resp_pkts=_opt_int_strict(d.get("resp_pkts"), "resp_pkts"),
        raw_proto_lower=raw_proto_lower,
    )


class _HostState:
    """Per-(capture_session_id, src_ip) O(1) sliding 60s window state."""

    __slots__ = (
        "conn_q",
        "dns_q",
        "ssl_q",
        "quic_q",
        "dst_ips",
        "dst_ports",
        "dst_tuples",
        "protos",
        "states",
        "proto_failed",
        "s0_count",
        "rej_rst_count",
        "sf_count",
        "unknown_svc_count",
        "payload_miss_count",
        "duration_miss_count",
        "dns_nxdomain_count",
        "dns_unanswered_count",
        "dns_entropy_sum",
        "dns_entropy_count",
        "tls_resumed_true",
        "tls_resumed_present",
        "tls_unest_true",
        "tls_est_present",
    )

    def __init__(self) -> None:
        self.conn_q: deque[_LightConn] = deque()
        self.dns_q: deque[tuple[float, bool, bool, float | None]] = deque()
        self.ssl_q: deque[tuple[float, bool | None, bool | None]] = deque()
        self.quic_q: deque[float] = deque()
        self.dst_ips = _RunningCountTracker()
        self.dst_ports = _RunningCountTracker()
        self.dst_tuples = _RunningCountTracker()
        self.protos: dict[str, int] = {}
        self.states: dict[str, int] = {}
        self.proto_failed: dict[str, int] = {}
        self.s0_count = 0
        self.rej_rst_count = 0
        self.sf_count = 0
        self.unknown_svc_count = 0
        self.payload_miss_count = 0
        self.duration_miss_count = 0
        self.dns_nxdomain_count = 0
        self.dns_unanswered_count = 0
        self.dns_entropy_sum = 0.0
        self.dns_entropy_count = 0
        self.tls_resumed_true = 0
        self.tls_resumed_present = 0
        self.tls_unest_true = 0
        self.tls_est_present = 0

    def add_conn(self, c: _LightConn) -> None:
        self.conn_q.append(c)
        self.dst_ips.add(c.dst_ip)
        if c.resp_port is not None:
            self.dst_ports.add(c.resp_port)
            self.dst_tuples.add((c.dst_ip, c.resp_port))
        self.protos[c.proto_norm] = self.protos.get(c.proto_norm, 0) + 1
        self.states[c.conn_state_clean] = self.states.get(c.conn_state_clean, 0) + 1
        if c.is_s0:
            self.s0_count += 1
        if c.is_rej_rst:
            self.rej_rst_count += 1
        if c.is_sf:
            self.sf_count += 1
        if c.is_failed:
            self.proto_failed[c.proto_norm] = self.proto_failed.get(c.proto_norm, 0) + 1
        if c.service_clean is None:
            self.unknown_svc_count += 1
        if c.orig_bytes is None or c.resp_bytes is None:
            self.payload_miss_count += 1
        if c.duration is None:
            self.duration_miss_count += 1

    def evict_conn_before(self, cutoff: float) -> None:
        while self.conn_q and self.conn_q[0].ts < cutoff:
            old = self.conn_q.popleft()
            self.dst_ips.remove(old.dst_ip)
            if old.resp_port is not None:
                self.dst_ports.remove(old.resp_port)
                self.dst_tuples.remove((old.dst_ip, old.resp_port))
            pc = self.protos[old.proto_norm] - 1
            if pc == 0:
                del self.protos[old.proto_norm]
            else:
                self.protos[old.proto_norm] = pc
            sc = self.states[old.conn_state_clean] - 1
            if sc == 0:
                del self.states[old.conn_state_clean]
            else:
                self.states[old.conn_state_clean] = sc
            if old.is_s0:
                self.s0_count -= 1
            if old.is_rej_rst:
                self.rej_rst_count -= 1
            if old.is_sf:
                self.sf_count -= 1
            if old.is_failed:
                pfc = self.proto_failed[old.proto_norm] - 1
                if pfc == 0:
                    del self.proto_failed[old.proto_norm]
                else:
                    self.proto_failed[old.proto_norm] = pfc
            if old.service_clean is None:
                self.unknown_svc_count -= 1
            if old.orig_bytes is None or old.resp_bytes is None:
                self.payload_miss_count -= 1
            if old.duration is None:
                self.duration_miss_count -= 1

    def add_dns(self, ts: float, is_nx: bool, is_unans: bool, ent: float | None) -> None:
        self.dns_q.append((ts, is_nx, is_unans, ent))
        if is_nx:
            self.dns_nxdomain_count += 1
        if is_unans:
            self.dns_unanswered_count += 1
        if ent is not None:
            self.dns_entropy_sum += ent
            self.dns_entropy_count += 1

    def evict_dns_before(self, cutoff: float) -> None:
        while self.dns_q and self.dns_q[0][0] < cutoff:
            _, is_nx, is_unans, ent = self.dns_q.popleft()
            if is_nx:
                self.dns_nxdomain_count -= 1
            if is_unans:
                self.dns_unanswered_count -= 1
            if ent is not None:
                self.dns_entropy_sum -= ent
                self.dns_entropy_count -= 1

    def add_ssl(self, ts: float, resumed: bool | None, established: bool | None) -> None:
        self.ssl_q.append((ts, resumed, established))
        if resumed is not None:
            self.tls_resumed_present += 1
            if resumed:
                self.tls_resumed_true += 1
        if established is not None:
            self.tls_est_present += 1
            if not established:
                self.tls_unest_true += 1

    def evict_ssl_before(self, cutoff: float) -> None:
        while self.ssl_q and self.ssl_q[0][0] < cutoff:
            _, resumed, established = self.ssl_q.popleft()
            if resumed is not None:
                self.tls_resumed_present -= 1
                if resumed:
                    self.tls_resumed_true -= 1
            if established is not None:
                self.tls_est_present -= 1
                if not established:
                    self.tls_unest_true -= 1

    def add_quic(self, ts: float) -> None:
        self.quic_q.append(ts)

    def evict_quic_before(self, cutoff: float) -> None:
        while self.quic_q and self.quic_q[0] < cutoff:
            self.quic_q.popleft()


class HistoricalWindowEngine:
    """Session-isolated O(1) non-causal capture-time 60s window engine for offline RF_4 extraction."""

    def __init__(self, *, window_seconds: float = 60.0) -> None:
        self.window_seconds = window_seconds
        self._hosts: dict[tuple[str, str], _HostState] = {}
        self._session_starts: dict[str, float] = {}

    def register_session_start(self, capture_session_id: str, min_ts: float) -> None:
        prev = self._session_starts.get(capture_session_id)
        if prev is None or min_ts < prev:
            self._session_starts[capture_session_id] = min_ts

    def ingest_dns(self, capture_session_id: str, rec: ParsedDnsRecord, entropy_cache: dict[str, float]) -> None:
        if not rec.src_ip:
            return
        st = self._hosts.setdefault((capture_session_id, rec.src_ip), _HostState())
        ent: float | None = None
        if rec.query is not None:
            ent = entropy_cache.get(rec.query)
            if ent is None:
                ent = _shannon_entropy(rec.query)
                entropy_cache[rec.query] = ent
        st.add_dns(
            rec.ts_utc.timestamp(),
            rec.rcode_name == "NXDOMAIN",
            rec.rcode_name is None,
            ent,
        )

    def ingest_ssl(self, capture_session_id: str, rec: ParsedSslRecord) -> None:
        if not rec.src_ip:
            return
        st = self._hosts.setdefault((capture_session_id, rec.src_ip), _HostState())
        st.add_ssl(rec.ts_utc.timestamp(), rec.resumed, rec.established)

    def ingest_quic(self, capture_session_id: str, rec: ParsedQuicRecord) -> None:
        if not rec.src_ip:
            return
        st = self._hosts.setdefault((capture_session_id, rec.src_ip), _HostState())
        st.add_quic(rec.ts_utc.timestamp())

    def evaluate_conn(self, capture_session_id: str, c: _LightConn) -> dict[str, Any]:
        """Insert conn into session-scoped (session, src_ip) window and return RF_4 window dict."""
        session_start = self._session_starts.setdefault(capture_session_id, c.ts)
        st = self._hosts.setdefault((capture_session_id, c.src_ip), _HostState())

        cutoff = c.ts - self.window_seconds
        st.add_conn(c)
        st.evict_conn_before(cutoff)
        st.evict_dns_before(cutoff)
        st.evict_ssl_before(cutoff)
        st.evict_quic_before(cutoff)

        observed_span = min(self.window_seconds, max(0.0, c.ts - session_start))
        flow_count = len(st.conn_q)
        failed_count = st.s0_count + st.rej_rst_count
        tcp_count = st.protos.get("tcp", 0)
        udp_count = st.protos.get("udp", 0)
        icmp_count = st.protos.get("icmp", 0)
        other_count = flow_count - tcp_count - udp_count - icmp_count

        uniq_dst_ips = len(st.dst_ips.counts)
        uniq_dst_ports = len(st.dst_ports.counts)
        uniq_dst_tuples = len(st.dst_tuples.counts)

        dns_count = len(st.dns_q)
        dns_empty = dns_count == 0
        tls_count = len(st.ssl_q)
        tls_empty = tls_count == 0

        # Deterministic dominant protocol in window (at most 4 keys)
        dom_proto = max(st.protos.items(), key=lambda kv: (kv[1], kv[0]))[0]
        same_proto_total = st.protos[c.proto_norm]
        same_proto_fail = st.proto_failed.get(c.proto_norm, 0)

        return {
            "win_observed_span_sec": observed_span,
            "win_is_partial": observed_span < self.window_seconds,
            "win_flow_count": flow_count,
            "win_flow_rate_per_sec": flow_count / max(observed_span, 1.0),
            "win_unique_dst_ip_count": uniq_dst_ips,
            "win_unique_dst_port_count": uniq_dst_ports,
            "win_unique_dst_tuple_count": uniq_dst_tuples,
            "win_s0_count": st.s0_count,
            "win_s0_rate": st.s0_count / flow_count,
            "win_rej_rst_count": st.rej_rst_count,
            "win_rej_rst_rate": st.rej_rst_count / flow_count,
            "win_sf_count": st.sf_count,
            "win_sf_rate": st.sf_count / flow_count,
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
            "win_unknown_service_ratio": st.unknown_svc_count / flow_count,
            "win_payload_missing_ratio": st.payload_miss_count / flow_count,
            "win_duration_missing_ratio": st.duration_miss_count / flow_count,
            "win_dns_query_count": dns_count,
            "win_dns_empty": dns_empty,
            "win_dns_nxdomain_count": st.dns_nxdomain_count if not dns_empty else None,
            "win_dns_nxdomain_rate": (st.dns_nxdomain_count / dns_count) if not dns_empty else None,
            "win_dns_unanswered_count": st.dns_unanswered_count if not dns_empty else None,
            "win_dns_unanswered_rate": (st.dns_unanswered_count / dns_count) if not dns_empty else None,
            "win_dns_mean_query_entropy": (
                (st.dns_entropy_sum / st.dns_entropy_count)
                if (not dns_empty and st.dns_entropy_count > 0)
                else None
            ),
            "win_tls_handshake_count": tls_count,
            "win_tls_empty": tls_empty,
            "win_tls_resumption_rate": (
                (st.tls_resumed_true / st.tls_resumed_present)
                if (not tls_empty and st.tls_resumed_present > 0)
                else None
            ),
            "win_tls_unestablished_rate": (
                (st.tls_unest_true / st.tls_est_present)
                if (not tls_empty and st.tls_est_present > 0)
                else None
            ),
            "win_quic_flow_count": len(st.quic_q),
            # RF_4 behavioural window features (scale-invariant + mixed-host guard)
            "win_dst_ip_fanout_ratio": uniq_dst_ips / flow_count,
            "win_dst_tuple_fanout_ratio": uniq_dst_tuples / flow_count,
            "win_ip_to_port_ratio": uniq_dst_ips / max(uniq_dst_ports, 1),
            "win_max_same_dst_ip_share": st.dst_ips.max_count / flow_count,
            "win_max_same_dst_tuple_share": (
                (st.dst_tuples.max_count / flow_count) if uniq_dst_tuples > 0 else None
            ),
            "win_dns_per_flow_ratio": dns_count / flow_count,
            "flow_matches_win_dominant_proto": c.proto_norm == dom_proto,
            "win_same_proto_failed_rate": same_proto_fail / same_proto_total,
            "win_same_state_count": st.states[c.conn_state_clean],
        }


def compute_rf4_flow_features(
    c: _LightConn,
    *,
    dns_rows: list[ParsedDnsRecord],
    ssl_rec: ParsedSslRecord | None,
    quic_rec: ParsedQuicRecord | None,
    x509_rec: ParsedX509Record | None,
) -> dict[str, Any]:
    """Compute RF_4 flow-level features (58 retained zeek_v1 + 8 behavioural), preserving None."""
    if c.history_raw is not None:
        hist_lower = c.history_raw.lower()
        has_history = True
        history_len: int | None = len(c.history_raw)
        hist_has_syn: bool | None = "s" in hist_lower
        hist_has_rst: bool | None = "r" in hist_lower
        hist_has_data: bool | None = "d" in hist_lower
        hist_has_fin: bool | None = "f" in hist_lower
        hist_has_ack: bool | None = ("h" in hist_lower) or ("a" in hist_lower)
        hist_bidi_data: bool | None = ("d" in c.history_raw) and ("D" in c.history_raw)
    else:
        has_history = False
        history_len = None
        hist_has_syn = None
        hist_has_rst = None
        hist_has_data = None
        hist_has_fin = None
        hist_has_ack = None
        hist_bidi_data = None

    orig_bytes_per_pkt = (
        (c.orig_ip_bytes / c.orig_pkts)
        if (c.orig_ip_bytes is not None and c.orig_pkts is not None and c.orig_pkts > 0)
        else None
    )
    resp_bytes_per_pkt = (
        (c.resp_ip_bytes / c.resp_pkts)
        if (c.resp_ip_bytes is not None and c.resp_pkts is not None and c.resp_pkts > 0)
        else None
    )
    resp_to_orig_pkt_ratio = (
        (c.resp_pkts / c.orig_pkts)
        if (c.resp_pkts is not None and c.orig_pkts is not None and c.orig_pkts > 0)
        else None
    )
    resp_to_orig_ip_byte_ratio = (
        (c.resp_ip_bytes / c.orig_ip_bytes)
        if (c.resp_ip_bytes is not None and c.orig_ip_bytes is not None and c.orig_ip_bytes > 0)
        else None
    )
    orig_payload_share = (
        (c.orig_bytes / c.orig_ip_bytes)
        if (c.orig_bytes is not None and c.orig_ip_bytes is not None and c.orig_ip_bytes > 0)
        else None
    )
    resp_payload_share = (
        (c.resp_bytes / c.resp_ip_bytes)
        if (c.resp_bytes is not None and c.resp_ip_bytes is not None and c.resp_ip_bytes > 0)
        else None
    )
    byte_asymmetry = (
        ((c.orig_ip_bytes - c.resp_ip_bytes) / (c.orig_ip_bytes + c.resp_ip_bytes))
        if (
            c.orig_ip_bytes is not None
            and c.resp_ip_bytes is not None
            and (c.orig_ip_bytes + c.resp_ip_bytes) > 0
        )
        else None
    )
    orig_pkt_rate = (
        (c.orig_pkts / max(c.duration, 1e-4))
        if (c.orig_pkts is not None and c.duration is not None and c.duration >= 0.0)
        else None
    )

    dns_feats = ZeekNormalizer._aggregate_dns(sorted(dns_rows, key=_dns_sort_key))

    x509_enriched = x509_rec is not None
    x509_valid_days: float | None = None
    x509_san_count: int | None = None
    x509_key_length: int | None = None
    x509_key_type = "none"
    x509_is_expired: bool | None = None
    if x509_rec is not None and ssl_rec is not None:
        if x509_rec.not_valid_before is not None and x509_rec.not_valid_after is not None:
            x509_valid_days = (x509_rec.not_valid_after - x509_rec.not_valid_before) / 86400.0
            ssl_ep = ssl_rec.ts_utc.timestamp()
            x509_is_expired = ssl_ep < x509_rec.not_valid_before or ssl_ep > x509_rec.not_valid_after
        x509_san_count = len(x509_rec.san_dns) if x509_rec.san_dns is not None else None
        x509_key_length = x509_rec.key_length
        x509_key_type = (
            x509_rec.key_type.strip() if x509_rec.key_type and x509_rec.key_type.strip() else "unknown"
        )

    tls_cert_visible = bool(ssl_rec is not None and ssl_rec.cert_chain_fps)
    feats: dict[str, Any] = {
        "proto": c.proto_norm,
        "ip_proto": c.ip_proto,
        "service": c.service_clean if c.service_clean is not None else "unknown",
        "service_identified": c.service_clean is not None,
        "conn_state": c.conn_state_clean,
        "has_history": has_history,
        "history_len": history_len,
        "hist_has_syn": hist_has_syn,
        "hist_has_rst": hist_has_rst,
        "hist_has_data": hist_has_data,
        "hist_has_fin": hist_has_fin,
        "hist_has_ack": hist_has_ack,
        "hist_bidi_data": hist_bidi_data,
        "duration_sec": c.duration,
        "duration_missing": c.duration is None,
        "orig_payload_bytes": c.orig_bytes,
        "resp_payload_bytes": c.resp_bytes,
        "conn_payload_telemetry_missing": (c.orig_bytes is None or c.resp_bytes is None),
        "orig_ip_bytes": c.orig_ip_bytes,
        "resp_ip_bytes": c.resp_ip_bytes,
        "orig_pkts": c.orig_pkts,
        "resp_pkts": c.resp_pkts,
        "orig_bytes_per_pkt": orig_bytes_per_pkt,
        "resp_bytes_per_pkt": resp_bytes_per_pkt,
        "resp_to_orig_pkt_ratio": resp_to_orig_pkt_ratio,
        "resp_to_orig_ip_byte_ratio": resp_to_orig_ip_byte_ratio,
        "orig_payload_share": orig_payload_share,
        "resp_payload_share": resp_payload_share,
        "byte_asymmetry": byte_asymmetry,
        "orig_pkt_rate": orig_pkt_rate,
        **dns_feats,
        "has_ssl_enrichment": ssl_rec is not None,
        "tls_version": (
            "none"
            if ssl_rec is None
            else (ssl_rec.version.strip() if ssl_rec.version and ssl_rec.version.strip() else "unknown")
        ),
        "tls_established": ssl_rec.established if ssl_rec is not None else None,
        "tls_resumed": ssl_rec.resumed if ssl_rec is not None else None,
        "tls_has_sni": (bool(ssl_rec.server_name) if ssl_rec is not None else None),
        "tls_cert_visible": tls_cert_visible,
        "tls_sni_matches_cert": ssl_rec.sni_matches_cert if ssl_rec is not None else None,
        "tls_sni_check_missing": (ssl_rec is not None and ssl_rec.sni_matches_cert is None),
        "has_quic_enrichment": quic_rec is not None,
        "quic_version": (
            "none"
            if quic_rec is None
            else (quic_rec.version.strip() if quic_rec.version and quic_rec.version.strip() else "unknown")
        ),
        "quic_alpn": (
            "none"
            if quic_rec is None
            else (
                quic_rec.client_protocol.strip()
                if quic_rec.client_protocol and quic_rec.client_protocol.strip()
                else "unknown"
            )
        ),
        "x509_enriched": x509_enriched,
        "x509_valid_days": x509_valid_days,
        "x509_san_count": x509_san_count,
        "x509_key_length": x509_key_length,
        "x509_key_type": x509_key_type,
        "x509_is_expired": x509_is_expired,
    }
    return feats


def _load_compact_labeled_index(
    labeled_path: Path,
) -> tuple[
    dict[tuple[str, int, str, int, str], tuple[list[float], list[int], list[int], list[str], list[int]]],
    int,
]:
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
            if raw_lbl == "benign":
                binary = 0
            elif raw_lbl == "malicious":
                binary = 1
            else:
                raise ValueError(f"Unexpected label {rec['label']!r} in {labeled_path}")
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


def _match_conn_label(
    c: _LightConn,
    buckets: dict[tuple[str, int, str, int, str], tuple[list[float], list[int], list[int], list[str], list[int]]],
    used: bytearray,
    ts_tolerance_sec: float,
) -> tuple[int, str, str] | None:
    """Return (binary_label, detailed_label, match_kind) or None if unmatched/ambiguous."""
    key = (c.src_ip, c.orig_port if c.orig_port is not None else -1, c.dst_ip, c.resp_port if c.resp_port is not None else -1, c.raw_proto_lower)
    bucket = buckets.get(key)
    if bucket is None:
        return None
    ts_list, idx_list, bin_list, dl_list, ptr_box = bucket
    start_ptr = ptr_box[0]
    n_b = len(ts_list)
    while start_ptr < n_b and used[idx_list[start_ptr]]:
        start_ptr += 1
    ptr_box[0] = start_ptr
    if start_ptr >= n_b:
        return None

    lo = bisect_left(ts_list, c.ts - ts_tolerance_sec, start_ptr)
    hi = bisect_right(ts_list, c.ts + ts_tolerance_sec, lo)
    best_pos = -1
    best_dt = float("inf")
    best_orig_idx = 0
    cands_unused: list[tuple[float, int, int]] = []
    for pos in range(lo, hi):
        oi = idx_list[pos]
        if used[oi]:
            continue
        dt = abs(ts_list[pos] - c.ts)
        cands_unused.append((dt, oi, bin_list[pos]))
        if dt < best_dt or (dt == best_dt and oi < best_orig_idx):
            best_dt = dt
            best_orig_idx = oi
            best_pos = pos
    if best_pos < 0:
        return None
    tied_bins = {b for dt_c, _, b in cands_unused if abs(dt_c - best_dt) <= 1e-6}
    if len(tied_bins) > 1:
        return None
    used[best_orig_idx] = 1
    return bin_list[best_pos], dl_list[best_pos], ("exact" if best_dt < 1e-3 else "tol")


def extract_rf4_scenario_dataframe(
    zeek_dir: Path,
    *,
    scenario_id: str,
    split: str,
    device_or_family: str,
    labeled_path: Path,
    window_seconds: float = 60.0,
    ts_tolerance_sec: float = 0.05,
    max_flood_benign_other: int | None = None,
    max_flood_malicious_s0: int | None = None,
    sample_seed: int = 42,
) -> tuple[pd.DataFrame, dict[str, Any]]:
    """Extract RF_4 flow + non-causal historical window features for one scenario.

    Crucially, chronological sliding windows always process ALL matched flows
    before any deterministic flood downsampling occurs.
    """
    conn_log = zeek_dir / "conn.log"
    if not conn_log.exists():
        raise FileNotFoundError(f"Missing {conn_log}")

    dns_by_uid: dict[str, list[ParsedDnsRecord]] = defaultdict(list)
    ssl_by_uid: dict[str, list[ParsedSslRecord]] = defaultdict(list)
    quic_by_uid: dict[str, list[ParsedQuicRecord]] = defaultdict(list)
    x509_by_fp: dict[str, list[ParsedX509Record]] = defaultdict(list)

    sub_events: list[tuple[float, int, int, Any]] = []
    min_ts: float | None = None

    for log_type in ("dns", "ssl", "quic", "x509"):
        p = zeek_dir / f"{log_type}.log"
        if not p.exists() or p.stat().st_size == 0:
            continue
        with p.open("r", encoding="utf-8", errors="replace") as fh:
            recs = parse_zeek_lines(log_type, fh.readlines(), source_file=str(p))
        for rec in recs:
            ts_ep = rec.ts_utc.timestamp()
            if min_ts is None or ts_ep < min_ts:
                min_ts = ts_ep
            if isinstance(rec, ParsedX509Record):
                x509_by_fp[rec.fingerprint].append(rec)
            elif isinstance(rec, ParsedDnsRecord):
                dns_by_uid[rec.uid].append(rec)
                if rec.src_ip:
                    sub_events.append((ts_ep, 0, rec.ingest_seq, rec))
            elif isinstance(rec, ParsedSslRecord):
                ssl_by_uid[rec.uid].append(rec)
                if rec.src_ip:
                    sub_events.append((ts_ep, 0, rec.ingest_seq, rec))
            elif isinstance(rec, ParsedQuicRecord):
                quic_by_uid[rec.uid].append(rec)
                if rec.src_ip:
                    sub_events.append((ts_ep, 0, rec.ingest_seq, rec))

    conn_list: list[_LightConn] = []
    with conn_log.open("r", encoding="utf-8", errors="replace") as fh:
        seq = 0
        for line in fh:
            s = line.strip()
            if not s:
                continue
            c = _parse_light_conn(s, seq)
            seq += 1
            conn_list.append(c)
            if min_ts is None or c.ts < min_ts:
                min_ts = c.ts

    # Chronological match + window computation strictly ordered by (ts, kind, seq)
    buckets, total_labeled = _load_compact_labeled_index(labeled_path)
    used = bytearray(total_labeled)

    # Sort conn chronologically; preserve original seq tiebreak
    conn_list.sort(key=lambda c: (c.ts, c.seq))
    sub_events.sort(key=lambda x: (x[0], x[1], x[2]))

    matched_items: list[tuple[_LightConn, int, str, str]] = []
    unmatched = 0
    matched_exact = 0
    matched_tol = 0
    seen_uids: set[str] = set()
    dup_uids = 0

    for c in conn_list:
        if c.uid in seen_uids:
            dup_uids += 1
            continue
        seen_uids.add(c.uid)
        m = _match_conn_label(c, buckets, used, ts_tolerance_sec)
        if m is None:
            unmatched += 1
            continue
        b_lbl, d_lbl, mk = m
        if mk == "exact":
            matched_exact += 1
        else:
            matched_tol += 1
        if b_lbl == 0 and c.proto_norm == "tcp" and c.conn_state_clean == "S0":
            sk = "benign_s0_tcp"
        elif b_lbl == 0:
            sk = "benign_other"
        elif c.proto_norm == "tcp" and c.conn_state_clean == "S0":
            sk = "malicious_s0_tcp"
        else:
            sk = "malicious_non_syn"
        matched_items.append((c, b_lbl, d_lbl, sk))

    del conn_list, buckets, used
    gc.collect()

    # Deterministic pre-selection mask if flood downsampling is enabled
    slice_indices: dict[str, list[int]] = defaultdict(list)
    for idx, (_, _, _, sk) in enumerate(matched_items):
        slice_indices[sk].append(idx)

    keep_mask = bytearray(len(matched_items))
    rng = np.random.default_rng(sample_seed)
    for sk, idxs in slice_indices.items():
        cap = None
        if sk == "benign_other" and max_flood_benign_other is not None and len(idxs) > max_flood_benign_other:
            cap = max_flood_benign_other
        elif sk == "malicious_s0_tcp" and max_flood_malicious_s0 is not None and len(idxs) > max_flood_malicious_s0:
            cap = max_flood_malicious_s0
        if cap is None:
            for i in idxs:
                keep_mask[i] = 1
        else:
            chosen = rng.choice(np.asarray(idxs, dtype=np.int64), size=cap, replace=False)
            for i in chosen.tolist():
                keep_mask[i] = 1

    # Full-stream chronological sliding window pass; materialize rows ONLY for kept indices!
    engine = HistoricalWindowEngine(window_seconds=window_seconds)
    if min_ts is not None:
        engine.register_session_start(scenario_id, min_ts)
    entropy_cache: dict[str, float] = {}

    sub_ptr = 0
    n_sub = len(sub_events)
    rows: list[dict[str, Any]] = []

    for idx, (c, b_lbl, d_lbl, sk) in enumerate(matched_items):
        while sub_ptr < n_sub and sub_events[sub_ptr][0] <= c.ts:
            rec = sub_events[sub_ptr][3]
            if isinstance(rec, ParsedDnsRecord):
                engine.ingest_dns(scenario_id, rec, entropy_cache)
            elif isinstance(rec, ParsedSslRecord):
                engine.ingest_ssl(scenario_id, rec)
            elif isinstance(rec, ParsedQuicRecord):
                engine.ingest_quic(scenario_id, rec)
            sub_ptr += 1

        win_feats = engine.evaluate_conn(scenario_id, c)
        if not keep_mask[idx]:
            continue

        s_rows = ssl_by_uid.get(c.uid, ())
        ssl_rec = max(s_rows, key=_rec_sort_key) if s_rows else None
        q_rows = quic_by_uid.get(c.uid, ())
        quic_rec = max(q_rows, key=_rec_sort_key) if q_rows else None
        x509_rec: ParsedX509Record | None = None
        if ssl_rec is not None and ssl_rec.cert_chain_fps:
            x_cands = x509_by_fp.get(ssl_rec.cert_chain_fps[0], ())
            if x_cands:
                x509_rec = max(x_cands, key=_rec_sort_key)

        flow_feats = compute_rf4_flow_features(
            c,
            dns_rows=dns_by_uid.get(c.uid, []),
            ssl_rec=ssl_rec,
            quic_rec=quic_rec,
            x509_rec=x509_rec,
        )
        row = {
            "scenario_id": scenario_id,
            "split": split,
            "device_or_family": device_or_family,
            "flow_uid": c.uid,
            "binary_label": b_lbl,
            "detailed_label": d_lbl,
            "window_time_basis": RF4_HISTORICAL_TIME_BASIS,
            "flow_slice_kind": sk,
        }
        row.update(flow_feats)
        row.update(win_feats)
        rows.append(row)

    ordered_cols = list(RF4_METADATA_COLUMNS) + list(RF4_FEATURE_COLUMNS)
    df = pd.DataFrame(rows, columns=ordered_cols)

    kept_slice_counts = Counter(df["flow_slice_kind"].tolist())
    raw_slice_counts = {sk: len(idxs) for sk, idxs in slice_indices.items()}
    detailed_counts = Counter(df["detailed_label"].tolist())

    summary = {
        "scenario_id": scenario_id,
        "split": split,
        "device_or_family": device_or_family,
        "window_time_basis": RF4_HISTORICAL_TIME_BASIS,
        "total_zeek_conn_rows": len(seen_uids) + dup_uids,
        "duplicate_uid_rows_skipped": dup_uids,
        "total_labeled_rows": total_labeled,
        "matched_exact_ts": matched_exact,
        "matched_within_tolerance": matched_tol,
        "unmatched_flows": unmatched,
        "full_stream_matched_rows": len(matched_items),
        "full_stream_slice_counts": raw_slice_counts,
        "retained_rows": len(df),
        "retained_slice_counts": dict(kept_slice_counts),
        "retained_benign": int((df["binary_label"] == 0).sum()) if len(df) else 0,
        "retained_malicious": int((df["binary_label"] == 1).sum()) if len(df) else 0,
        "retained_detailed_labels": dict(detailed_counts),
        "flood_downsampling_applied": len(df) < len(matched_items),
    }
    return df, summary
