"""Bounded, causal 60-second source-IP window aggregation for zeek_v1_host_window.

Aggregates `conn.log`, `dns.log`, `ssl.log`, and `quic.log` records strictly by
`(capture_session_id, src_ip)` over the closed ingestion-time interval
`[window_end_utc - window_seconds, window_end_utc]`.

Key invariants:
- Uses collector availability time (`t_ingest_utc`), never event time (`ts_utc`).
- Rejects `historical_unrecorded` records lacking `t_ingest_utc` rather than
  fabricating timestamps.
- Preserves unavailable/empty metrics as `None` (never silent zero filling).
- Isolates all host state, session start/watermarks, deduplication, and
  finalized window snapshots by `capture_session_id`.
"""

from collections import OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Iterable

from zeek.normalizer import _normalize_utc, _shannon_entropy
from zeek.schemas import (
    HostWindowDiagnostics,
    NormalizedZeekHostWindow,
    ParsedConnRecord,
    ParsedDnsRecord,
    ParsedQuicRecord,
    ParsedSslRecord,
    ParsedX509Record,
    ParsedZeekRecord,
    ZeekHostWindowFeatures,
    ZeekHostWindowMetadata,
    ZeekPollBatch,
)

_REJ_RST_STATES = frozenset({"REJ", "RSTO", "RSTR", "RSTOS0", "RSTRH"})
HostKey = tuple[str, str]
WindowCacheKey = tuple[str, str, datetime]


def _sort_key_by_ingest(record: ParsedZeekRecord) -> tuple:
    assert record.stamp.t_ingest_utc is not None
    return (
        record.stamp.t_ingest_utc,
        record.ts_utc,
        record.ingest_seq,
        record.dedup_key,
    )


def _nullable_int_sum(values: list[int | None]) -> int | None:
    present = [v for v in values if v is not None]
    return sum(present) if present else None


@dataclass
class ZeekHostWindowConfig:
    """Configuration and memory bounds for `ZeekHostWindowAggregator`."""

    window_seconds: int = 60
    max_hosts: int = 10_000
    max_records_per_host_log: int = 5_000
    max_seen_keys: int = 100_000
    max_emitted_windows: int = 10_000
    max_warnings: int = 200

    def __post_init__(self) -> None:
        for name in (
            "window_seconds",
            "max_hosts",
            "max_records_per_host_log",
            "max_seen_keys",
            "max_emitted_windows",
            "max_warnings",
        ):
            if getattr(self, name) < 1:
                raise ValueError(f"{name} must be >= 1.")


@dataclass
class _HostWindowBucket:
    conn: list[ParsedConnRecord] = field(default_factory=list)
    dns: list[ParsedDnsRecord] = field(default_factory=list)
    ssl: list[ParsedSslRecord] = field(default_factory=list)
    quic: list[ParsedQuicRecord] = field(default_factory=list)
    last_finalized_end_utc: datetime | None = None

    def newest_ingest_utc(self) -> datetime | None:
        times = [
            rec.stamp.t_ingest_utc
            for bucket in (self.conn, self.dns, self.ssl, self.quic)
            for rec in bucket
            if rec.stamp.t_ingest_utc is not None
        ]
        return max(times) if times else None

    def is_empty(self) -> bool:
        return not (self.conn or self.dns or self.ssl or self.quic)


class ZeekHostWindowAggregator:
    """Deterministic, bounded 60s `(capture_session_id, src_ip)` window aggregator."""

    def __init__(self, config: ZeekHostWindowConfig | None = None) -> None:
        self.config = config or ZeekHostWindowConfig()
        self._hosts: OrderedDict[HostKey, _HostWindowBucket] = OrderedDict()
        self._seen_keys: OrderedDict[tuple[str, str], None] = OrderedDict()
        self._emitted_windows: OrderedDict[WindowCacheKey, NormalizedZeekHostWindow] = OrderedDict()
        self._session_start_ingest: dict[str, datetime] = {}
        self._session_max_ingest: dict[str, datetime] = {}
        self._session_watermarks: dict[str, datetime] = {}
        self._warnings: deque[str] = deque(maxlen=self.config.max_warnings)
        self._counters: dict[str, int] = {
            "records_ingested": 0,
            "duplicate_records_skipped": 0,
            "records_missing_src_ip": 0,
            "seen_key_evictions": 0,
            "host_evictions": 0,
            "active_host_evictions": 0,
            "host_record_evictions": 0,
            "active_record_evictions": 0,
            "windows_evaluated": 0,
            "windows_finalized": 0,
            "finalized_window_evictions": 0,
            "late_arrivals_for_finalized_windows": 0,
            "records_pruned_expired": 0,
        }

    @property
    def diagnostics(self) -> HostWindowDiagnostics:
        """Return an immutable snapshot of windowing retention and pruning metrics."""
        return HostWindowDiagnostics(**self._counters, warnings=tuple(self._warnings))

    @property
    def host_count(self) -> int:
        """Current count of tracked `(capture_session_id, src_ip)` buckets."""
        return len(self._hosts)

    def get_finalized_window(
        self,
        src_ip: str,
        *,
        window_end_utc: datetime,
        capture_session_id: str = "default",
    ) -> NormalizedZeekHostWindow | None:
        """Return a deep copy of an already-finalized window if still retained."""
        end_utc = _normalize_utc(window_end_utc)
        assert end_utc is not None
        win = self._emitted_windows.get((capture_session_id, src_ip, end_utc))
        return win.model_copy(deep=True) if win is not None else None

    def ingest_batch(
        self,
        records: Iterable[ParsedZeekRecord] | ZeekPollBatch,
        *,
        capture_session_id: str = "default",
    ) -> int:
        """Ingest a batch of Zeek records for a capture session; returns accepted count."""
        rec_list = records.records if isinstance(records, ZeekPollBatch) else records
        accepted = 0
        for rec in rec_list:
            if self.ingest_record(rec, capture_session_id=capture_session_id):
                accepted += 1
        return accepted

    def ingest_record(
        self,
        record: ParsedZeekRecord,
        *,
        capture_session_id: str = "default",
    ) -> bool:
        """Validate, deep-copy, and store one collector-stamped record in its host bucket."""
        if isinstance(record, ParsedX509Record):
            return False

        t_ing = _normalize_utc(record.stamp.t_ingest_utc)
        if record.stamp.ingestion_mode != "collector_ingest" or t_ing is None:
            raise ValueError(
                "Causal host-window aggregation requires collector_ingest records with "
                "real t_ingest_utc; historical_unrecorded records cannot be placed into "
                "causal windows without fabricating timestamps."
            )

        stored = record.model_copy(deep=True)
        src_ip = getattr(stored, "src_ip", None)
        if not src_ip:
            self._counters["records_missing_src_ip"] += 1
            return False

        seen_key = (capture_session_id, stored.dedup_key)
        if seen_key in self._seen_keys:
            self._counters["duplicate_records_skipped"] += 1
            return False

        self._seen_keys[seen_key] = None
        if len(self._seen_keys) > self.config.max_seen_keys:
            self._seen_keys.popitem(last=False)
            self._counters["seen_key_evictions"] += 1

        host_key: HostKey = (capture_session_id, src_ip)
        bucket = self._hosts.get(host_key)
        if bucket is None:
            bucket = _HostWindowBucket()
            self._hosts[host_key] = bucket
        else:
            self._hosts.move_to_end(host_key)

        target_list = self._bucket_list(bucket, stored.log_type)
        if any(existing.dedup_key == stored.dedup_key for existing in target_list):
            self._counters["duplicate_records_skipped"] += 1
            return False

        # Update session time bounds
        prev_start = self._session_start_ingest.get(capture_session_id)
        if prev_start is None or t_ing < prev_start:
            self._session_start_ingest[capture_session_id] = t_ing
        prev_max = self._session_max_ingest.get(capture_session_id)
        if prev_max is None or t_ing > prev_max:
            self._session_max_ingest[capture_session_id] = t_ing

        # Detect late arrivals relative to already-finalized windows without mutating them
        finalized_cutoff = bucket.last_finalized_end_utc or self._session_watermarks.get(capture_session_id)
        if finalized_cutoff is not None and t_ing <= finalized_cutoff:
            self._counters["late_arrivals_for_finalized_windows"] += 1
            self._warnings.append(
                f"late_window_record session={capture_session_id} src_ip={src_ip} "
                f"log={stored.log_type} t_ingest={t_ing.isoformat()}"
            )

        target_list.append(stored)  # type: ignore[arg-type]
        target_list.sort(key=_sort_key_by_ingest)

        self._enforce_per_host_log_bound(
            target_list,
            capture_session_id=capture_session_id,
            src_ip=src_ip,
            log_type=stored.log_type,
        )
        self._enforce_max_hosts(exclude_key=host_key)

        self._counters["records_ingested"] += 1
        return True

    @staticmethod
    def _bucket_list(bucket: _HostWindowBucket, log_type: str) -> list:
        if log_type == "conn":
            return bucket.conn
        if log_type == "dns":
            return bucket.dns
        if log_type == "ssl":
            return bucket.ssl
        if log_type == "quic":
            return bucket.quic
        raise ValueError(f"Unsupported host-window log type: {log_type!r}")

    def _enforce_per_host_log_bound(
        self,
        records: list,
        *,
        capture_session_id: str,
        src_ip: str,
        log_type: str,
    ) -> None:
        watermark = self._session_watermarks.get(capture_session_id)
        expire_before = (
            watermark - timedelta(seconds=self.config.window_seconds)
            if watermark is not None
            else None
        )
        while len(records) > self.config.max_records_per_host_log:
            evicted = records.pop(0)
            self._counters["host_record_evictions"] += 1
            ev_t_ing = evicted.stamp.t_ingest_utc
            if expire_before is not None and ev_t_ing is not None and ev_t_ing < expire_before:
                self._counters["records_pruned_expired"] += 1
            else:
                self._counters["active_record_evictions"] += 1
                self._warnings.append(
                    f"active_window_record_evicted session={capture_session_id} "
                    f"src_ip={src_ip} log={log_type}"
                )

    def _enforce_max_hosts(self, *, exclude_key: HostKey) -> None:
        while len(self._hosts) > self.config.max_hosts:
            victim_key: HostKey | None = None
            victim_active = False
            # Tier 1: find an already-expired host bucket under its session watermark
            for candidate_key, bucket in self._hosts.items():
                if candidate_key == exclude_key:
                    continue
                sess_id = candidate_key[0]
                watermark = self._session_watermarks.get(sess_id)
                if bucket.is_empty():
                    victim_key = candidate_key
                    break
                if watermark is not None:
                    expire_before = watermark - timedelta(seconds=self.config.window_seconds)
                    newest = bucket.newest_ingest_utc()
                    if newest is not None and newest < expire_before:
                        victim_key = candidate_key
                        break

            # Tier 2: LRU eviction when active hosts exceed max_hosts
            if victim_key is None:
                for candidate_key in self._hosts:
                    if candidate_key != exclude_key:
                        victim_key = candidate_key
                        victim_active = True
                        break
                if victim_key is None:
                    break

            self._hosts.pop(victim_key, None)
            self._counters["host_evictions"] += 1
            if victim_active:
                self._counters["active_host_evictions"] += 1
                self._warnings.append(
                    f"active_host_evicted session={victim_key[0]} src_ip={victim_key[1]}"
                )

    def evaluate_for_conn(
        self,
        conn: ParsedConnRecord,
        *,
        t_predict_utc: datetime | None = None,
        capture_session_id: str = "default",
        auto_ingest: bool = True,
    ) -> NormalizedZeekHostWindow:
        """Evaluate the causal 60s host window triggered by a `conn` flow."""
        t_ing = _normalize_utc(conn.stamp.t_ingest_utc)
        if conn.stamp.ingestion_mode != "collector_ingest" or t_ing is None:
            raise ValueError(
                f"Cannot evaluate host window for flow {conn.uid}: collector t_ingest_utc is missing."
            )

        t_pred = _normalize_utc(t_predict_utc) if t_predict_utc is not None else t_ing
        assert t_pred is not None
        if t_pred < t_ing:
            raise ValueError(
                f"Invalid prediction chronology for flow {conn.uid}: t_predict_utc "
                f"({t_pred.isoformat()}) cannot be earlier than t_ingest_utc ({t_ing.isoformat()})."
            )

        if auto_ingest:
            self.ingest_record(conn, capture_session_id=capture_session_id)

        return self.evaluate_window(
            conn.src_ip,
            window_end_utc=t_pred,
            capture_session_id=capture_session_id,
            trigger_flow_uid=conn.uid,
        )

    def evaluate_window(
        self,
        src_ip: str,
        *,
        window_end_utc: datetime,
        capture_session_id: str = "default",
        trigger_flow_uid: str | None = None,
    ) -> NormalizedZeekHostWindow:
        """Evaluate `[window_end_utc - W, window_end_utc]` deterministically using `t_ingest_utc`."""
        end_utc = _normalize_utc(window_end_utc)
        assert end_utc is not None

        cached = self._emitted_windows.get((capture_session_id, src_ip, end_utc))
        if cached is not None:
            self._emitted_windows.move_to_end((capture_session_id, src_ip, end_utc))
            self._counters["windows_evaluated"] += 1
            return cached.model_copy(deep=True)

        watermark = self._session_watermarks.get(capture_session_id)
        is_finalized = watermark is not None and watermark >= end_utc
        result = self._build_window(
            src_ip=src_ip,
            end_utc=end_utc,
            capture_session_id=capture_session_id,
            trigger_flow_uid=trigger_flow_uid,
            is_finalized=is_finalized,
        )
        self._counters["windows_evaluated"] += 1
        return result.model_copy(deep=True)

    def finalize_window(
        self,
        src_ip: str,
        *,
        window_end_utc: datetime,
        capture_session_id: str = "default",
        trigger_flow_uid: str | None = None,
    ) -> NormalizedZeekHostWindow:
        """Finalize and store an immutable snapshot for `(session, src_ip, window_end_utc)`."""
        end_utc = _normalize_utc(window_end_utc)
        assert end_utc is not None
        cache_key: WindowCacheKey = (capture_session_id, src_ip, end_utc)

        existing = self._emitted_windows.get(cache_key)
        if existing is not None:
            self._emitted_windows.move_to_end(cache_key)
            return existing.model_copy(deep=True)

        snapshot = self._build_window(
            src_ip=src_ip,
            end_utc=end_utc,
            capture_session_id=capture_session_id,
            trigger_flow_uid=trigger_flow_uid,
            is_finalized=True,
        )
        self._emitted_windows[cache_key] = snapshot
        self._counters["windows_finalized"] += 1
        while len(self._emitted_windows) > self.config.max_emitted_windows:
            self._emitted_windows.popitem(last=False)
            self._counters["finalized_window_evictions"] += 1

        bucket = self._hosts.get((capture_session_id, src_ip))
        if bucket is not None:
            if bucket.last_finalized_end_utc is None or end_utc > bucket.last_finalized_end_utc:
                bucket.last_finalized_end_utc = end_utc

        return snapshot.model_copy(deep=True)

    def advance_watermark(
        self,
        watermark_utc: datetime,
        *,
        capture_session_id: str = "default",
        finalize_hosts: bool = True,
    ) -> list[NormalizedZeekHostWindow]:
        """Advance monotonic session watermark, optionally finalize open hosts, and prune expired records."""
        wm = _normalize_utc(watermark_utc)
        assert wm is not None
        prev_wm = self._session_watermarks.get(capture_session_id)
        if prev_wm is not None and wm < prev_wm:
            raise ValueError(
                f"Cannot regress watermark for session {capture_session_id}: "
                f"{wm.isoformat()} < {prev_wm.isoformat()}"
            )
        self._session_watermarks[capture_session_id] = wm

        finalized: list[NormalizedZeekHostWindow] = []
        expire_before = wm - timedelta(seconds=self.config.window_seconds)

        if finalize_hosts:
            # Deterministic host ordering for repeatable finalization output
            session_ips = sorted(
                ip for (sess, ip) in self._hosts.keys() if sess == capture_session_id
            )
            for ip in session_ips:
                bucket = self._hosts[(capture_session_id, ip)]
                newest = bucket.newest_ingest_utc()
                if newest is not None and newest <= wm:
                    finalized.append(
                        self.finalize_window(
                            ip,
                            window_end_utc=wm,
                            capture_session_id=capture_session_id,
                        )
                    )

        # Prune records strictly older than watermark - window_seconds
        empty_keys: list[HostKey] = []
        for (sess, ip), bucket in self._hosts.items():
            if sess != capture_session_id:
                continue
            for lst in (bucket.conn, bucket.dns, bucket.ssl, bucket.quic):
                before_len = len(lst)
                lst[:] = [
                    r
                    for r in lst
                    if r.stamp.t_ingest_utc is not None and r.stamp.t_ingest_utc >= expire_before
                ]
                self._counters["records_pruned_expired"] += before_len - len(lst)
            if bucket.is_empty():
                empty_keys.append((sess, ip))

        for k in empty_keys:
            self._hosts.pop(k, None)

        return finalized

    def _build_window(
        self,
        *,
        src_ip: str,
        end_utc: datetime,
        capture_session_id: str,
        trigger_flow_uid: str | None,
        is_finalized: bool,
    ) -> NormalizedZeekHostWindow:
        window_seconds = self.config.window_seconds
        start_utc = end_utc - timedelta(seconds=window_seconds)

        session_start = self._session_start_ingest.get(capture_session_id)
        if session_start is None:
            observed_span = 0.0
        else:
            observed_span = min(
                float(window_seconds),
                max(0.0, (end_utc - session_start).total_seconds()),
            )
        is_partial = observed_span < float(window_seconds)

        bucket = self._hosts.get((capture_session_id, src_ip))

        def _in_window(records: list) -> list:
            return [
                r
                for r in records
                if r.stamp.t_ingest_utc is not None and start_utc <= r.stamp.t_ingest_utc <= end_utc
            ]

        conn_rows: list[ParsedConnRecord] = _in_window(bucket.conn) if bucket else []
        dns_rows: list[ParsedDnsRecord] = _in_window(bucket.dns) if bucket else []
        ssl_rows: list[ParsedSslRecord] = _in_window(bucket.ssl) if bucket else []
        quic_rows: list[ParsedQuicRecord] = _in_window(bucket.quic) if bucket else []

        included_ingests = [
            r.stamp.t_ingest_utc
            for r in (*conn_rows, *dns_rows, *ssl_rows, *quic_rows)
            if r.stamp.t_ingest_utc is not None
        ]
        cutoff_ingest = max(included_ingests) if included_ingests else None

        flow_count = len(conn_rows)
        if flow_count > 0:
            flow_rate = flow_count / max(observed_span, 1.0)
            unique_dst_ips = len({r.dst_ip for r in conn_rows})
            unique_dst_ports = len({r.resp_port for r in conn_rows if r.resp_port is not None})
            unique_dst_tuples = len(
                {(r.dst_ip, r.resp_port) for r in conn_rows if r.resp_port is not None}
            )

            s0_count = sum(1 for r in conn_rows if (r.conn_state or "").strip() == "S0")
            rej_rst_count = sum(
                1 for r in conn_rows if (r.conn_state or "").strip() in _REJ_RST_STATES
            )
            sf_count = sum(1 for r in conn_rows if (r.conn_state or "").strip() == "SF")
            failed_count = s0_count + rej_rst_count

            tcp_count = sum(
                1 for r in conn_rows if (r.proto or "").strip().lower() == "tcp"
            )
            udp_count = sum(
                1 for r in conn_rows if (r.proto or "").strip().lower() == "udp"
            )
            icmp_count = sum(
                1 for r in conn_rows if (r.proto or "").strip().lower() == "icmp"
            )
            other_count = flow_count - tcp_count - udp_count - icmp_count

            unknown_svc_count = sum(
                1 for r in conn_rows if not (r.service and r.service.strip())
            )
            payload_missing_count = sum(
                1 for r in conn_rows if r.orig_bytes is None or r.resp_bytes is None
            )
            durations = [r.duration for r in conn_rows if r.duration is not None]
            duration_missing_count = flow_count - len(durations)

            s0_rate: float | None = s0_count / flow_count
            rej_rst_rate: float | None = rej_rst_count / flow_count
            sf_rate: float | None = sf_count / flow_count
            failed_rate: float | None = failed_count / flow_count
            tcp_ratio: float | None = tcp_count / flow_count
            udp_ratio: float | None = udp_count / flow_count
            icmp_ratio: float | None = icmp_count / flow_count
            other_ratio: float | None = other_count / flow_count
            unknown_svc_ratio: float | None = unknown_svc_count / flow_count
            payload_missing_ratio: float | None = payload_missing_count / flow_count
            mean_duration: float | None = (
                (sum(durations) / len(durations)) if durations else None
            )
            duration_missing_ratio: float | None = duration_missing_count / flow_count
        else:
            flow_rate = 0.0
            unique_dst_ips = 0
            unique_dst_ports = 0
            unique_dst_tuples = 0
            s0_count = 0
            rej_rst_count = 0
            sf_count = 0
            failed_count = 0
            tcp_count = 0
            udp_count = 0
            icmp_count = 0
            other_count = 0
            s0_rate = None
            rej_rst_rate = None
            sf_rate = None
            failed_rate = None
            tcp_ratio = None
            udp_ratio = None
            icmp_ratio = None
            other_ratio = None
            unknown_svc_ratio = None
            payload_missing_ratio = None
            mean_duration = None
            duration_missing_ratio = None

        orig_ip_bytes_sum = _nullable_int_sum([r.orig_ip_bytes for r in conn_rows])
        resp_ip_bytes_sum = _nullable_int_sum([r.resp_ip_bytes for r in conn_rows])
        orig_payload_bytes_sum = _nullable_int_sum([r.orig_bytes for r in conn_rows])
        resp_payload_bytes_sum = _nullable_int_sum([r.resp_bytes for r in conn_rows])
        orig_pkts_sum = _nullable_int_sum([r.orig_pkts for r in conn_rows])
        resp_pkts_sum = _nullable_int_sum([r.resp_pkts for r in conn_rows])

        dns_count = len(dns_rows)
        dns_empty = dns_count == 0
        if not dns_empty:
            dns_nx = sum(1 for r in dns_rows if r.rcode_name == "NXDOMAIN")
            dns_unans = sum(1 for r in dns_rows if r.rcode_name is None)
            queries = [r.query for r in dns_rows if r.query is not None]
            dns_nx_count: int | None = dns_nx
            dns_nx_rate: float | None = dns_nx / dns_count
            dns_unans_count: int | None = dns_unans
            dns_unans_rate: float | None = dns_unans / dns_count
            dns_entropy: float | None = (
                sum(_shannon_entropy(q) for q in queries) / len(queries) if queries else None
            )
        else:
            dns_nx_count = None
            dns_nx_rate = None
            dns_unans_count = None
            dns_unans_rate = None
            dns_entropy = None

        tls_count = len(ssl_rows)
        tls_empty = tls_count == 0
        if not tls_empty:
            resumed_vals = [r.resumed for r in ssl_rows if r.resumed is not None]
            est_vals = [r.established for r in ssl_rows if r.established is not None]
            tls_res_rate: float | None = (
                sum(1 for v in resumed_vals if v) / len(resumed_vals)
                if resumed_vals
                else None
            )
            tls_unest_rate: float | None = (
                sum(1 for v in est_vals if not v) / len(est_vals) if est_vals else None
            )
        else:
            tls_res_rate = None
            tls_unest_rate = None

        return NormalizedZeekHostWindow(
            schema_version="zeek_v1",
            window_metadata=ZeekHostWindowMetadata(
                capture_session_id=capture_session_id,
                src_ip=src_ip,
                window_start_utc=start_utc,
                window_end_t_predict_utc=end_utc,
                enrichment_cutoff_t_ingest_utc=cutoff_ingest,
                window_seconds=window_seconds,
                trigger_flow_uid=trigger_flow_uid,
                is_finalized=is_finalized,
            ),
            host_window_features=ZeekHostWindowFeatures(
                win_observed_span_sec=observed_span,
                win_is_partial=is_partial,
                win_flow_count=flow_count,
                win_flow_rate_per_sec=flow_rate,
                win_unique_dst_ip_count=unique_dst_ips,
                win_unique_dst_port_count=unique_dst_ports,
                win_unique_dst_tuple_count=unique_dst_tuples,
                win_s0_count=s0_count,
                win_s0_rate=s0_rate,
                win_rej_rst_count=rej_rst_count,
                win_rej_rst_rate=rej_rst_rate,
                win_sf_count=sf_count,
                win_sf_rate=sf_rate,
                win_failed_conn_count=failed_count,
                win_failed_conn_rate=failed_rate,
                win_tcp_count=tcp_count,
                win_tcp_ratio=tcp_ratio,
                win_udp_count=udp_count,
                win_udp_ratio=udp_ratio,
                win_icmp_count=icmp_count,
                win_icmp_ratio=icmp_ratio,
                win_other_proto_count=other_count,
                win_other_proto_ratio=other_ratio,
                win_unknown_service_ratio=unknown_svc_ratio,
                win_payload_missing_ratio=payload_missing_ratio,
                win_mean_duration_sec=mean_duration,
                win_duration_missing_ratio=duration_missing_ratio,
                win_orig_ip_bytes_sum=orig_ip_bytes_sum,
                win_resp_ip_bytes_sum=resp_ip_bytes_sum,
                win_orig_payload_bytes_sum=orig_payload_bytes_sum,
                win_resp_payload_bytes_sum=resp_payload_bytes_sum,
                win_orig_pkts_sum=orig_pkts_sum,
                win_resp_pkts_sum=resp_pkts_sum,
                win_dns_query_count=dns_count,
                win_dns_empty=dns_empty,
                win_dns_nxdomain_count=dns_nx_count,
                win_dns_nxdomain_rate=dns_nx_rate,
                win_dns_unanswered_count=dns_unans_count,
                win_dns_unanswered_rate=dns_unans_rate,
                win_dns_mean_query_entropy=dns_entropy,
                win_tls_handshake_count=tls_count,
                win_tls_empty=tls_empty,
                win_tls_resumption_rate=tls_res_rate,
                win_tls_unestablished_rate=tls_unest_rate,
                win_quic_flow_count=len(quic_rows),
            ),
        )
