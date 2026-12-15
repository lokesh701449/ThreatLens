"""Deterministic per-UID enrichment and zeek_v1 flow normalization.

Session scoping & retention semantics:
- Multi-session isolation: all internal UID enrichment indexes, X.509 caches,
  emitted-flow tracking, leaf-fingerprint audits, and enrichment deduplication
  keys are scoped by `capture_session_id`. Passing `"session_a"` and
  `"session_b"` with identical Zeek UIDs keeps their state strictly separate.
- Per-UID / per-fingerprint record caps: bounded deterministically by keeping
  the top-k records under canonical total ordering (evicting oldest records
  first). Evicting per-UID DNS records truncates per-UID DNS aggregate
  completeness (`dns_uid_query_count` / rates reflect retained records only);
  evicting older SSL/QUIC/X.509 records discards superseded earlier states.
- Memory limitation: normalized flows and enrichment indexes live in memory
  only; end-to-end durable downstream persistence is out of scope for Step 1.
"""

from collections import Counter, OrderedDict, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import math
from typing import Callable, Iterable, TypeVar

from zeek.schemas import (
    CloseEstimateStatus,
    EmissionTimeQuality,
    EnrichmentAudit,
    NormalizerDiagnostics,
    NormalizedZeekFlow,
    ParsedConnRecord,
    ParsedDnsRecord,
    ParsedQuicRecord,
    ParsedSslRecord,
    ParsedX509Record,
    ParsedZeekRecord,
    ZeekEventMetadata,
    ZeekFlowFeatures,
    ZeekPollBatch,
)

_DT_MIN = datetime.min.replace(tzinfo=timezone.utc)
_RecT = TypeVar("_RecT", ParsedDnsRecord, ParsedSslRecord, ParsedQuicRecord, ParsedX509Record)
_UidRecT = TypeVar("_UidRecT", ParsedDnsRecord, ParsedSslRecord, ParsedQuicRecord)
SessionKey = tuple[str, str]
LeafAssocKey = tuple[str, str, str]


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    length = len(text)
    counts = Counter(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _port_bucket(port: int | None, *, is_origin: bool) -> str:
    if port is None or port < 0 or port > 65535:
        return "unknown"
    if port <= 1023:
        return "privileged" if is_origin else "well_known"
    if port <= 49151:
        return "registered"
    return "ephemeral" if is_origin else "dynamic"


def _normalize_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _partition_by_causality(
    candidates: list[_RecT],
    cutoff_utc: datetime | None,
    causal_verified: bool,
) -> tuple[list[_RecT], list[_RecT]]:
    if not causal_verified:
        return list(candidates), []
    assert cutoff_utc is not None
    eligible: list[_RecT] = []
    excluded_late: list[_RecT] = []
    for rec in candidates:
        t_ing = rec.stamp.t_ingest_utc
        if t_ing is not None and t_ing <= cutoff_utc:
            eligible.append(rec)
        else:
            excluded_late.append(rec)
    return eligible, excluded_late


def _dns_sort_key(r: ParsedDnsRecord) -> tuple:
    return (
        r.ts_utc,
        r.stamp.t_ingest_utc or _DT_MIN,
        r.trans_id if r.trans_id is not None else -1,
        r.query or "",
        r.dedup_key,
    )


def _rec_sort_key(r: _RecT) -> tuple:
    return (
        r.ts_utc,
        r.stamp.t_ingest_utc or _DT_MIN,
        r.ingest_seq,
        r.dedup_key,
    )


@dataclass
class ZeekNormalizerConfig:
    """Bounded retention policies for ZeekNormalizer in-memory indexes."""

    max_dns_uids: int = 20_000
    max_ssl_uids: int = 20_000
    max_quic_uids: int = 20_000
    max_x509_fingerprints: int = 20_000
    max_dns_records_per_uid: int = 100
    max_ssl_records_per_uid: int = 20
    max_quic_records_per_uid: int = 20
    max_x509_records_per_fp: int = 20
    max_seen_enrichment_keys: int = 100_000
    max_emitted_uids: int = 50_000
    max_emitted_flows: int = 10_000
    max_emitted_leaf_fp_associations: int = 50_000
    max_late_enrichment_log: int = 1_000
    max_warnings: int = 200
    active_flow_ttl_sec: float | None = 3600.0

    def __post_init__(self) -> None:
        for field_name in (
            "max_dns_uids",
            "max_ssl_uids",
            "max_quic_uids",
            "max_x509_fingerprints",
            "max_dns_records_per_uid",
            "max_ssl_records_per_uid",
            "max_quic_records_per_uid",
            "max_x509_records_per_fp",
            "max_seen_enrichment_keys",
            "max_emitted_uids",
            "max_emitted_flows",
            "max_emitted_leaf_fp_associations",
            "max_late_enrichment_log",
            "max_warnings",
        ):
            if getattr(self, field_name) < 1:
                raise ValueError(f"{field_name} must be >= 1.")
        if self.active_flow_ttl_sec is not None and self.active_flow_ttl_sec < 0:
            raise ValueError("active_flow_ttl_sec must be >= 0 or None.")


class ZeekNormalizer:
    """Normalizes parsed Zeek records into immutable zeek_v1 flow events.

    All enrichment indexes, emitted-flow maps, and dedup keys are keyed with
    `capture_session_id` so multi-session normalization in a single normalizer
    instance cannot leak UIDs, certificates, or dedup state across sessions.
    """

    def __init__(
        self,
        config: ZeekNormalizerConfig | None = None,
        *,
        max_x509_fingerprints: int | None = None,
    ) -> None:
        cfg = config or ZeekNormalizerConfig()
        if max_x509_fingerprints is not None:
            cfg = ZeekNormalizerConfig(
                max_dns_uids=cfg.max_dns_uids,
                max_ssl_uids=cfg.max_ssl_uids,
                max_quic_uids=cfg.max_quic_uids,
                max_x509_fingerprints=max_x509_fingerprints,
                max_dns_records_per_uid=cfg.max_dns_records_per_uid,
                max_ssl_records_per_uid=cfg.max_ssl_records_per_uid,
                max_quic_records_per_uid=cfg.max_quic_records_per_uid,
                max_x509_records_per_fp=cfg.max_x509_records_per_fp,
                max_seen_enrichment_keys=cfg.max_seen_enrichment_keys,
                max_emitted_uids=cfg.max_emitted_uids,
                max_emitted_flows=cfg.max_emitted_flows,
                max_emitted_leaf_fp_associations=cfg.max_emitted_leaf_fp_associations,
                max_late_enrichment_log=cfg.max_late_enrichment_log,
                max_warnings=cfg.max_warnings,
                active_flow_ttl_sec=cfg.active_flow_ttl_sec,
            )
        self.config = cfg

        self._dns_by_uid: OrderedDict[SessionKey, list[ParsedDnsRecord]] = OrderedDict()
        self._ssl_by_uid: OrderedDict[SessionKey, list[ParsedSslRecord]] = OrderedDict()
        self._quic_by_uid: OrderedDict[SessionKey, list[ParsedQuicRecord]] = OrderedDict()
        self._x509_by_fp: OrderedDict[SessionKey, list[ParsedX509Record]] = OrderedDict()

        self._seen_enrichment_keys: OrderedDict[tuple[str, str], None] = OrderedDict()
        self._emitted_uids: OrderedDict[SessionKey, None] = OrderedDict()
        self._emitted_flows: OrderedDict[SessionKey, NormalizedZeekFlow] = OrderedDict()
        self._emitted_leaf_assoc: OrderedDict[LeafAssocKey, bool] = OrderedDict()
        self._leaf_fp_to_uids: dict[SessionKey, set[str]] = defaultdict(set)
        self._late_enrichment_log: deque[str] = deque(maxlen=cfg.max_late_enrichment_log)
        self._warnings: deque[str] = deque(maxlen=cfg.max_warnings)

        self._max_observed_ts_utc: datetime | None = None
        self._counters: dict[str, int] = {
            "flows_emitted": 0,
            "duplicate_flows_skipped": 0,
            "duplicate_enrichments_skipped": 0,
            "dns_uid_evictions": 0,
            "dns_active_uid_evictions": 0,
            "dns_record_evictions": 0,
            "ssl_uid_evictions": 0,
            "ssl_active_uid_evictions": 0,
            "ssl_record_evictions": 0,
            "quic_uid_evictions": 0,
            "quic_active_uid_evictions": 0,
            "quic_record_evictions": 0,
            "x509_evictions": 0,
            "x509_record_evictions": 0,
            "seen_enrichment_key_evictions": 0,
            "emitted_uid_evictions": 0,
            "emitted_flow_evictions": 0,
            "emitted_leaf_assoc_evictions": 0,
            "late_enrichment_events_recorded": 0,
            "late_enrichment_log_evictions": 0,
        }

    @property
    def diagnostics(self) -> NormalizerDiagnostics:
        """Return an immutable snapshot of retention and eviction diagnostics."""
        return NormalizerDiagnostics(**self._counters, warnings=tuple(self._warnings))

    @property
    def emitted_flows(self) -> dict[SessionKey, NormalizedZeekFlow]:
        """Return deep copies of retained emitted flows keyed by `(capture_session_id, flow_uid)`."""
        return {key: flow.model_copy(deep=True) for key, flow in self._emitted_flows.items()}

    def emitted_flows_for_session(
        self, capture_session_id: str = "default"
    ) -> dict[str, NormalizedZeekFlow]:
        """Return deep copies of retained emitted flows for one capture session."""
        return {
            uid: flow.model_copy(deep=True)
            for (sess, uid), flow in self._emitted_flows.items()
            if sess == capture_session_id
        }

    def get_emitted_flow(
        self, flow_uid: str, *, capture_session_id: str = "default"
    ) -> NormalizedZeekFlow | None:
        """Return a deep copy of an emitted flow in the given session if still retained."""
        flow = self._emitted_flows.get((capture_session_id, flow_uid))
        return flow.model_copy(deep=True) if flow is not None else None

    @property
    def emitted_leaf_assoc_count(self) -> int:
        """Total retained `(session, fingerprint, flow_uid)` associations across all sessions."""
        return len(self._emitted_leaf_assoc)

    @property
    def late_enrichment_log(self) -> list[str]:
        """Return a copy of bounded late-enrichment audit entries."""
        return list(self._late_enrichment_log)

    @property
    def enrichment_evictions(self) -> int:
        """Total X.509 and per-UID/record enrichment evictions recorded."""
        return (
            self._counters["x509_evictions"]
            + self._counters["x509_record_evictions"]
            + self._counters["dns_uid_evictions"]
            + self._counters["dns_record_evictions"]
            + self._counters["ssl_uid_evictions"]
            + self._counters["ssl_record_evictions"]
            + self._counters["quic_uid_evictions"]
            + self._counters["quic_record_evictions"]
        )

    @property
    def duplicate_flows_skipped(self) -> int:
        return self._counters["duplicate_flows_skipped"]

    def _update_observed_ts(self, ts_utc: datetime) -> None:
        if self._max_observed_ts_utc is None or ts_utc > self._max_observed_ts_utc:
            self._max_observed_ts_utc = ts_utc

    def _record_late_enrichment(self, message: str) -> None:
        self._counters["late_enrichment_events_recorded"] += 1
        if len(self._late_enrichment_log) == self.config.max_late_enrichment_log:
            self._counters["late_enrichment_log_evictions"] += 1
        self._late_enrichment_log.append(message)

    def _append_bounded_records(
        self,
        recs: list[_RecT],
        stored: _RecT,
        *,
        sort_key_fn: Callable[[_RecT], tuple],
        max_records: int,
        record_counter_key: str,
        context_label: str,
    ) -> None:
        if any(existing.dedup_key == stored.dedup_key for existing in recs):
            self._counters["duplicate_enrichments_skipped"] += 1
            return
        recs.append(stored)
        recs.sort(key=sort_key_fn)
        while len(recs) > max_records:
            recs.pop(0)
            self._counters[record_counter_key] += 1
            self._warnings.append(f"record_limit_evicted {context_label}")

    def _select_uid_victim(
        self, index: OrderedDict[SessionKey, list[_UidRecT]], exclude_key: SessionKey
    ) -> tuple[SessionKey, bool]:
        """Choose eviction target protecting active un-emitted flows over emitted/expired ones."""
        # Tier 1: UID already emitted -> enrichment already consumed into immutable flow.
        for candidate_key in index:
            if candidate_key != exclude_key and candidate_key in self._emitted_uids:
                return candidate_key, False

        # Tier 2: Un-emitted UID expired beyond active_flow_ttl_sec relative to max observed ts.
        ttl = self.config.active_flow_ttl_sec
        if ttl is not None and self._max_observed_ts_utc is not None:
            for candidate_key, recs in index.items():
                if candidate_key == exclude_key:
                    continue
                newest_ts = max(r.ts_utc for r in recs)
                if (self._max_observed_ts_utc - newest_ts).total_seconds() > ttl:
                    return candidate_key, False

        # Tier 3: Forced active-flow eviction under hard cap -> surface explicitly.
        for candidate_key in index:
            if candidate_key != exclude_key:
                return candidate_key, True
        return exclude_key, True

    def _store_uid_enrichment(
        self,
        index: OrderedDict[SessionKey, list[_UidRecT]],
        record: _UidRecT,
        *,
        session_id: str,
        kind: str,
        max_uids: int,
        max_records_per_uid: int,
        sort_key_fn: Callable[[_UidRecT], tuple],
    ) -> None:
        key: SessionKey = (session_id, record.uid)
        if key in self._emitted_uids:
            self._record_late_enrichment(
                f"late_enrichment log={kind} session={session_id} flow_uid={record.uid} "
                f"ts={record.ts_utc.isoformat()}"
            )
            return

        if key in index:
            self._append_bounded_records(
                index[key],
                record,
                sort_key_fn=sort_key_fn,
                max_records=max_records_per_uid,
                record_counter_key=f"{kind}_record_evictions",
                context_label=f"log={kind} session={session_id} uid={record.uid}",
            )
            index.move_to_end(key)
            return

        recs = [record]
        while len(recs) > max_records_per_uid:
            recs.pop(0)
            self._counters[f"{kind}_record_evictions"] += 1
        index[key] = recs

        while len(index) > max_uids:
            victim_key, evicted_active = self._select_uid_victim(index, exclude_key=key)
            index.pop(victim_key, None)
            self._counters[f"{kind}_uid_evictions"] += 1
            if evicted_active:
                self._counters[f"{kind}_active_uid_evictions"] += 1
                self._warnings.append(
                    f"active_flow_enrichment_evicted log={kind} session={victim_key[0]} uid={victim_key[1]}"
                )

    def ingest_enrichment(
        self,
        record: ParsedZeekRecord,
        *,
        capture_session_id: str = "default",
    ) -> None:
        """Deep-copy and index dns, ssl, quic, or x509 records within session-scoped bounds."""
        stored = record.model_copy(deep=True)
        self._update_observed_ts(stored.ts_utc)
        if isinstance(stored, ParsedConnRecord):
            return

        seen_key = (capture_session_id, stored.dedup_key)
        if seen_key in self._seen_enrichment_keys:
            self._counters["duplicate_enrichments_skipped"] += 1
            return

        self._seen_enrichment_keys[seen_key] = None
        if len(self._seen_enrichment_keys) > self.config.max_seen_enrichment_keys:
            self._seen_enrichment_keys.popitem(last=False)
            self._counters["seen_enrichment_key_evictions"] += 1

        if isinstance(stored, ParsedDnsRecord):
            self._store_uid_enrichment(
                self._dns_by_uid,
                stored,
                session_id=capture_session_id,
                kind="dns",
                max_uids=self.config.max_dns_uids,
                max_records_per_uid=self.config.max_dns_records_per_uid,
                sort_key_fn=_dns_sort_key,
            )
        elif isinstance(stored, ParsedSslRecord):
            self._store_uid_enrichment(
                self._ssl_by_uid,
                stored,
                session_id=capture_session_id,
                kind="ssl",
                max_uids=self.config.max_ssl_uids,
                max_records_per_uid=self.config.max_ssl_records_per_uid,
                sort_key_fn=_rec_sort_key,
            )
        elif isinstance(stored, ParsedQuicRecord):
            self._store_uid_enrichment(
                self._quic_by_uid,
                stored,
                session_id=capture_session_id,
                kind="quic",
                max_uids=self.config.max_quic_uids,
                max_records_per_uid=self.config.max_quic_records_per_uid,
                sort_key_fn=_rec_sort_key,
            )
        elif isinstance(stored, ParsedX509Record):
            fp = stored.fingerprint
            fp_key: SessionKey = (capture_session_id, fp)
            if fp_key in self._x509_by_fp:
                self._append_bounded_records(
                    self._x509_by_fp[fp_key],
                    stored,
                    sort_key_fn=_rec_sort_key,
                    max_records=self.config.max_x509_records_per_fp,
                    record_counter_key="x509_record_evictions",
                    context_label=f"log=x509 session={capture_session_id} fp={fp}",
                )
                self._x509_by_fp.move_to_end(fp_key)
            else:
                self._x509_by_fp[fp_key] = [stored]
                if len(self._x509_by_fp) > self.config.max_x509_fingerprints:
                    self._x509_by_fp.popitem(last=False)
                    self._counters["x509_evictions"] += 1

            # Audit late X.509 arrival matching emitted flows in the same session without mutating them.
            associated_uids = sorted(self._leaf_fp_to_uids.get(fp_key, ()))
            for flow_uid in associated_uids:
                assoc_key: LeafAssocKey = (capture_session_id, fp, flow_uid)
                if assoc_key not in self._emitted_leaf_assoc:
                    continue
                was_enriched = self._emitted_leaf_assoc[assoc_key]
                self._emitted_leaf_assoc.move_to_end(assoc_key)
                self._record_late_enrichment(
                    "late_enrichment log=x509 "
                    f"session={capture_session_id} flow_uid={flow_uid} fingerprint={fp} "
                    f"was_enriched={str(was_enriched).lower()} ts={stored.ts_utc.isoformat()}"
                )

    def normalize_batch(
        self,
        records: Iterable[ParsedZeekRecord] | ZeekPollBatch,
        *,
        t_predict_utc: datetime | None = None,
        capture_session_id: str = "default",
        telemetry_origin: str | None = None,
    ) -> list[NormalizedZeekFlow]:
        """Index enrichment rows in the batch, then deterministically normalize conn flows."""
        rec_list = list(records.records if isinstance(records, ZeekPollBatch) else records)

        for rec in rec_list:
            if not isinstance(rec, ParsedConnRecord):
                self.ingest_enrichment(rec, capture_session_id=capture_session_id)

        normalized: list[NormalizedZeekFlow] = []
        for rec in rec_list:
            if isinstance(rec, ParsedConnRecord):
                flow = self.normalize_conn(
                    rec,
                    t_predict_utc=t_predict_utc,
                    capture_session_id=capture_session_id,
                    telemetry_origin=telemetry_origin,
                )
                if flow is not None:
                    normalized.append(flow)
        return normalized

    def normalize_conn(
        self,
        conn: ParsedConnRecord,
        *,
        t_predict_utc: datetime | None = None,
        capture_session_id: str = "default",
        telemetry_origin: str | None = None,
    ) -> NormalizedZeekFlow | None:
        """Normalize a single conn.log record into an immutable zeek_v1 flow copy."""
        conn_copy = conn.model_copy(deep=True)
        self._update_observed_ts(conn_copy.ts_utc)
        flow_key: SessionKey = (capture_session_id, conn_copy.uid)
        if flow_key in self._emitted_uids:
            self._counters["duplicate_flows_skipped"] += 1
            return None

        t_pred = _normalize_utc(t_predict_utc)
        t_ing = _normalize_utc(conn_copy.stamp.t_ingest_utc)
        if conn_copy.stamp.ingestion_mode == "collector_ingest" and t_ing is not None and t_pred is not None:
            if t_pred < t_ing:
                raise ValueError(
                    f"Invalid prediction chronology for flow {conn_copy.uid}: "
                    f"t_predict_utc ({t_pred.isoformat()}) cannot be earlier than "
                    f"t_ingest_utc ({t_ing.isoformat()})."
                )

        causal_verified = (conn_copy.stamp.ingestion_mode == "collector_ingest") and (t_ing is not None)
        cutoff_utc = (t_pred if t_pred is not None else t_ing) if causal_verified else None

        if conn_copy.duration is not None:
            t_close_est_utc: datetime | None = conn_copy.ts_utc + timedelta(seconds=conn_copy.duration)
            t_close_status: CloseEstimateStatus = "observed_end"
        else:
            t_close_est_utc = None
            t_close_status = "unknown_null_duration"

        if causal_verified:
            emission_quality: EmissionTimeQuality = "collector_ingest"
        elif conn_copy.duration is not None:
            emission_quality = "estimated"
        else:
            emission_quality = "unknown"

        origin = telemetry_origin or (
            "zeek_live" if conn_copy.stamp.ingestion_mode == "collector_ingest" else "zeek_historical"
        )

        # Core connection normalization
        raw_proto = conn_copy.proto.strip().lower() if conn_copy.proto else ""
        proto = raw_proto if raw_proto in {"tcp", "udp", "icmp"} else "other"

        service_clean = (
            conn_copy.service.strip() if conn_copy.service and conn_copy.service.strip() else None
        )
        conn_state_clean = (
            conn_copy.conn_state.strip()
            if conn_copy.conn_state and conn_copy.conn_state.strip()
            else "UNKNOWN"
        )

        has_history = conn_copy.history is not None
        if has_history:
            assert conn_copy.history is not None
            history_len: int | None = len(conn_copy.history)
            hist_lower = conn_copy.history.lower()
            hist_has_syn: bool | None = "s" in hist_lower
            hist_has_rst: bool | None = "r" in hist_lower
            hist_has_data: bool | None = "d" in hist_lower
        else:
            history_len = None
            hist_has_syn = None
            hist_has_rst = None
            hist_has_data = None

        orig_bytes_per_pkt = (
            (conn_copy.orig_ip_bytes / conn_copy.orig_pkts)
            if (conn_copy.orig_ip_bytes is not None and conn_copy.orig_pkts is not None and conn_copy.orig_pkts > 0)
            else None
        )
        resp_to_orig_pkt_ratio = (
            (conn_copy.resp_pkts / conn_copy.orig_pkts)
            if (conn_copy.resp_pkts is not None and conn_copy.orig_pkts is not None and conn_copy.orig_pkts > 0)
            else None
        )
        resp_to_orig_ip_byte_ratio = (
            (conn_copy.resp_ip_bytes / conn_copy.orig_ip_bytes)
            if (conn_copy.resp_ip_bytes is not None and conn_copy.orig_ip_bytes is not None and conn_copy.orig_ip_bytes > 0)
            else None
        )

        # Session-scoped deterministic per-UID DNS aggregation
        dns_eligible, dns_late = _partition_by_causality(
            self._dns_by_uid.get(flow_key, []), cutoff_utc, causal_verified
        )
        dns_sorted = sorted(dns_eligible, key=_dns_sort_key)
        dns_feats = self._aggregate_dns(dns_sorted)

        # Session-scoped deterministic SSL & QUIC selection
        ssl_eligible, ssl_late = _partition_by_causality(
            self._ssl_by_uid.get(flow_key, []), cutoff_utc, causal_verified
        )
        ssl_rec = max(ssl_eligible, key=_rec_sort_key) if ssl_eligible else None

        quic_eligible, quic_late = _partition_by_causality(
            self._quic_by_uid.get(flow_key, []), cutoff_utc, causal_verified
        )
        quic_rec = max(quic_eligible, key=_rec_sort_key) if quic_eligible else None

        # Session-scoped X.509 structural vs. causal join
        x509_fingerprint_matched = False
        x509_causal_eligible: bool | None = None
        x509_excluded_late = False
        x509_rec: ParsedX509Record | None = None
        leaf_fp: str | None = None

        if ssl_rec is not None and ssl_rec.cert_chain_fps:
            leaf_fp = ssl_rec.cert_chain_fps[0]
            fp_key: SessionKey = (capture_session_id, leaf_fp)
            x509_candidates = list(self._x509_by_fp.get(fp_key, []))
            if x509_candidates:
                x509_fingerprint_matched = True
                self._x509_by_fp.move_to_end(fp_key)
                x509_eligible_list, _ = _partition_by_causality(
                    x509_candidates, cutoff_utc, causal_verified
                )
                if x509_eligible_list:
                    x509_rec = max(x509_eligible_list, key=_rec_sort_key)
                    x509_causal_eligible = True if causal_verified else None
                else:
                    x509_causal_eligible = False
                    x509_excluded_late = True

        x509_enriched = x509_rec is not None
        x509_valid_days: float | None = None
        x509_san_count: int | None = None
        x509_key_length: int | None = None
        x509_key_type = "none"
        x509_is_expired: bool | None = None

        if x509_rec is not None:
            assert ssl_rec is not None
            if x509_rec.not_valid_before is not None and x509_rec.not_valid_after is not None:
                x509_valid_days = (x509_rec.not_valid_after - x509_rec.not_valid_before) / 86400.0
                ssl_epoch = ssl_rec.ts_utc.timestamp()
                x509_is_expired = (
                    ssl_epoch < x509_rec.not_valid_before or ssl_epoch > x509_rec.not_valid_after
                )
            x509_san_count = len(x509_rec.san_dns) if x509_rec.san_dns is not None else None
            x509_key_length = x509_rec.key_length
            x509_key_type = (
                x509_rec.key_type.strip()
                if x509_rec.key_type and x509_rec.key_type.strip()
                else "unknown"
            )

        tls_cert_visible = bool(ssl_rec is not None and ssl_rec.cert_chain_fps)
        flow_features = ZeekFlowFeatures(
            proto=proto,
            ip_proto=conn_copy.ip_proto if conn_copy.ip_proto is not None else -1,
            dst_port=conn_copy.resp_port if conn_copy.resp_port is not None else -1,
            dst_port_bucket=_port_bucket(conn_copy.resp_port, is_origin=False),
            orig_port_bucket=_port_bucket(conn_copy.orig_port, is_origin=True),
            service=service_clean if service_clean is not None else "unknown",
            service_identified=service_clean is not None,
            conn_state=conn_state_clean,
            has_history=has_history,
            history_len=history_len,
            hist_has_syn=hist_has_syn,
            hist_has_rst=hist_has_rst,
            hist_has_data=hist_has_data,
            local_orig=conn_copy.local_orig,
            local_resp=conn_copy.local_resp,
            duration_sec=conn_copy.duration,
            duration_missing=conn_copy.duration is None,
            orig_payload_bytes=conn_copy.orig_bytes,
            resp_payload_bytes=conn_copy.resp_bytes,
            conn_payload_telemetry_missing=(conn_copy.orig_bytes is None or conn_copy.resp_bytes is None),
            orig_ip_bytes=conn_copy.orig_ip_bytes,
            resp_ip_bytes=conn_copy.resp_ip_bytes,
            orig_pkts=conn_copy.orig_pkts,
            resp_pkts=conn_copy.resp_pkts,
            orig_bytes_per_pkt=orig_bytes_per_pkt,
            resp_to_orig_pkt_ratio=resp_to_orig_pkt_ratio,
            resp_to_orig_ip_byte_ratio=resp_to_orig_ip_byte_ratio,
            missed_bytes=conn_copy.missed_bytes,
            **dns_feats,
            has_ssl_enrichment=ssl_rec is not None,
            tls_version=(
                "none"
                if ssl_rec is None
                else (ssl_rec.version.strip() if ssl_rec.version and ssl_rec.version.strip() else "unknown")
            ),
            tls_established=ssl_rec.established if ssl_rec is not None else None,
            tls_resumed=ssl_rec.resumed if ssl_rec is not None else None,
            tls_has_sni=(bool(ssl_rec.server_name) if ssl_rec is not None else None),
            tls_cert_visible=tls_cert_visible,
            tls_sni_matches_cert=ssl_rec.sni_matches_cert if ssl_rec is not None else None,
            tls_sni_check_missing=(ssl_rec is not None and ssl_rec.sni_matches_cert is None),
            has_quic_enrichment=quic_rec is not None,
            quic_version=(
                "none"
                if quic_rec is None
                else (quic_rec.version.strip() if quic_rec.version and quic_rec.version.strip() else "unknown")
            ),
            quic_alpn=(
                "none"
                if quic_rec is None
                else (
                    quic_rec.client_protocol.strip()
                    if quic_rec.client_protocol and quic_rec.client_protocol.strip()
                    else "unknown"
                )
            ),
            x509_enriched=x509_enriched,
            x509_valid_days=x509_valid_days,
            x509_san_count=x509_san_count,
            x509_key_length=x509_key_length,
            x509_key_type=x509_key_type,
            x509_is_expired=x509_is_expired,
        )

        event = NormalizedZeekFlow(
            schema_version="zeek_v1",
            telemetry_origin=origin,
            event_metadata=ZeekEventMetadata(
                flow_uid=conn_copy.uid,
                ts_utc=conn_copy.ts_utc,
                t_close_est_utc=t_close_est_utc,
                t_close_est_status=t_close_status,
                t_ingest_utc=t_ing,
                emission_time_quality=emission_quality,
                t_predict_utc=t_pred,
                src_ip=conn_copy.src_ip,
                dst_ip=conn_copy.dst_ip,
                capture_session_id=capture_session_id,
                ingest_lag_sec=conn_copy.stamp.ingest_lag_sec,
                clock_skew_detected=conn_copy.stamp.clock_skew_detected,
            ),
            flow_features=flow_features,
            enrichment_audit=EnrichmentAudit(
                causal_availability_verified=causal_verified,
                causal_cutoff_utc=cutoff_utc,
                dns_records_matched=len(dns_sorted),
                dns_records_excluded_late=len(dns_late),
                ssl_records_matched=1 if ssl_rec is not None else 0,
                ssl_records_excluded_late=len(ssl_late),
                quic_records_matched=1 if quic_rec is not None else 0,
                quic_records_excluded_late=len(quic_late),
                x509_fingerprint_matched=x509_fingerprint_matched,
                x509_causal_eligible=x509_causal_eligible,
                x509_excluded_late=x509_excluded_late,
            ),
        )

        # Record session-scoped bounded emitted state and globally bounded leaf associations.
        self._counters["flows_emitted"] += 1
        self._emitted_uids[flow_key] = None
        if len(self._emitted_uids) > self.config.max_emitted_uids:
            evicted_key, _ = self._emitted_uids.popitem(last=False)
            self._counters["emitted_uid_evictions"] += 1
            self._dns_by_uid.pop(evicted_key, None)
            self._ssl_by_uid.pop(evicted_key, None)
            self._quic_by_uid.pop(evicted_key, None)

        self._emitted_flows[flow_key] = event
        if len(self._emitted_flows) > self.config.max_emitted_flows:
            self._emitted_flows.popitem(last=False)
            self._counters["emitted_flow_evictions"] += 1

        if leaf_fp is not None:
            assoc_key: LeafAssocKey = (capture_session_id, leaf_fp, conn_copy.uid)
            fp_sess_key: SessionKey = (capture_session_id, leaf_fp)
            if assoc_key in self._emitted_leaf_assoc:
                self._emitted_leaf_assoc[assoc_key] = x509_enriched
                self._emitted_leaf_assoc.move_to_end(assoc_key)
            else:
                self._emitted_leaf_assoc[assoc_key] = x509_enriched
                self._leaf_fp_to_uids[fp_sess_key].add(conn_copy.uid)
                while len(self._emitted_leaf_assoc) > self.config.max_emitted_leaf_fp_associations:
                    (old_sess, old_fp, old_uid), _ = self._emitted_leaf_assoc.popitem(last=False)
                    old_fp_key = (old_sess, old_fp)
                    uids_set = self._leaf_fp_to_uids.get(old_fp_key)
                    if uids_set is not None:
                        uids_set.discard(old_uid)
                        if not uids_set:
                            self._leaf_fp_to_uids.pop(old_fp_key, None)
                    self._counters["emitted_leaf_assoc_evictions"] += 1

        return event.model_copy(deep=True)

    @staticmethod
    def _aggregate_dns(dns_rows: list[ParsedDnsRecord]) -> dict[str, object]:
        if not dns_rows:
            return {
                "has_dns_enrichment": False,
                "dns_uid_query_count": 0,
                "dns_uid_primary_qtype": "none",
                "dns_uid_distinct_qtypes": 0,
                "dns_uid_unanswered_count": None,
                "dns_uid_unanswered_rate": None,
                "dns_uid_nxdomain_count": None,
                "dns_uid_nxdomain_rate": None,
                "dns_uid_noerror_count": None,
                "dns_uid_answered_query_count": None,
                "dns_uid_mean_answer_count": None,
                "dns_uid_max_answer_count": None,
                "dns_uid_min_ttl": None,
                "dns_uid_ttl_missing": False,
                "dns_uid_mean_rtt_sec": None,
                "dns_uid_rtt_missing": False,
                "dns_uid_mean_query_len": None,
                "dns_uid_mean_query_entropy": None,
                "dns_uid_max_query_entropy": None,
            }

        q_count = len(dns_rows)
        qtypes = [r.qtype_name.strip() for r in dns_rows if r.qtype_name and r.qtype_name.strip()]
        distinct_qtypes = len(set(qtypes))
        if distinct_qtypes == 0:
            primary_qtype = "unknown"
        elif distinct_qtypes > 1:
            primary_qtype = "mixed"
        else:
            primary_qtype = qtypes[0]

        unanswered = sum(1 for r in dns_rows if r.rcode_name is None)
        answered_rows = [r for r in dns_rows if r.rcode_name is not None]
        answered_count = len(answered_rows)
        nxdomain = sum(1 for r in dns_rows if r.rcode_name == "NXDOMAIN")
        noerror = sum(1 for r in dns_rows if r.rcode_name == "NOERROR")

        if answered_count > 0:
            answer_counts = [len(r.answers) if r.answers is not None else 0 for r in answered_rows]
            mean_ans: float | None = sum(answer_counts) / answered_count
            max_ans: int | None = max(answer_counts)
        else:
            mean_ans = None
            max_ans = None

        ttl_vals = [t for r in dns_rows if r.ttls for t in r.ttls]
        min_ttl = min(ttl_vals) if ttl_vals else None

        rtt_vals = [r.rtt for r in dns_rows if r.rtt is not None]
        mean_rtt = (sum(rtt_vals) / len(rtt_vals)) if rtt_vals else None

        queries = [r.query for r in dns_rows if r.query is not None]
        if queries:
            mean_q_len: float | None = sum(len(q) for q in queries) / len(queries)
            entropies = [_shannon_entropy(q) for q in queries]
            mean_q_ent: float | None = sum(entropies) / len(entropies)
            max_q_ent: float | None = max(entropies)
        else:
            mean_q_len = None
            mean_q_ent = None
            max_q_ent = None

        return {
            "has_dns_enrichment": True,
            "dns_uid_query_count": q_count,
            "dns_uid_primary_qtype": primary_qtype,
            "dns_uid_distinct_qtypes": distinct_qtypes,
            "dns_uid_unanswered_count": unanswered,
            "dns_uid_unanswered_rate": unanswered / q_count,
            "dns_uid_nxdomain_count": nxdomain,
            "dns_uid_nxdomain_rate": nxdomain / q_count,
            "dns_uid_noerror_count": noerror,
            "dns_uid_answered_query_count": answered_count,
            "dns_uid_mean_answer_count": mean_ans,
            "dns_uid_max_answer_count": max_ans,
            "dns_uid_min_ttl": min_ttl,
            "dns_uid_ttl_missing": min_ttl is None,
            "dns_uid_mean_rtt_sec": mean_rtt,
            "dns_uid_rtt_missing": mean_rtt is None,
            "dns_uid_mean_query_len": mean_q_len,
            "dns_uid_mean_query_entropy": mean_q_ent,
            "dns_uid_max_query_entropy": max_q_ent,
        }
