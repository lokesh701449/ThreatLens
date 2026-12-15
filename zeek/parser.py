"""Zeek JSON log line parsers for conn, dns, ssl, quic, and x509.

Preserves omitted/null telemetry strictly as None and rejects non-finite values.
"""

from datetime import datetime, timezone
import hashlib
import json
import math
from typing import Any

from zeek.schemas import (
    IngestionMode,
    IngestionStamp,
    ParsedConnRecord,
    ParsedDnsRecord,
    ParsedQuicRecord,
    ParsedSslRecord,
    ParsedX509Record,
    ParsedZeekRecord,
    ZeekLogType,
)


def parse_zeek_timestamp(value: Any) -> datetime:
    """Parse a Zeek Unix epoch number or ISO-8601 string into UTC datetime."""
    if isinstance(value, bool):
        raise ValueError("Zeek timestamp cannot be a boolean.")
    if isinstance(value, (int, float)):
        num = float(value)
        if not math.isfinite(num):
            raise ValueError("Zeek timestamp must be finite.")
        return datetime.fromtimestamp(num, tz=timezone.utc)
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            raise ValueError("Zeek timestamp string is empty.")
        try:
            num = float(raw)
        except ValueError:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                return dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        if not math.isfinite(num):
            raise ValueError("Zeek timestamp must be finite.")
        return datetime.fromtimestamp(num, tz=timezone.utc)
    raise ValueError(f"Unsupported Zeek timestamp type: {type(value).__name__}")


def _opt_str(data: dict[str, Any], key: str) -> str | None:
    val = data.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        return str(val)
    return val


def _opt_int(data: dict[str, Any], key: str) -> int | None:
    val = data.get(key)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Expected int for {key}, got {type(val).__name__}")
    if isinstance(val, float) and (not math.isfinite(val) or not val.is_integer()):
        raise ValueError(f"Expected integer value for {key}, got {val!r}")
    return int(val)


def _opt_float(data: dict[str, Any], key: str) -> float | None:
    val = data.get(key)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise ValueError(f"Expected float for {key}, got {type(val).__name__}")
    out = float(val)
    if not math.isfinite(out):
        raise ValueError(f"Non-finite float for {key}: {val!r}")
    return out


def _opt_bool(data: dict[str, Any], key: str) -> bool | None:
    val = data.get(key)
    if val is None:
        return None
    if not isinstance(val, bool):
        raise ValueError(f"Expected bool for {key}, got {type(val).__name__}")
    return val


def _opt_str_list(data: dict[str, Any], key: str) -> list[str] | None:
    val = data.get(key)
    if val is None:
        return None
    if not isinstance(val, list):
        raise ValueError(f"Expected list[str] for {key}, got {type(val).__name__}")
    return [str(item) for item in val]


def _opt_float_list(data: dict[str, Any], key: str) -> list[float] | None:
    val = data.get(key)
    if val is None:
        return None
    if not isinstance(val, list):
        raise ValueError(f"Expected list[float] for {key}, got {type(val).__name__}")
    out: list[float] = []
    for item in val:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ValueError(f"Expected numeric list item for {key}")
        num = float(item)
        if not math.isfinite(num):
            raise ValueError(f"Non-finite number in {key}")
        out.append(num)
    return out


def _req_str(data: dict[str, Any], key: str) -> str:
    val = _opt_str(data, key)
    if not val:
        raise ValueError(f"Missing required field '{key}'")
    return val


def _build_stamp(
    ts_utc: datetime,
    *,
    t_ingest_utc: datetime | None,
    ingestion_mode: IngestionMode,
    source_file: str | None,
    byte_offset: int | None,
) -> IngestionStamp:
    if ingestion_mode == "historical_unrecorded" and t_ingest_utc is not None:
        raise ValueError("historical_unrecorded mode must not carry fabricated t_ingest_utc.")
    if ingestion_mode == "collector_ingest" and t_ingest_utc is None:
        raise ValueError("collector_ingest mode requires an actual collector t_ingest_utc.")

    if t_ingest_utc is not None:
        if t_ingest_utc.tzinfo is None:
            t_ingest_utc = t_ingest_utc.replace(tzinfo=timezone.utc)
        else:
            t_ingest_utc = t_ingest_utc.astimezone(timezone.utc)
        lag = (t_ingest_utc - ts_utc).total_seconds()
        skew = lag < 0.0
    else:
        lag = None
        skew = False

    return IngestionStamp(
        t_ingest_utc=t_ingest_utc,
        ingestion_mode=ingestion_mode,
        source_file=source_file,
        byte_offset=byte_offset,
        ingest_lag_sec=lag,
        clock_skew_detected=skew,
    )


def _compute_dedup_key(log_type: ZeekLogType, raw_data: dict[str, Any]) -> str:
    canonical = json.dumps(raw_data, sort_keys=True, separators=(",", ":"), allow_nan=False)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:24]
    if log_type == "x509":
        primary = str(raw_data.get("fingerprint", ""))
    else:
        primary = str(raw_data.get("uid", ""))
    return f"{log_type}:{primary}:{raw_data.get('ts')}:{digest}"


def parse_zeek_record(
    log_type: ZeekLogType,
    raw: str | dict[str, Any],
    *,
    t_ingest_utc: datetime | None = None,
    ingestion_mode: IngestionMode = "historical_unrecorded",
    source_file: str | None = None,
    byte_offset: int | None = None,
    ingest_seq: int = 0,
) -> ParsedZeekRecord:
    """Parse one Zeek JSON log line or dict into a typed record without filling missing values."""
    if isinstance(raw, str):
        stripped = raw.strip()
        if not stripped:
            raise ValueError("Empty Zeek JSON line.")
        data = json.loads(
            stripped,
            parse_constant=lambda c: (_ for _ in ()).throw(
                ValueError(f"Non-finite JSON constant {c!r} rejected")
            ),
        )
    elif isinstance(raw, dict):
        data = raw
    else:
        raise TypeError(f"Expected str or dict, got {type(raw).__name__}")

    if not isinstance(data, dict):
        raise ValueError("Zeek log line must decode to a JSON object.")

    ts_utc = parse_zeek_timestamp(data.get("ts"))
    stamp = _build_stamp(
        ts_utc,
        t_ingest_utc=t_ingest_utc,
        ingestion_mode=ingestion_mode,
        source_file=source_file,
        byte_offset=byte_offset,
    )
    dedup_key = _compute_dedup_key(log_type, data)
    common = {
        "ts_utc": ts_utc,
        "dedup_key": dedup_key,
        "stamp": stamp,
        "ingest_seq": ingest_seq,
    }

    if log_type == "conn":
        return ParsedConnRecord(
            **common,
            uid=_req_str(data, "uid"),
            src_ip=_req_str(data, "id.orig_h"),
            orig_port=_opt_int(data, "id.orig_p"),
            dst_ip=_req_str(data, "id.resp_h"),
            resp_port=_opt_int(data, "id.resp_p"),
            proto=_opt_str(data, "proto"),
            ip_proto=_opt_int(data, "ip_proto"),
            service=_opt_str(data, "service"),
            conn_state=_opt_str(data, "conn_state"),
            history=_opt_str(data, "history"),
            local_orig=_opt_bool(data, "local_orig"),
            local_resp=_opt_bool(data, "local_resp"),
            duration=_opt_float(data, "duration"),
            orig_bytes=_opt_int(data, "orig_bytes"),
            resp_bytes=_opt_int(data, "resp_bytes"),
            orig_ip_bytes=_opt_int(data, "orig_ip_bytes"),
            resp_ip_bytes=_opt_int(data, "resp_ip_bytes"),
            orig_pkts=_opt_int(data, "orig_pkts"),
            resp_pkts=_opt_int(data, "resp_pkts"),
            missed_bytes=_opt_int(data, "missed_bytes"),
        )

    if log_type == "dns":
        return ParsedDnsRecord(
            **common,
            uid=_req_str(data, "uid"),
            src_ip=_opt_str(data, "id.orig_h"),
            resp_ip=_opt_str(data, "id.resp_h"),
            trans_id=_opt_int(data, "trans_id"),
            query=_opt_str(data, "query"),
            qtype_name=_opt_str(data, "qtype_name"),
            rcode_name=_opt_str(data, "rcode_name"),
            answers=_opt_str_list(data, "answers"),
            ttls=_opt_float_list(data, "TTLs"),
            rtt=_opt_float(data, "rtt"),
            rejected=_opt_bool(data, "rejected"),
        )

    if log_type == "ssl":
        return ParsedSslRecord(
            **common,
            uid=_req_str(data, "uid"),
            src_ip=_opt_str(data, "id.orig_h"),
            resp_ip=_opt_str(data, "id.resp_h"),
            version=_opt_str(data, "version"),
            established=_opt_bool(data, "established"),
            resumed=_opt_bool(data, "resumed"),
            server_name=_opt_str(data, "server_name"),
            cert_chain_fps=_opt_str_list(data, "cert_chain_fps"),
            sni_matches_cert=_opt_bool(data, "sni_matches_cert"),
        )

    if log_type == "quic":
        return ParsedQuicRecord(
            **common,
            uid=_req_str(data, "uid"),
            src_ip=_opt_str(data, "id.orig_h"),
            resp_ip=_opt_str(data, "id.resp_h"),
            version=_opt_str(data, "version"),
            client_protocol=_opt_str(data, "client_protocol"),
            server_name=_opt_str(data, "server_name"),
        )

    if log_type == "x509":
        return ParsedX509Record(
            **common,
            fingerprint=_req_str(data, "fingerprint"),
            not_valid_before=_opt_float(data, "certificate.not_valid_before"),
            not_valid_after=_opt_float(data, "certificate.not_valid_after"),
            san_dns=_opt_str_list(data, "san.dns"),
            key_length=_opt_int(data, "certificate.key_length"),
            key_type=_opt_str(data, "certificate.key_type"),
        )

    raise ValueError(f"Unsupported Zeek log type: {log_type!r}")


parse_zeek_line = parse_zeek_record


def parse_zeek_lines(
    log_type: ZeekLogType,
    lines: list[str] | tuple[str, ...],
    *,
    t_ingest_utc: datetime | None = None,
    ingestion_mode: IngestionMode = "historical_unrecorded",
    source_file: str | None = None,
    start_seq: int = 0,
) -> list[ParsedZeekRecord]:
    """Parse multiple Zeek JSON lines in sequence, skipping blank lines."""
    records: list[ParsedZeekRecord] = []
    seq = start_seq
    for line in lines:
        if not line.strip():
            continue
        records.append(
            parse_zeek_record(
                log_type,
                line,
                t_ingest_utc=t_ingest_utc,
                ingestion_mode=ingestion_mode,
                source_file=source_file,
                ingest_seq=seq,
            )
        )
        seq += 1
    return records
