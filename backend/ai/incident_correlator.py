"""Deterministic incident correlation grouping SQLite alerts without LLM guesses.

Uses single-worker deployment assumption (`_SYNC_LOCK` serializes correlation in
process) backed by persistent SQLite `ai_sync_state` trigger revisions so
INSERT, UPDATE, and DELETE mutations on `alerts` are detected reliably.
"""

from __future__ import annotations

from datetime import timedelta
import hashlib
import json
import threading
from typing import Any

from backend import db
from backend.ai.context_builder import sanitize_untrusted_text, summarize_policy_state
from backend.ai.schemas import IncidentInvestigationReport, IncidentSummaryItem

CORRELATION_GAP = timedelta(minutes=30)

# Single-worker deployment lock serializing correlation sync checks in-process.
_SYNC_LOCK = threading.Lock()

_SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


def _highest_severity(severities: list[str]) -> str:
    best = "low"
    best_rank = 0
    for sev in severities:
        norm = str(sev or "").strip().lower()
        rank = _SEVERITY_RANK.get(norm, 0)
        if rank > best_rank:
            best_rank = rank
            best = norm
    return best


def _cluster_alerts(alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Group chronological alerts deterministically by (src_ip, attack_category, 30m gap)."""
    grouped_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in alerts:
        key = (str(row["src_ip"]), str(row["attack_type"]))
        grouped_by_pair.setdefault(key, []).append(row)

    clusters: list[dict[str, Any]] = []
    now_iso = db.to_iso(db.utc_now())

    for (src_ip, attack_category), rows in sorted(grouped_by_pair.items()):
        rows_sorted = sorted(rows, key=lambda r: (str(r["ts"]), int(r["id"])))

        current_batch: list[dict[str, Any]] = []
        last_dt = None

        def flush_batch(batch: list[dict[str, Any]], window_idx: int) -> None:
            if not batch:
                return
            first_seen = str(batch[0]["ts"])
            last_seen = str(batch[-1]["ts"])
            first_id = int(batch[0]["id"])
            correlation_key = f"{src_ip}|{attack_category}|{first_seen}|{first_id}"
            digest = hashlib.sha256(correlation_key.encode("utf-8")).hexdigest()[:12]
            inc_id = f"inc-{digest}"

            sources = sorted(
                {
                    str(r.get("detection_source") or "Random Forest")
                    for r in batch
                }
            )
            severity = _highest_severity([str(r.get("severity") or "low") for r in batch])
            alert_ids = [int(r["id"]) for r in batch]
            services = sorted({str(r["service"]) for r in batch if r.get("service")})
            svc_suffix = f" on {', '.join(services[:3])}" if services else ""
            title = (
                f"{attack_category} activity from {src_ip}{svc_suffix} "
                f"({len(alert_ids)} alert{'s' if len(alert_ids) != 1 else ''})"
            )

            clusters.append(
                {
                    "id": inc_id,
                    "correlation_key": correlation_key,
                    "title": title[:200],
                    "src_ip": src_ip,
                    "attack_category": attack_category,
                    "severity": severity,
                    "detection_sources": json.dumps(sources),
                    "alert_ids": json.dumps(alert_ids),
                    "alert_count": len(alert_ids),
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "status": "open",
                    "updated_at": now_iso,
                }
            )

        window_idx = 0
        for row in rows_sorted:
            dt = db.parse_iso(str(row["ts"]))
            if last_dt is not None and (dt - last_dt) > CORRELATION_GAP:
                flush_batch(current_batch, window_idx)
                current_batch = []
                window_idx += 1
            current_batch.append(row)
            last_dt = dt
        flush_batch(current_batch, window_idx)

    return clusters


def sync_and_list_incidents(
    limit: int = 50, force: bool = False
) -> list[IncidentSummaryItem]:
    """Synchronize correlated incidents when persistent SQLite alert revision changes."""
    with _SYNC_LOCK:
        state = db.get_ai_sync_state()
        rev_before = state["alert_revision"]
        needs_sync = (
            force
            or state["alert_revision"] != state["synced_revision"]
            or (state["alert_count"] > 0 and state["incident_count"] == 0)
            or (state["alert_count"] == 0 and state["incident_count"] > 0)
        )

        if needs_sync:
            if state["alert_count"] == 0:
                db.prune_stale_ai_incidents([])
            else:
                raw_alerts = db.get_alerts_with_flow_context(limit=500)
                clusters = _cluster_alerts(raw_alerts)
                active_keys: list[str] = []
                for cluster in clusters:
                    db.upsert_ai_incident(cluster)
                    active_keys.append(cluster["correlation_key"])
                db.prune_stale_ai_incidents(active_keys)
            db.mark_ai_sync_revision(rev_before)

    rows = db.list_ai_incident_rows(limit=limit)
    results: list[IncidentSummaryItem] = []

    for row in rows:
        saved = db.get_ai_investigation("incident", row["id"])
        report_obj: IncidentInvestigationReport | None = None
        if saved is not None:
            try:
                report_obj = IncidentInvestigationReport.model_validate_json(
                    saved["report_json"]
                )
            except Exception:
                report_obj = None

        results.append(
            IncidentSummaryItem(
                id=row["id"],
                correlation_key=row["correlation_key"],
                title=row["title"],
                src_ip=row["src_ip"],
                attack_category=row["attack_category"],
                severity=row["severity"],
                detection_sources=json.loads(row["detection_sources"]),
                alert_ids=json.loads(row["alert_ids"]),
                alert_count=int(row["alert_count"]),
                first_seen=row["first_seen"],
                last_seen=row["last_seen"],
                status="investigated" if row["status"] == "investigated" else "open",
                updated_at=row["updated_at"],
                report=report_obj,
                provider=saved["provider"] if saved else None,
                model=saved["model"] if saved else None,
                investigated_at=saved["updated_at"] if saved else None,
            )
        )
    return results


def get_incident_with_evidence(incident_id: str) -> dict[str, Any] | None:
    """Return a single correlated incident together with bounded SQLite evidence."""
    sync_and_list_incidents(limit=100)
    row = db.get_ai_incident_row(incident_id)
    if row is None:
        return None

    alert_ids: list[int] = json.loads(row["alert_ids"])
    related_alerts = db.get_alerts_by_ids(alert_ids, limit=20)
    recent_flows = db.get_flows_for_ip(row["src_ip"], limit=12)
    policy_context = summarize_policy_state(row["src_ip"])

    saved = db.get_ai_investigation("incident", row["id"])
    report_obj: IncidentInvestigationReport | None = None
    if saved is not None:
        try:
            report_obj = IncidentInvestigationReport.model_validate_json(
                saved["report_json"]
            )
        except Exception:
            report_obj = None

    summary_item = IncidentSummaryItem(
        id=row["id"],
        correlation_key=row["correlation_key"],
        title=row["title"],
        src_ip=row["src_ip"],
        attack_category=row["attack_category"],
        severity=row["severity"],
        detection_sources=json.loads(row["detection_sources"]),
        alert_ids=alert_ids,
        alert_count=int(row["alert_count"]),
        first_seen=row["first_seen"],
        last_seen=row["last_seen"],
        status="investigated" if row["status"] == "investigated" else "open",
        updated_at=row["updated_at"],
        report=report_obj,
        provider=saved["provider"] if saved else None,
        model=saved["model"] if saved else None,
        investigated_at=saved["updated_at"] if saved else None,
    )

    sanitized_alerts = [
        {
            "id": int(a["id"]),
            "flow_id": a.get("flow_id"),
            "ts": a.get("ts"),
            "src_ip": sanitize_untrusted_text(a.get("src_ip"), 64),
            "dst_ip": sanitize_untrusted_text(a.get("dst_ip"), 64) if a.get("dst_ip") else None,
            "protocol_type": sanitize_untrusted_text(a.get("protocol_type"), 32)
            if a.get("protocol_type")
            else None,
            "service": sanitize_untrusted_text(a.get("service"), 64)
            if a.get("service")
            else None,
            "attack_type": sanitize_untrusted_text(a.get("attack_type"), 64),
            "confidence": a.get("confidence"),
            "severity": sanitize_untrusted_text(a.get("severity"), 32),
            "status": sanitize_untrusted_text(a.get("status"), 32),
            "anomaly_score": a.get("anomaly_score"),
            "is_anomalous": bool(a.get("is_anomalous")),
            "detection_status": sanitize_untrusted_text(a.get("detection_status"), 180),
            "detection_source": sanitize_untrusted_text(a.get("detection_source"), 48),
            "detection_reason": sanitize_untrusted_text(a.get("detection_reason"), 240),
        }
        for a in related_alerts
    ]

    sanitized_flows = [
        {
            "id": int(f["id"]),
            "ts": f.get("ts"),
            "src_ip": sanitize_untrusted_text(f.get("src_ip"), 64),
            "dst_ip": sanitize_untrusted_text(f.get("dst_ip"), 64),
            "protocol_type": sanitize_untrusted_text(f.get("protocol_type"), 32),
            "service": sanitize_untrusted_text(f.get("service"), 64),
            "label": sanitize_untrusted_text(f.get("label"), 64),
            "confidence": f.get("confidence"),
            "action": sanitize_untrusted_text(f.get("action"), 48),
            "anomaly_score": f.get("anomaly_score"),
            "is_anomalous": bool(f.get("is_anomalous")),
            "detection_status": sanitize_untrusted_text(f.get("detection_status"), 180),
            "detection_source": sanitize_untrusted_text(f.get("detection_source"), 48),
        }
        for f in recent_flows
    ]

    return {
        "incident": summary_item,
        "related_alerts": sanitized_alerts,
        "related_flows": sanitized_flows,
        "policy_context": policy_context,
        "cached": report_obj is not None,
    }
