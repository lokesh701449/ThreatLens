"""Controlled, read-only, bounded SQLite evidence builders for ThreatLens AI."""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from backend import db

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_IP_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9:.])([0-9A-Fa-f:.]{3,45})(?![A-Za-z0-9:.])")


def sanitize_untrusted_text(value: Any, max_len: int = 240) -> str:
    """Sanitize and bound untrusted network/database strings before prompt inclusion."""
    if value is None:
        return ""
    text = str(value)
    text = _CONTROL_CHARS_RE.sub(" ", text)
    text = text.replace("```", "'''").replace("\r", " ").replace("\n", " ")
    text = " ".join(text.split())
    if len(text) > max_len:
        return text[: max_len - 3] + "..."
    return text


def summarize_policy_state(ip: str) -> dict[str, Any]:
    """Summarize effective Traffic Controls policy state and precedence for an IP."""
    state = db.get_effective_ip_policy_state(ip)
    manual_block = state.get("manual_block")
    auto_block = state.get("auto_block")
    allowlist = state.get("allowlist")
    monitor = state.get("monitor")

    active_policies: list[str] = []
    if manual_block:
        active_policies.append("manual_block")
    if auto_block:
        active_policies.append("auto_block")
    if allowlist:
        active_policies.append("allowlist")
    if monitor:
        active_policies.append("monitor_only")

    if manual_block and allowlist:
        effective = (
            "Manual Block overrides active Allowlist (Precedence Rule 1 > Rule 2)."
        )
    elif manual_block:
        effective = "Blocked by Manual Administrator Policy (Precedence Rule 1)."
    elif allowlist:
        effective = (
            "Explicit Allowlist active: overrides automatic ML blocking/flagging (Precedence Rule 2)."
        )
    elif auto_block:
        effective = "Automatic ML Block active (Precedence Rule 3)."
    else:
        effective = "Default ML hybrid evaluation applies (Precedence Rule 4)."

    if monitor:
        effective += " Monitor-only observation flag is also active (non-blocking)."

    audit_rows = db.get_policy_audit_for_ip(ip, limit=6)

    return {
        "ip": sanitize_untrusted_text(ip, 64),
        "active_policies": active_policies,
        "effective_precedence_summary": effective,
        "manual_block": (
            {
                "reason": sanitize_untrusted_text(manual_block.get("reason")),
                "blocked_at": manual_block.get("blocked_at"),
                "expires_at": manual_block.get("expires_at") or "Permanent",
            }
            if manual_block
            else None
        ),
        "auto_block": (
            {
                "reason": sanitize_untrusted_text(auto_block.get("reason")),
                "blocked_at": auto_block.get("blocked_at"),
                "expires_at": auto_block.get("expires_at") or "Permanent",
            }
            if auto_block
            else None
        ),
        "allowlist": (
            {
                "reason": sanitize_untrusted_text(allowlist.get("reason")),
                "created_at": allowlist.get("created_at"),
                "expires_at": allowlist.get("expires_at") or "Permanent",
            }
            if allowlist
            else None
        ),
        "monitor_only": (
            {
                "reason": sanitize_untrusted_text(monitor.get("reason")),
                "created_at": monitor.get("created_at"),
                "expires_at": monitor.get("expires_at") or "Permanent",
            }
            if monitor
            else None
        ),
        "recent_policy_audit": [
            {
                "action_type": sanitize_untrusted_text(row.get("action_type"), 48),
                "reason": sanitize_untrusted_text(row.get("reason")),
                "created_at": row.get("created_at"),
                "expires_at": row.get("expires_at") or "Permanent",
                "source": sanitize_untrusted_text(row.get("source"), 32),
            }
            for row in audit_rows
        ],
    }


def _sanitize_alert_row(row: dict[str, Any]) -> dict[str, Any]:
    """Return bounded, sanitized alert fields safe for prompt serialization."""
    return {
        "id": int(row["id"]),
        "flow_id": row.get("flow_id"),
        "ts": row.get("ts"),
        "src_ip": sanitize_untrusted_text(row.get("src_ip"), 64),
        "dst_ip": sanitize_untrusted_text(row.get("dst_ip"), 64) if row.get("dst_ip") else None,
        "protocol_type": sanitize_untrusted_text(row.get("protocol_type"), 32)
        if row.get("protocol_type")
        else None,
        "service": sanitize_untrusted_text(row.get("service"), 64)
        if row.get("service")
        else None,
        "attack_type": sanitize_untrusted_text(row.get("attack_type"), 64),
        "confidence": row.get("confidence"),
        "severity": sanitize_untrusted_text(row.get("severity"), 32),
        "status": sanitize_untrusted_text(row.get("status"), 32),
        "anomaly_score": row.get("anomaly_score"),
        "is_anomalous": bool(row.get("is_anomalous")),
        "detection_status": sanitize_untrusted_text(row.get("detection_status"), 180),
        "detection_source": sanitize_untrusted_text(row.get("detection_source"), 48),
        "detection_reason": sanitize_untrusted_text(row.get("detection_reason"), 240),
    }


def build_alert_context(alert_id: int) -> dict[str, Any] | None:
    """Retrieve bounded alert, associated flow, related alerts, and IP policy evidence."""
    alert = db.get_alert_by_id(alert_id)
    if alert is None:
        return None

    flow = (
        db.get_flow_by_id(int(alert["flow_id"]))
        if alert.get("flow_id") is not None
        else None
    )
    related_raw = db.get_related_alerts(
        exclude_alert_id=int(alert["id"]),
        src_ip=str(alert["src_ip"]),
        attack_type=str(alert["attack_type"]),
        limit=8,
    )
    policy_context = summarize_policy_state(str(alert["src_ip"]))

    flow_summary = (
        {
            "id": int(flow["id"]),
            "ts": flow.get("ts"),
            "src_ip": sanitize_untrusted_text(flow.get("src_ip"), 64),
            "dst_ip": sanitize_untrusted_text(flow.get("dst_ip"), 64),
            "protocol_type": sanitize_untrusted_text(flow.get("protocol_type"), 32),
            "service": sanitize_untrusted_text(flow.get("service"), 64),
            "label": sanitize_untrusted_text(flow.get("label"), 64),
            "confidence": flow.get("confidence"),
            "action": sanitize_untrusted_text(flow.get("action"), 48),
            "latency_ms": flow.get("latency_ms"),
            "anomaly_score": flow.get("anomaly_score"),
            "is_anomalous": bool(flow.get("is_anomalous")),
            "detection_status": sanitize_untrusted_text(flow.get("detection_status"), 180),
            "detection_source": sanitize_untrusted_text(flow.get("detection_source"), 48),
            "detection_reason": sanitize_untrusted_text(flow.get("detection_reason"), 240),
        }
        if flow is not None
        else None
    )

    return {
        "dataset_context": "NSL-KDD dataset replay; SQLite simulated blocking (no host firewall edits).",
        "alert": _sanitize_alert_row(alert),
        "associated_flow": flow_summary,
        "associated_flow_missing": flow is None,
        "policy_context": policy_context,
        "related_alerts": [_sanitize_alert_row(r) for r in related_raw],
    }


def extract_ips_from_question(question: str) -> list[str]:
    """Safely extract up to 3 valid IPv4/IPv6 addresses from a natural-language question."""
    found: list[str] = []
    for candidate in _IP_TOKEN_RE.findall(question):
        try:
            normalized = str(ipaddress.ip_address(candidate))
        except ValueError:
            continue
        if normalized not in found:
            found.append(normalized)
        if len(found) >= 3:
            break
    return found


def build_chat_context(question: str) -> dict[str, Any]:
    """Construct controlled, read-only, bounded SQLite evidence for AI Security Chat."""
    stats = db.get_stats()
    hybrid = db.get_hybrid_stats()
    controls = db.get_traffic_controls_state()
    latest_alerts = db.get_alerts(limit=10)
    incidents = db.list_ai_incident_rows(limit=10)

    active_blocks = [
        {
            "ip": sanitize_untrusted_text(p["ip"], 64),
            "source": sanitize_untrusted_text(p["source"], 32),
            "reason": sanitize_untrusted_text(p["reason"]),
            "expires_at": p["expires_at"] or "Permanent",
            "has_conflict": bool(p["has_conflict"]),
        }
        for p in controls["active_policies"]
        if p["policy_type"] == "block"
    ][:12]

    active_allowlist = [
        {
            "ip": sanitize_untrusted_text(p["ip"], 64),
            "reason": sanitize_untrusted_text(p["reason"]),
            "expires_at": p["expires_at"] or "Permanent",
            "has_conflict": bool(p["has_conflict"]),
            "conflict_detail": sanitize_untrusted_text(p.get("conflict_detail")),
        }
        for p in controls["active_policies"]
        if p["policy_type"] == "allowlist"
    ][:12]

    monitored_ips = [
        {
            "ip": sanitize_untrusted_text(m["ip"], 64),
            "reason": sanitize_untrusted_text(m["reason"]),
            "total_flows": m["total_flows"],
            "normal_flows": m["normal_flows"],
            "attack_flows": m["attack_flows"],
            "anomalous_flows": m["anomalous_flows"],
            "last_seen": m["last_seen"],
        }
        for m in controls["monitored_stats"]
    ][:12]

    recent_audit = [
        {
            "ip": sanitize_untrusted_text(a["ip"], 64),
            "action_type": sanitize_untrusted_text(a["action_type"], 48),
            "reason": sanitize_untrusted_text(a.get("reason")),
            "created_at": a.get("created_at"),
            "expires_at": a.get("expires_at") or "Permanent",
            "source": sanitize_untrusted_text(a.get("source"), 32),
        }
        for a in controls["audit_history"][:12]
    ]

    mentioned_ips = extract_ips_from_question(question)
    ip_deep_dives: list[dict[str, Any]] = []
    for ip in mentioned_ips:
        ip_alerts = db.get_alerts_for_ip(ip, limit=8)
        ip_flows = db.get_flows_for_ip(ip, limit=8)
        ip_deep_dives.append(
            {
                "ip": ip,
                "policy_state": summarize_policy_state(ip),
                "recent_alerts": [_sanitize_alert_row(a) for a in ip_alerts],
                "recent_flows": [
                    {
                        "id": int(f["id"]),
                        "ts": f.get("ts"),
                        "dst_ip": sanitize_untrusted_text(f.get("dst_ip"), 64),
                        "protocol_type": sanitize_untrusted_text(f.get("protocol_type"), 32),
                        "service": sanitize_untrusted_text(f.get("service"), 64),
                        "label": sanitize_untrusted_text(f.get("label"), 64),
                        "confidence": f.get("confidence"),
                        "action": sanitize_untrusted_text(f.get("action"), 48),
                        "anomaly_score": f.get("anomaly_score"),
                        "is_anomalous": bool(f.get("is_anomalous")),
                        "detection_source": sanitize_untrusted_text(f.get("detection_source"), 48),
                        "detection_reason": sanitize_untrusted_text(f.get("detection_reason"), 200),
                    }
                    for f in ip_flows
                ],
            }
        )

    lower_q = question.lower()
    category_alerts: dict[str, list[dict[str, Any]]] = {}
    for category, token in (
        ("DoS", "dos"),
        ("Probe", "probe"),
        ("R2L", "r2l"),
        ("U2R", "u2r"),
        ("Suspicious Anomaly", "anomal"),
    ):
        if token in lower_q:
            rows = db.get_alerts(limit=8, attack_type=category)
            category_alerts[category] = [_sanitize_alert_row(r) for r in rows]

    return {
        "system_environment": {
            "telemetry_source": "NSL-KDD replay simulator (not live packet capture)",
            "enforcement_model": "SQLite simulated blocklist/allowlist/monitor policies (no OS firewall modifications)",
            "detection_architecture": {
                "random_forest": "Primary 5-class classifier (Normal, DoS, Probe, R2L, U2R); BLOCK_THRESHOLD=0.95, FLAG_THRESHOLD=0.70.",
                "autoencoder": "Secondary unsupervised anomaly detector trained on Normal NSL-KDD traffic; flags MSE > p97.5 threshold as Suspicious Anomaly without auto-blocking.",
                "policy_precedence": "1. Manual Block > 2. Explicit Allowlist > 3. Automatic ML Decision > 4. Default. Monitor-only is an observation flag.",
            },
        },
        "global_stats": {
            "total_flows": stats["total_flows"],
            "total_attacks": stats["total_attacks"],
            "dropped_by_blocklist": stats["dropped_by_blocklist"],
            "active_blocks": stats["active_blocks"],
            "attacks_by_type": stats["attacks_by_type"],
            "top_source_ips": stats["top_source_ips"],
            "avg_latency_ms": stats["avg_latency_ms"],
        },
        "hybrid_detection_counts": hybrid,
        "traffic_controls_summary": controls["summary"],
        "active_blocks": active_blocks,
        "active_allowlist": active_allowlist,
        "monitored_ips": monitored_ips,
        "recent_policy_audit": recent_audit,
        "latest_alerts": [_sanitize_alert_row(r) for r in latest_alerts],
        "recent_correlated_incidents": [
            {
                "id": inc["id"],
                "title": sanitize_untrusted_text(inc["title"], 160),
                "src_ip": sanitize_untrusted_text(inc["src_ip"], 64),
                "attack_category": sanitize_untrusted_text(inc["attack_category"], 64),
                "severity": sanitize_untrusted_text(inc["severity"], 32),
                "alert_count": inc["alert_count"],
                "first_seen": inc["first_seen"],
                "last_seen": inc["last_seen"],
                "status": inc["status"],
            }
            for inc in incidents
        ],
        "mentioned_ip_details": ip_deep_dives,
        "filtered_category_alerts": category_alerts,
    }
