"""SQLite database helpers for ThreatLens (standard library sqlite3 only)."""

import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = "data/netguard.db"
ATTACK_TYPES = ("DoS", "Probe", "R2L", "U2R")


def get_db_path() -> Path:
    """Return the configured SQLite database path (defaults to data/netguard.db)."""
    return Path(os.getenv("DB_PATH", DEFAULT_DB_PATH))


def utc_now() -> datetime:
    """Return the current UTC timestamp."""
    return datetime.now(timezone.utc)


def to_iso(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 text (e.g. 2026-12-04T10:15:30Z)."""
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(ts: str) -> datetime:
    """Parse a UTC ISO-8601 string into a timezone-aware datetime."""
    parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def get_connection() -> sqlite3.Connection:
    """Open a new SQLite connection with WAL mode and concurrency timeout."""
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db() -> None:
    """Create the flows, alerts, and blocklist tables and indexes if missing."""
    with get_connection() as conn:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS flows (
                id INTEGER PRIMARY KEY,
                ts TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                protocol_type TEXT,
                service TEXT,
                label TEXT,
                confidence REAL,
                action TEXT,
                latency_ms REAL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY,
                flow_id INTEGER,
                ts TEXT,
                src_ip TEXT,
                attack_type TEXT,
                confidence REAL,
                severity TEXT,
                status TEXT DEFAULT 'new'
            );

            CREATE TABLE IF NOT EXISTS blocklist (
                id INTEGER PRIMARY KEY,
                ip TEXT,
                reason TEXT,
                blocked_at TEXT,
                expires_at TEXT,
                blocked_by TEXT,
                active INTEGER DEFAULT 1
            );

            CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts);
            CREATE INDEX IF NOT EXISTS idx_flows_src_ip ON flows(src_ip);
            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
            CREATE INDEX IF NOT EXISTS idx_blocklist_ip ON blocklist(ip);
            """
        )


def is_ip_blocked(ip: str, now: datetime | None = None) -> bool:
    """Return True if the IP has an active, non-expired entry in blocklist."""
    current = now or utc_now()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT expires_at FROM blocklist WHERE ip = ? AND active = 1",
            (ip,),
        ).fetchall()
    return any(parse_iso(row["expires_at"]) > current for row in rows)


def get_active_blocks(now: datetime | None = None) -> list[dict[str, Any]]:
    """Return all active, non-expired blocks newest first."""
    current = now or utc_now()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM blocklist WHERE active = 1 ORDER BY id DESC"
        ).fetchall()
    return [dict(row) for row in rows if parse_iso(row["expires_at"]) > current]


def add_block(
    ip: str,
    reason: str,
    minutes: int,
    blocked_by: str,
    now: datetime | None = None,
) -> tuple[dict[str, Any], bool]:
    """Create a temporary block if the IP is not already actively blocked.

    Returns (block_dict, created_new) without creating duplicate active blocks.
    """
    current = now or utc_now()
    with get_connection() as conn:
        existing_rows = conn.execute(
            "SELECT * FROM blocklist WHERE ip = ? AND active = 1 ORDER BY id DESC",
            (ip,),
        ).fetchall()
        for row in existing_rows:
            if parse_iso(row["expires_at"]) > current:
                return dict(row), False

        blocked_at = to_iso(current)
        expires_at = to_iso(current + timedelta(minutes=minutes))
        cur = conn.execute(
            """
            INSERT INTO blocklist (ip, reason, blocked_at, expires_at, blocked_by, active)
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (ip, reason, blocked_at, expires_at, blocked_by),
        )
        new_row = conn.execute(
            "SELECT * FROM blocklist WHERE id = ?",
            (cur.lastrowid,),
        ).fetchone()
    return dict(new_row), True


def unblock_ip(ip: str) -> int:
    """Deactivate all active blocklist entries for an IP; return count updated."""
    with get_connection() as conn:
        cur = conn.execute(
            "UPDATE blocklist SET active = 0 WHERE ip = ? AND active = 1",
            (ip,),
        )
        return cur.rowcount


def record_flow(
    ts: str,
    src_ip: str,
    dst_ip: str,
    protocol_type: str,
    service: str,
    label: str | None,
    confidence: float | None,
    action: str,
    latency_ms: float,
) -> int:
    """Insert a classified or dropped flow record and return its id."""
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO flows (
                ts, src_ip, dst_ip, protocol_type, service,
                label, confidence, action, latency_ms
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                src_ip,
                dst_ip,
                protocol_type,
                service,
                label,
                confidence,
                action,
                latency_ms,
            ),
        )
        return int(cur.lastrowid)


def record_alert(
    flow_id: int,
    ts: str,
    src_ip: str,
    attack_type: str,
    confidence: float,
    severity: str,
) -> int:
    """Insert an alert record and return its id."""
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO alerts (flow_id, ts, src_ip, attack_type, confidence, severity, status)
            VALUES (?, ?, ?, ?, ?, ?, 'new')
            """,
            (flow_id, ts, src_ip, attack_type, confidence, severity),
        )
        return int(cur.lastrowid)


def get_alerts(limit: int = 50, attack_type: str | None = None) -> list[dict[str, Any]]:
    """Return alerts newest first, optionally filtered by attack_type."""
    with get_connection() as conn:
        if attack_type:
            rows = conn.execute(
                """
                SELECT * FROM alerts
                WHERE attack_type = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (attack_type, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM alerts ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
    return [dict(row) for row in rows]


def get_stats(now: datetime | None = None) -> dict[str, Any]:
    """Compute dashboard summary statistics from SQLite."""
    current = now or utc_now()
    cutoff = current - timedelta(minutes=30)

    with get_connection() as conn:
        total_flows = int(conn.execute("SELECT COUNT(*) FROM flows").fetchone()[0])
        total_attacks = int(
            conn.execute(
                "SELECT COUNT(*) FROM flows WHERE label IS NOT NULL AND label != 'Normal'"
            ).fetchone()[0]
        )
        dropped_by_blocklist = int(
            conn.execute(
                "SELECT COUNT(*) FROM flows WHERE action = 'dropped_blocked_ip'"
            ).fetchone()[0]
        )
        avg_latency = float(
            conn.execute("SELECT COALESCE(AVG(latency_ms), 0.0) FROM flows").fetchone()[0]
        )

        attacks_by_type = {attack: 0 for attack in ATTACK_TYPES}
        type_rows = conn.execute(
            """
            SELECT label, COUNT(*) AS cnt
            FROM flows
            WHERE label IN ('DoS', 'Probe', 'R2L', 'U2R')
            GROUP BY label
            """
        ).fetchall()
        for row in type_rows:
            attacks_by_type[row["label"]] = int(row["cnt"])

        recent_rows = conn.execute(
            "SELECT ts, label FROM flows WHERE ts >= ? ORDER BY ts ASC",
            (to_iso(cutoff),),
        ).fetchall()

        top_ip_rows = conn.execute(
            """
            SELECT src_ip, COUNT(*) AS cnt
            FROM flows
            WHERE label IS NOT NULL AND label != 'Normal'
            GROUP BY src_ip
            ORDER BY cnt DESC, src_ip ASC
            LIMIT 5
            """
        ).fetchall()

    # Group last-30-minute flows into chronological HH:MM buckets.
    buckets: dict[str, dict[str, int]] = {}
    for row in recent_rows:
        dt = parse_iso(row["ts"])
        if dt < cutoff:
            continue
        sort_key = dt.strftime("%Y-%m-%d %H:%M")
        if sort_key not in buckets:
            buckets[sort_key] = {"minute": dt.strftime("%H:%M"), "normal": 0, "attack": 0}
        if row["label"] == "Normal":
            buckets[sort_key]["normal"] += 1
        elif row["label"] in ATTACK_TYPES:
            buckets[sort_key]["attack"] += 1

    flows_per_minute = [buckets[key] for key in sorted(buckets.keys())]
    top_source_ips = [
        {"ip": row["src_ip"], "count": int(row["cnt"])} for row in top_ip_rows
    ]
    active_blocks = len(get_active_blocks(now=current))

    return {
        "total_flows": total_flows,
        "total_attacks": total_attacks,
        "dropped_by_blocklist": dropped_by_blocklist,
        "active_blocks": active_blocks,
        "attacks_by_type": attacks_by_type,
        "flows_per_minute": flows_per_minute,
        "top_source_ips": top_source_ips,
        "avg_latency_ms": round(avg_latency, 4),
    }


def reset_all() -> None:
    """Clear all demo data from flows, alerts, and blocklist."""
    with get_connection() as conn:
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM blocklist")
        conn.execute("DELETE FROM flows")
