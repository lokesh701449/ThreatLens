"""SQLite database helpers for ThreatLens (standard library sqlite3 only)."""

import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

DEFAULT_DB_PATH = "data/netguard.db"
ATTACK_TYPES = ("DoS", "Probe", "R2L", "U2R")
POLICY_TYPES = ("block", "allowlist", "monitor")

HYBRID_COLUMNS: list[tuple[str, str]] = [
    ("anomaly_score", "REAL"),
    ("is_anomalous", "INTEGER DEFAULT 0"),
    ("detection_status", "TEXT"),
    ("detection_source", "TEXT"),
    ("detection_reason", "TEXT"),
]


class PolicyConflictError(ValueError):
    """Raised when a requested policy conflicts with an existing manual block."""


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


def is_not_expired(expires_at: str | None, current: datetime) -> bool:
    """Return True if a policy has no expiry (permanent) or expires in the future."""
    if expires_at is None or expires_at == "":
        return True
    return parse_iso(expires_at) > current


def get_connection() -> sqlite3.Connection:
    """Open a new SQLite connection with WAL mode and concurrency timeout."""
    db_path = get_db_path()
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def _ensure_columns(
    conn: sqlite3.Connection, table_name: str, columns: list[tuple[str, str]]
) -> None:
    """Safely add missing columns to existing tables without dropping data."""
    existing = {
        row["name"]
        for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    }
    for col_name, col_type in columns:
        if col_name not in existing:
            conn.execute(
                f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_type}"
            )


def init_db() -> None:
    """Create tables/indexes if missing and apply migration-safe column additions."""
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

            CREATE TABLE IF NOT EXISTS ip_policies (
                id INTEGER PRIMARY KEY,
                ip TEXT NOT NULL,
                policy_type TEXT NOT NULL,
                reason TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                created_by TEXT DEFAULT 'admin',
                active INTEGER DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS policy_audit (
                id INTEGER PRIMARY KEY,
                ip TEXT NOT NULL,
                action_type TEXT NOT NULL,
                reason TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                active INTEGER DEFAULT 1,
                source TEXT DEFAULT 'admin'
            );

            CREATE TABLE IF NOT EXISTS ai_incidents (
                id TEXT PRIMARY KEY,
                correlation_key TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                attack_category TEXT NOT NULL,
                severity TEXT NOT NULL,
                detection_sources TEXT NOT NULL,
                alert_ids TEXT NOT NULL,
                alert_count INTEGER NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ai_investigations (
                id TEXT PRIMARY KEY,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                report_json TEXT NOT NULL,
                provider TEXT NOT NULL,
                model TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'completed',
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                UNIQUE(target_type, target_id)
            );

            CREATE INDEX IF NOT EXISTS idx_flows_ts ON flows(ts);
            CREATE INDEX IF NOT EXISTS idx_flows_src_ip ON flows(src_ip);
            CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
            CREATE INDEX IF NOT EXISTS idx_blocklist_ip ON blocklist(ip);
            CREATE INDEX IF NOT EXISTS idx_ip_policies_ip ON ip_policies(ip);
            CREATE INDEX IF NOT EXISTS idx_policy_audit_ts ON policy_audit(created_at);
            CREATE INDEX IF NOT EXISTS idx_policy_audit_ip ON policy_audit(ip);
            CREATE INDEX IF NOT EXISTS idx_ai_incidents_last_seen ON ai_incidents(last_seen);
            CREATE INDEX IF NOT EXISTS idx_ai_investigations_target ON ai_investigations(target_type, target_id);
            """
        )
        _ensure_columns(conn, "flows", HYBRID_COLUMNS)
        _ensure_columns(conn, "alerts", HYBRID_COLUMNS)


def _record_audit(
    conn: sqlite3.Connection,
    *,
    ip: str,
    action_type: str,
    reason: str | None,
    created_at: str,
    expires_at: str | None,
    active: int,
    source: str,
) -> None:
    """Append an entry to policy_audit inside an existing DB transaction."""
    conn.execute(
        """
        INSERT INTO policy_audit (
            ip, action_type, reason, created_at, expires_at, active, source
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (ip, action_type, reason, created_at, expires_at, active, source),
    )


def _deactivate_expired_rows(conn: sqlite3.Connection, current: datetime) -> None:
    """Mark expired active blocklist and ip_policies rows inactive cleanly."""
    for table in ("blocklist", "ip_policies"):
        rows = conn.execute(
            f"SELECT id, expires_at FROM {table} WHERE active = 1 AND expires_at IS NOT NULL"
        ).fetchall()
        expired_ids = [
            row["id"] for row in rows if not is_not_expired(row["expires_at"], current)
        ]
        if expired_ids:
            placeholders = ",".join("?" for _ in expired_ids)
            conn.execute(
                f"UPDATE {table} SET active = 0 WHERE id IN ({placeholders})",
                expired_ids,
            )


def is_ip_blocked(ip: str, now: datetime | None = None) -> bool:
    """Return True if the IP has an active, non-expired entry in blocklist."""
    current = now or utc_now()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT expires_at FROM blocklist WHERE ip = ? AND active = 1",
            (ip,),
        ).fetchall()
    return any(is_not_expired(row["expires_at"], current) for row in rows)


def get_active_blocks(now: datetime | None = None) -> list[dict[str, Any]]:
    """Return all active, non-expired blocks newest first."""
    current = now or utc_now()
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM blocklist WHERE active = 1 ORDER BY id DESC"
        ).fetchall()
    return [dict(row) for row in rows if is_not_expired(row["expires_at"], current)]


def get_effective_ip_policy_state(
    ip: str, now: datetime | None = None
) -> dict[str, dict[str, Any] | None]:
    """Return active non-expired block, allowlist, and monitor rows for a single IP."""
    current = now or utc_now()
    with get_connection() as conn:
        block_rows = conn.execute(
            "SELECT * FROM blocklist WHERE ip = ? AND active = 1 ORDER BY id DESC",
            (ip,),
        ).fetchall()
        policy_rows = conn.execute(
            "SELECT * FROM ip_policies WHERE ip = ? AND active = 1 ORDER BY id DESC",
            (ip,),
        ).fetchall()

    manual_block: dict[str, Any] | None = None
    auto_block: dict[str, Any] | None = None
    for row in block_rows:
        if not is_not_expired(row["expires_at"], current):
            continue
        item = dict(row)
        if item.get("blocked_by") == "admin" and manual_block is None:
            manual_block = item
        elif item.get("blocked_by") != "admin" and auto_block is None:
            auto_block = item

    allowlist: dict[str, Any] | None = None
    monitor: dict[str, Any] | None = None
    for row in policy_rows:
        if not is_not_expired(row["expires_at"], current):
            continue
        item = dict(row)
        if item["policy_type"] == "allowlist" and allowlist is None:
            allowlist = item
        elif item["policy_type"] == "monitor" and monitor is None:
            monitor = item

    return {
        "manual_block": manual_block,
        "auto_block": auto_block,
        "allowlist": allowlist,
        "monitor": monitor,
    }


def add_block(
    ip: str,
    reason: str,
    minutes: int | None,
    blocked_by: str,
    now: datetime | None = None,
    update_existing: bool = False,
) -> tuple[dict[str, Any], bool]:
    """Create a temporary or permanent block; optionally update an existing active block."""
    current = now or utc_now()
    blocked_at = to_iso(current)
    expires_at = (
        to_iso(current + timedelta(minutes=minutes)) if minutes is not None else None
    )

    with get_connection() as conn:
        _deactivate_expired_rows(conn, current)
        existing_rows = conn.execute(
            "SELECT * FROM blocklist WHERE ip = ? AND active = 1 ORDER BY id DESC",
            (ip,),
        ).fetchall()
        active_existing = [
            dict(r) for r in existing_rows if is_not_expired(r["expires_at"], current)
        ]

        if active_existing:
            top = active_existing[0]
            # Upgrade automatic block to manual block or edit active manual block when requested.
            if update_existing or (
                blocked_by == "admin" and top.get("blocked_by") != "admin"
            ):
                conn.execute(
                    """
                    UPDATE blocklist
                    SET reason = ?, blocked_at = ?, expires_at = ?, blocked_by = ?
                    WHERE id = ?
                    """,
                    (reason, blocked_at, expires_at, blocked_by, top["id"]),
                )
                updated_row = conn.execute(
                    "SELECT * FROM blocklist WHERE id = ?", (top["id"],)
                ).fetchone()
                if blocked_by == "admin":
                    _record_audit(
                        conn,
                        ip=ip,
                        action_type="block_update"
                        if top.get("blocked_by") == "admin"
                        else "block",
                        reason=reason,
                        created_at=blocked_at,
                        expires_at=expires_at,
                        active=1,
                        source="admin",
                    )
                return dict(updated_row), True
            return top, False

        cur = conn.execute(
            """
            INSERT INTO blocklist (ip, reason, blocked_at, expires_at, blocked_by, active)
            VALUES (?, ?, ?, ?, ?, 1)
            """,
            (ip, reason, blocked_at, expires_at, blocked_by),
        )
        if blocked_by == "admin":
            _record_audit(
                conn,
                ip=ip,
                action_type="block",
                reason=reason,
                created_at=blocked_at,
                expires_at=expires_at,
                active=1,
                source="admin",
            )
        new_row = conn.execute(
            "SELECT * FROM blocklist WHERE id = ?",
            (cur.lastrowid,),
        ).fetchone()
    return dict(new_row), True


def unblock_ip(ip: str, source: str = "admin", now: datetime | None = None) -> int:
    """Deactivate all active blocklist entries for an IP; return count updated."""
    current = now or utc_now()
    ts = to_iso(current)
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT reason FROM blocklist WHERE ip = ? AND active = 1 ORDER BY id DESC",
            (ip,),
        ).fetchall()
        cur = conn.execute(
            "UPDATE blocklist SET active = 0 WHERE ip = ? AND active = 1",
            (ip,),
        )
        if cur.rowcount > 0:
            last_reason = existing[0]["reason"] if existing else "Manual unblock"
            _record_audit(
                conn,
                ip=ip,
                action_type="unblock",
                reason=f"Removed block ({last_reason})",
                created_at=ts,
                expires_at=None,
                active=0,
                source=source,
            )
        return cur.rowcount


def upsert_traffic_policy(
    ip: str,
    policy_type: str,
    reason: str,
    minutes: int | None,
    force: bool = False,
    now: datetime | None = None,
) -> tuple[dict[str, Any], bool, str | None]:
    """Create or update a manual Traffic Controls policy ('block', 'allowlist', 'monitor').

    Returns (policy_dict, created_or_updated, conflict_warning).
    Raises PolicyConflictError if allowlist conflicts with an active manual block
    and force=False (manual blocks are never silently overridden).
    """
    current = now or utc_now()
    if policy_type not in POLICY_TYPES:
        raise ValueError(f"Unsupported policy_type: {policy_type!r}")

    if policy_type == "block":
        state = get_effective_ip_policy_state(ip, now=current)
        conflict_msg = (
            "Explicit manual block overrides this IP's active allowlist."
            if state["allowlist"] is not None
            else None
        )
        block_row, changed = add_block(
            ip=ip,
            reason=reason,
            minutes=minutes,
            blocked_by="admin",
            now=current,
            update_existing=True,
        )
        formatted = {
            "id": block_row["id"],
            "ip": block_row["ip"],
            "policy_type": "block",
            "reason": block_row["reason"],
            "created_at": block_row["blocked_at"],
            "expires_at": block_row["expires_at"],
            "is_permanent": block_row["expires_at"] is None,
            "source": block_row["blocked_by"],
            "active": block_row["active"],
            "has_conflict": conflict_msg is not None,
            "conflict_detail": conflict_msg,
        }
        return formatted, changed, conflict_msg

    # allowlist or monitor stored in ip_policies
    created_at = to_iso(current)
    expires_at = (
        to_iso(current + timedelta(minutes=minutes)) if minutes is not None else None
    )
    conflict_msg: str | None = None

    with get_connection() as conn:
        _deactivate_expired_rows(conn, current)

        if policy_type == "allowlist":
            block_rows = conn.execute(
                "SELECT * FROM blocklist WHERE ip = ? AND active = 1", (ip,)
            ).fetchall()
            manual_blocks = [
                dict(r)
                for r in block_rows
                if r["blocked_by"] == "admin" and is_not_expired(r["expires_at"], current)
            ]
            auto_blocks = [
                dict(r)
                for r in block_rows
                if r["blocked_by"] != "admin" and is_not_expired(r["expires_at"], current)
            ]

            if manual_blocks and not force:
                raise PolicyConflictError(
                    f"IP {ip} has an active manual block. Manual blocks take precedence "
                    "over allowlists and cannot be silently overridden; unblock the IP "
                    "first or confirm keeping both with manual block precedence."
                )
            if manual_blocks:
                conflict_msg = (
                    "Policy conflict: an active manual block remains in effect and "
                    "takes precedence over this allowlist."
                )

            # Explicit allowlist automatically supersedes automatic ML blocks.
            if auto_blocks:
                conn.execute(
                    "UPDATE blocklist SET active = 0 WHERE ip = ? AND active = 1 AND blocked_by != 'admin'",
                    (ip,),
                )
                _record_audit(
                    conn,
                    ip=ip,
                    action_type="auto_block_overridden",
                    reason=f"Auto ML block cleared by allowlist ({reason})",
                    created_at=created_at,
                    expires_at=None,
                    active=0,
                    source="admin",
                )

        existing = conn.execute(
            """
            SELECT * FROM ip_policies
            WHERE ip = ? AND policy_type = ? AND active = 1
            ORDER BY id DESC
            """,
            (ip, policy_type),
        ).fetchall()
        active_existing = [
            dict(r) for r in existing if is_not_expired(r["expires_at"], current)
        ]

        if active_existing:
            row_id = active_existing[0]["id"]
            conn.execute(
                """
                UPDATE ip_policies
                SET reason = ?, created_at = ?, expires_at = ?, created_by = 'admin'
                WHERE id = ?
                """,
                (reason, created_at, expires_at, row_id),
            )
            saved = dict(
                conn.execute(
                    "SELECT * FROM ip_policies WHERE id = ?", (row_id,)
                ).fetchone()
            )
            action_name = f"{policy_type}_update"
        else:
            cur = conn.execute(
                """
                INSERT INTO ip_policies (
                    ip, policy_type, reason, created_at, expires_at, created_by, active
                )
                VALUES (?, ?, ?, ?, ?, 'admin', 1)
                """,
                (ip, policy_type, reason, created_at, expires_at),
            )
            saved = dict(
                conn.execute(
                    "SELECT * FROM ip_policies WHERE id = ?", (cur.lastrowid,)
                ).fetchone()
            )
            action_name = f"{policy_type}_add"

        _record_audit(
            conn,
            ip=ip,
            action_type=action_name,
            reason=reason,
            created_at=created_at,
            expires_at=expires_at,
            active=1,
            source="admin",
        )

    formatted = {
        "id": saved["id"],
        "ip": saved["ip"],
        "policy_type": saved["policy_type"],
        "reason": saved["reason"] or "",
        "created_at": saved["created_at"],
        "expires_at": saved["expires_at"],
        "is_permanent": saved["expires_at"] is None,
        "source": saved["created_by"],
        "active": saved["active"],
        "has_conflict": conflict_msg is not None,
        "conflict_detail": conflict_msg,
    }
    return formatted, True, conflict_msg


def remove_traffic_policy(
    ip: str, policy_type: str, now: datetime | None = None
) -> int:
    """Deactivate an active 'block', 'allowlist', or 'monitor' policy and record audit."""
    if policy_type not in POLICY_TYPES:
        raise ValueError(f"Unsupported policy_type: {policy_type!r}")
    if policy_type == "block":
        return unblock_ip(ip, source="admin", now=now)

    current = now or utc_now()
    ts = to_iso(current)
    with get_connection() as conn:
        existing = conn.execute(
            """
            SELECT reason FROM ip_policies
            WHERE ip = ? AND policy_type = ? AND active = 1
            ORDER BY id DESC
            """,
            (ip, policy_type),
        ).fetchall()
        cur = conn.execute(
            "UPDATE ip_policies SET active = 0 WHERE ip = ? AND policy_type = ? AND active = 1",
            (ip, policy_type),
        )
        if cur.rowcount > 0:
            last_reason = existing[0]["reason"] if existing else f"Removed {policy_type}"
            _record_audit(
                conn,
                ip=ip,
                action_type=f"{policy_type}_remove",
                reason=f"Removed {policy_type} ({last_reason})",
                created_at=ts,
                expires_at=None,
                active=0,
                source="admin",
            )
        return cur.rowcount


def get_traffic_controls_state(now: datetime | None = None) -> dict[str, Any]:
    """Return unified active policies, monitored traffic stats, observed IPs, and audit log."""
    current = now or utc_now()
    with get_connection() as conn:
        _deactivate_expired_rows(conn, current)
        block_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM blocklist WHERE active = 1 ORDER BY id DESC"
            ).fetchall()
            if is_not_expired(r["expires_at"], current)
        ]
        policy_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM ip_policies WHERE active = 1 ORDER BY id DESC"
            ).fetchall()
            if is_not_expired(r["expires_at"], current)
        ]

        flow_agg_rows = conn.execute(
            """
            SELECT
                src_ip,
                COUNT(*) AS total_flows,
                SUM(CASE WHEN label = 'Normal' THEN 1 ELSE 0 END) AS normal_flows,
                SUM(CASE WHEN label IS NOT NULL AND label != 'Normal' THEN 1 ELSE 0 END) AS attack_flows,
                SUM(CASE WHEN is_anomalous = 1 THEN 1 ELSE 0 END) AS anomalous_flows,
                MAX(ts) AS last_seen
            FROM flows
            GROUP BY src_ip
            ORDER BY last_seen DESC, total_flows DESC
            LIMIT 200
            """
        ).fetchall()

        audit_rows = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM policy_audit ORDER BY id DESC LIMIT 100"
            ).fetchall()
        ]

    flow_stats_by_ip = {row["src_ip"]: dict(row) for row in flow_agg_rows}

    manual_block_ips = {
        r["ip"] for r in block_rows if r.get("blocked_by") == "admin"
    }
    allowlist_ips = {
        r["ip"] for r in policy_rows if r["policy_type"] == "allowlist"
    }
    conflict_ips = manual_block_ips & allowlist_ips

    active_policies: list[dict[str, Any]] = []
    policies_by_ip: dict[str, list[str]] = {}

    for row in block_rows:
        ip = row["ip"]
        policies_by_ip.setdefault(ip, []).append("block")
        is_conflict = ip in conflict_ips and row.get("blocked_by") == "admin"
        active_policies.append(
            {
                "id": row["id"],
                "ip": ip,
                "policy_type": "block",
                "reason": row["reason"] or "",
                "created_at": row["blocked_at"],
                "expires_at": row["expires_at"],
                "is_permanent": row["expires_at"] is None,
                "source": row["blocked_by"] or "auto",
                "active": row["active"],
                "has_conflict": is_conflict,
                "conflict_detail": (
                    "Manual block takes precedence over active allowlist."
                    if is_conflict
                    else None
                ),
            }
        )

    monitored_stats: list[dict[str, Any]] = []
    for row in policy_rows:
        ip = row["ip"]
        ptype = row["policy_type"]
        policies_by_ip.setdefault(ip, []).append(ptype)
        is_conflict = ptype == "allowlist" and ip in conflict_ips
        active_policies.append(
            {
                "id": row["id"],
                "ip": ip,
                "policy_type": ptype,
                "reason": row["reason"] or "",
                "created_at": row["created_at"],
                "expires_at": row["expires_at"],
                "is_permanent": row["expires_at"] is None,
                "source": row["created_by"] or "admin",
                "active": row["active"],
                "has_conflict": is_conflict,
                "conflict_detail": (
                    "Overridden by active manual block until block is removed."
                    if is_conflict
                    else None
                ),
            }
        )
        if ptype == "monitor":
            agg = flow_stats_by_ip.get(ip, {})
            monitored_stats.append(
                {
                    "ip": ip,
                    "reason": row["reason"] or "",
                    "created_at": row["created_at"],
                    "expires_at": row["expires_at"],
                    "is_permanent": row["expires_at"] is None,
                    "total_flows": int(agg.get("total_flows", 0) or 0),
                    "normal_flows": int(agg.get("normal_flows", 0) or 0),
                    "attack_flows": int(agg.get("attack_flows", 0) or 0),
                    "anomalous_flows": int(agg.get("anomalous_flows", 0) or 0),
                    "last_seen": agg.get("last_seen"),
                }
            )

    active_policies.sort(key=lambda item: item["created_at"], reverse=True)

    observed_ips = [
        {
            "ip": row["src_ip"],
            "total_flows": int(row["total_flows"] or 0),
            "normal_flows": int(row["normal_flows"] or 0),
            "attack_flows": int(row["attack_flows"] or 0),
            "anomalous_flows": int(row["anomalous_flows"] or 0),
            "last_seen": row["last_seen"],
            "active_policies": sorted(set(policies_by_ip.get(row["src_ip"], []))),
        }
        for row in flow_agg_rows
    ]

    manual_blocked_count = sum(
        1 for r in block_rows if r.get("blocked_by") == "admin"
    )
    auto_blocked_count = len(block_rows) - manual_blocked_count

    return {
        "summary": {
            "blocked_count": len(block_rows),
            "manual_blocked_count": manual_blocked_count,
            "auto_blocked_count": auto_blocked_count,
            "allowlisted_count": sum(
                1 for r in policy_rows if r["policy_type"] == "allowlist"
            ),
            "monitored_count": sum(
                1 for r in policy_rows if r["policy_type"] == "monitor"
            ),
            "conflict_count": len(conflict_ips),
        },
        "active_policies": active_policies,
        "monitored_stats": monitored_stats,
        "observed_ips": observed_ips,
        "audit_history": audit_rows,
    }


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
    anomaly_score: float | None = None,
    is_anomalous: bool = False,
    detection_status: str | None = None,
    detection_source: str | None = None,
    detection_reason: str | None = None,
) -> int:
    """Insert a classified or dropped flow record and return its id."""
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO flows (
                ts, src_ip, dst_ip, protocol_type, service,
                label, confidence, action, latency_ms,
                anomaly_score, is_anomalous, detection_status,
                detection_source, detection_reason
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                anomaly_score,
                1 if is_anomalous else 0,
                detection_status,
                detection_source,
                detection_reason,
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
    anomaly_score: float | None = None,
    is_anomalous: bool = False,
    detection_status: str | None = None,
    detection_source: str | None = None,
    detection_reason: str | None = None,
) -> int:
    """Insert an alert record and return its id."""
    with get_connection() as conn:
        cur = conn.execute(
            """
            INSERT INTO alerts (
                flow_id, ts, src_ip, attack_type, confidence, severity, status,
                anomaly_score, is_anomalous, detection_status,
                detection_source, detection_reason
            )
            VALUES (?, ?, ?, ?, ?, ?, 'new', ?, ?, ?, ?, ?)
            """,
            (
                flow_id,
                ts,
                src_ip,
                attack_type,
                confidence,
                severity,
                anomaly_score,
                1 if is_anomalous else 0,
                detection_status,
                detection_source,
                detection_reason,
            ),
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


def get_hybrid_stats() -> dict[str, int]:
    """Compute real hybrid Autoencoder + Random Forest counts from SQLite."""
    with get_connection() as conn:
        ae_anomalies_detected = int(
            conn.execute("SELECT COUNT(*) FROM flows WHERE is_anomalous = 1").fetchone()[0]
        )
        unconfirmed_anomalies = int(
            conn.execute(
                "SELECT COUNT(*) FROM flows WHERE detection_source = 'Autoencoder'"
            ).fetchone()[0]
        )
        rf_only_attacks = int(
            conn.execute(
                "SELECT COUNT(*) FROM flows WHERE detection_source = 'Random Forest'"
            ).fetchone()[0]
        )
        hybrid_both_detected = int(
            conn.execute(
                "SELECT COUNT(*) FROM flows WHERE detection_source = 'Both'"
            ).fetchone()[0]
        )
        recent_flows_with_ae = int(
            conn.execute(
                "SELECT COUNT(*) FROM flows WHERE anomaly_score IS NOT NULL"
            ).fetchone()[0]
        )

    return {
        "ae_anomalies_detected": ae_anomalies_detected,
        "unconfirmed_anomalies": unconfirmed_anomalies,
        "rf_only_attacks": rf_only_attacks,
        "hybrid_both_detected": hybrid_both_detected,
        "recent_flows_with_ae": recent_flows_with_ae,
    }


def reset_all() -> None:
    """Clear all demo data from flows, alerts, blocklist, policies, audit log, and AI cache."""
    with get_connection() as conn:
        conn.execute("DELETE FROM ai_investigations")
        conn.execute("DELETE FROM ai_incidents")
        conn.execute("DELETE FROM alerts")
        conn.execute("DELETE FROM blocklist")
        conn.execute("DELETE FROM ip_policies")
        conn.execute("DELETE FROM policy_audit")
        conn.execute("DELETE FROM flows")


def get_alert_by_id(alert_id: int) -> dict[str, Any] | None:
    """Return a single alert record by ID or None."""
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
    return dict(row) if row is not None else None


def get_flow_by_id(flow_id: int) -> dict[str, Any] | None:
    """Return a single flow record by ID or None."""
    with get_connection() as conn:
        row = conn.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
    return dict(row) if row is not None else None


def get_related_alerts(
    *,
    exclude_alert_id: int,
    src_ip: str,
    attack_type: str,
    limit: int = 8,
) -> list[dict[str, Any]]:
    """Return bounded related alerts sharing source IP or attack type."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, flow_id, ts, src_ip, attack_type, confidence, severity,
                   status, anomaly_score, is_anomalous, detection_status, detection_source
            FROM alerts
            WHERE id != ? AND (src_ip = ? OR attack_type = ?)
            ORDER BY CASE WHEN src_ip = ? THEN 0 ELSE 1 END, id DESC
            LIMIT ?
            """,
            (exclude_alert_id, src_ip, attack_type, src_ip, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_alerts_with_flow_context(limit: int = 200) -> list[dict[str, Any]]:
    """Return newest alerts left-joined with associated flow network fields."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT
                a.id,
                a.flow_id,
                a.ts,
                a.src_ip,
                a.attack_type,
                a.confidence,
                a.severity,
                a.status,
                a.anomaly_score,
                a.is_anomalous,
                a.detection_status,
                a.detection_source,
                a.detection_reason,
                f.dst_ip,
                f.protocol_type,
                f.service,
                f.action AS flow_action
            FROM alerts a
            LEFT JOIN flows f ON a.flow_id = f.id
            ORDER BY a.ts ASC, a.id ASC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_alerts_by_ids(alert_ids: list[int], limit: int = 20) -> list[dict[str, Any]]:
    """Return bounded alert rows (with flow metadata) for explicit integer IDs."""
    if not alert_ids:
        return []
    bounded = [int(i) for i in alert_ids[:limit]]
    placeholders = ",".join("?" for _ in bounded)
    with get_connection() as conn:
        rows = conn.execute(
            f"""
            SELECT
                a.*,
                f.dst_ip,
                f.protocol_type,
                f.service,
                f.action AS flow_action
            FROM alerts a
            LEFT JOIN flows f ON a.flow_id = f.id
            WHERE a.id IN ({placeholders})
            ORDER BY a.ts ASC, a.id ASC
            """,
            bounded,
        ).fetchall()
    return [dict(r) for r in rows]


def get_flows_for_ip(ip: str, limit: int = 10) -> list[dict[str, Any]]:
    """Return bounded recent flows observed for a given source IP."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, ts, src_ip, dst_ip, protocol_type, service, label,
                   confidence, action, latency_ms, anomaly_score, is_anomalous,
                   detection_status, detection_source, detection_reason
            FROM flows
            WHERE src_ip = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (ip, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_alerts_for_ip(ip: str, limit: int = 10) -> list[dict[str, Any]]:
    """Return bounded recent alerts for a given source IP."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, flow_id, ts, src_ip, attack_type, confidence, severity,
                   status, anomaly_score, is_anomalous, detection_status,
                   detection_source, detection_reason
            FROM alerts
            WHERE src_ip = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (ip, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def get_policy_audit_for_ip(ip: str, limit: int = 8) -> list[dict[str, Any]]:
    """Return bounded manual policy audit history for a single IP."""
    with get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, ip, action_type, reason, created_at, expires_at, active, source
            FROM policy_audit
            WHERE ip = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (ip, limit),
        ).fetchall()
    return [dict(r) for r in rows]


def upsert_ai_incident(incident: dict[str, Any]) -> None:
    """Insert or update a correlated incident without losing its investigated status."""
    with get_connection() as conn:
        existing = conn.execute(
            "SELECT status, alert_count FROM ai_incidents WHERE correlation_key = ?",
            (incident["correlation_key"],),
        ).fetchone()
        next_status = incident.get("status", "open")
        if existing is not None and existing["status"] == "investigated":
            next_status = "investigated"

        conn.execute(
            """
            INSERT INTO ai_incidents (
                id, correlation_key, title, src_ip, attack_category, severity,
                detection_sources, alert_ids, alert_count, first_seen, last_seen,
                status, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(correlation_key) DO UPDATE SET
                title = excluded.title,
                severity = excluded.severity,
                detection_sources = excluded.detection_sources,
                alert_ids = excluded.alert_ids,
                alert_count = excluded.alert_count,
                first_seen = excluded.first_seen,
                last_seen = excluded.last_seen,
                status = ?,
                updated_at = excluded.updated_at
            """,
            (
                incident["id"],
                incident["correlation_key"],
                incident["title"],
                incident["src_ip"],
                incident["attack_category"],
                incident["severity"],
                incident["detection_sources"],
                incident["alert_ids"],
                incident["alert_count"],
                incident["first_seen"],
                incident["last_seen"],
                next_status,
                incident["updated_at"],
                next_status,
            ),
        )


def mark_ai_incident_investigated(incident_id: str, updated_at: str) -> None:
    """Mark an existing correlated incident as investigated."""
    with get_connection() as conn:
        conn.execute(
            "UPDATE ai_incidents SET status = 'investigated', updated_at = ? WHERE id = ?",
            (updated_at, incident_id),
        )


def get_ai_incident_row(incident_id: str) -> dict[str, Any] | None:
    """Fetch a stored correlated incident by ID."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM ai_incidents WHERE id = ?", (incident_id,)
        ).fetchone()
    return dict(row) if row is not None else None


def list_ai_incident_rows(limit: int = 50) -> list[dict[str, Any]]:
    """Return correlated incidents newest-activity first."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM ai_incidents ORDER BY last_seen DESC, id ASC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def save_ai_investigation(
    *,
    investigation_id: str,
    target_type: str,
    target_id: str,
    report_json: str,
    provider: str,
    model: str,
    status: str,
    ts: str,
) -> dict[str, Any]:
    """Persist or update a validated AI explanation/investigation JSON report."""
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO ai_investigations (
                id, target_type, target_id, report_json, provider, model, status, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(target_type, target_id) DO UPDATE SET
                report_json = excluded.report_json,
                provider = excluded.provider,
                model = excluded.model,
                status = excluded.status,
                updated_at = excluded.updated_at
            """,
            (
                investigation_id,
                target_type,
                target_id,
                report_json,
                provider,
                model,
                status,
                ts,
                ts,
            ),
        )
        row = conn.execute(
            "SELECT * FROM ai_investigations WHERE target_type = ? AND target_id = ?",
            (target_type, target_id),
        ).fetchone()
    return dict(row)


def get_ai_investigation(target_type: str, target_id: str) -> dict[str, Any] | None:
    """Fetch a stored AI investigation record by target_type and target_id."""
    with get_connection() as conn:
        row = conn.execute(
            "SELECT * FROM ai_investigations WHERE target_type = ? AND target_id = ?",
            (target_type, target_id),
        ).fetchone()
    return dict(row) if row is not None else None


def list_ai_investigations(limit: int = 20) -> list[dict[str, Any]]:
    """Return most recent stored AI investigations."""
    with get_connection() as conn:
        rows = conn.execute(
            "SELECT * FROM ai_investigations ORDER BY updated_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def count_ai_investigations() -> int:
    """Return total completed AI investigations stored in SQLite."""
    with get_connection() as conn:
        return int(conn.execute("SELECT COUNT(*) FROM ai_investigations").fetchone()[0])
